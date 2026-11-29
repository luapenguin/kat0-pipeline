// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic workload sharding (`RoundRobin`, `ConsistentHash`, `DurationWeighted`)
//! guaranteeing complete, disjoint partitioning across shards `1/N..=N/N`.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use kat0_pipeline_protocol::{limits::MAX_SHARDS, model::Snapshot};
use serde::{Deserialize, Serialize};

use crate::{EngineError, sha256};

/// 1-based shard selector (`index/total`, e.g., `2/4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardSpec {
    /// 1-based shard index (`1..=total`).
    pub index: u16,
    /// Total number of shards (`1..=MAX_SHARDS`).
    pub total: u16,
}

impl ShardSpec {
    /// Constructs a validated [`ShardSpec`] enforcing `1 <= index <= total <= MAX_SHARDS`.
    pub fn new(index: u16, total: u16) -> Result<Self, EngineError> {
        if total == 0 || total > MAX_SHARDS {
            return Err(EngineError::new(format!(
                "Shard total must be in 1..={MAX_SHARDS} (got {total})"
            )));
        }
        if index == 0 || index > total {
            return Err(EngineError::new(format!(
                "Shard index must be in 1..={total} (got {index})"
            )));
        }
        Ok(Self { index, total })
    }

    /// Parses `<index>/<total>` (for example `"2/4"`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        let trimmed = raw.trim();
        let Some((lhs, rhs)) = trimmed.split_once('/') else {
            return Err(EngineError::new(format!(
                "Invalid shard specification {raw:?}; expected <index>/<total> (e.g. 1/4)"
            )));
        };
        let index: u16 = lhs
            .trim()
            .parse()
            .map_err(|_| EngineError::new(format!("Invalid shard index in {raw:?}")))?;
        let total: u16 = rhs
            .trim()
            .parse()
            .map_err(|_| EngineError::new(format!("Invalid shard total in {raw:?}")))?;
        Self::new(index, total)
    }
}

impl fmt::Display for ShardSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.index, self.total)
    }
}

/// Deterministic shard assignment strategy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShardStrategy {
    /// Assigns sorted items modulo shard count (`index % total`).
    RoundRobin,
    /// Hashes each canonical item key with SHA-256 for stable placement under additions/removals.
    #[default]
    ConsistentHash,
    /// Longest-Processing-Time (LPT) greedy bin-packing using prior/estimated durations.
    DurationWeighted,
}

impl ShardStrategy {
    /// Parses a CLI/config strategy name (`round-robin`, `hash`, `duration`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "round-robin" | "round_robin" | "rr" => Ok(Self::RoundRobin),
            "consistent-hash" | "consistent_hash" | "hash" => Ok(Self::ConsistentHash),
            "duration-weighted" | "duration_weighted" | "duration" | "lpt" => {
                Ok(Self::DurationWeighted)
            }
            other => Err(EngineError::new(format!(
                "Invalid shard strategy {other:?}; expected round-robin, hash, or duration"
            ))),
        }
    }

    /// Returns the canonical kebab-case name of this strategy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::ConsistentHash => "hash",
            Self::DurationWeighted => "duration",
        }
    }
}

impl fmt::Display for ShardStrategy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One shardable execution unit (either a job ID or `<job_id>/<case_id>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardItem {
    /// Unique canonical key for this item.
    pub key: String,
    /// Estimated execution duration in milliseconds (used by [`ShardStrategy::DurationWeighted`]).
    pub estimated_duration_ms: u64,
}

impl ShardItem {
    /// Creates a shard item with an estimated duration in milliseconds.
    pub fn new(key: impl Into<String>, estimated_duration_ms: u64) -> Self {
        Self {
            key: key.into(),
            estimated_duration_ms,
        }
    }
}

/// Partitions `items` deterministically and returns the exact set of keys owned by `spec.index`.
///
/// For any set of items and any `total` in `1..=MAX_SHARDS`, the union of `assign_shard` over
/// `1..=total` covers 100% of unique keys with zero duplicates and zero omissions.
pub fn assign_shard(
    items: &[ShardItem],
    spec: ShardSpec,
    strategy: ShardStrategy,
) -> BTreeSet<String> {
    // Deduplicate and canonicalize order by key so assignment is independent of input order.
    let mut canonical: BTreeMap<&str, u64> = BTreeMap::new();
    for item in items {
        canonical
            .entry(item.key.as_str())
            .and_modify(|dur| *dur = (*dur).max(item.estimated_duration_ms))
            .or_insert(item.estimated_duration_ms);
    }

    let target_bin = usize::from(spec.index - 1);
    let total_bins = usize::from(spec.total);
    let mut owned = BTreeSet::new();

    match strategy {
        ShardStrategy::RoundRobin => {
            for (pos, (&key, _)) in canonical.iter().enumerate() {
                if pos % total_bins == target_bin {
                    owned.insert(key.to_owned());
                }
            }
        }
        ShardStrategy::ConsistentHash => {
            for &key in canonical.keys() {
                let hash = sha256::digest(key.as_bytes());
                let score = u64::from_be_bytes([
                    hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
                ]);
                let bin = (score % u64::from(spec.total)) as usize;
                if bin == target_bin {
                    owned.insert(key.to_owned());
                }
            }
        }
        ShardStrategy::DurationWeighted => {
            let mut ranked: Vec<(&str, u64)> = canonical.into_iter().collect();
            ranked.sort_by(|(k_a, d_a), (k_b, d_b)| {
                Reverse(*d_a).cmp(&Reverse(*d_b)).then(k_a.cmp(k_b))
            });
            let mut bin_loads = vec![0u64; total_bins];
            for (key, dur) in ranked {
                let mut best_bin = 0usize;
                let mut best_load = bin_loads[0];
                for (bin, &load) in bin_loads.iter().enumerate().skip(1) {
                    if load < best_load {
                        best_load = load;
                        best_bin = bin;
                    }
                }
                // Treat 0ms items as weight 1 so unknown/instant items spread evenly across bins.
                bin_loads[best_bin] = bin_loads[best_bin].saturating_add(dur.max(1));
                if best_bin == target_bin {
                    owned.insert(key.to_owned());
                }
            }
        }
    }

    owned
}

/// Extracts historical durations (in milliseconds) for every job (`<job_id>`) and nested case
/// (`<job_id>/<case_id>`) recorded in `snapshot` to feed [`ShardStrategy::DurationWeighted`].
pub fn durations_from_snapshot(snapshot: &Snapshot) -> BTreeMap<String, u64> {
    let mut durations = BTreeMap::new();
    for (job_id, job_state) in snapshot.jobs() {
        if let Some(dur) = job_state.row.duration_ms {
            durations.insert(job_id.clone(), dur);
        }
        for (case_id, case_state) in &job_state.cases {
            if let Some(dur) = case_state.row.duration_ms {
                durations.insert(format!("{job_id}/{case_id}"), dur);
            }
        }
    }
    durations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_shard_spec_and_strategy() {
        assert_eq!(
            ShardSpec::parse("2/4").unwrap(),
            ShardSpec { index: 2, total: 4 }
        );
        assert_eq!(ShardSpec::new(1, 1).unwrap().to_string(), "1/1");
        assert!(ShardSpec::parse("0/4").is_err());
        assert!(ShardSpec::parse("5/4").is_err());
        assert!(ShardSpec::parse("1/0").is_err());
        assert!(ShardSpec::parse(&format!("1/{}", MAX_SHARDS + 1)).is_err());
        assert!(ShardSpec::parse("bad").is_err());

        assert_eq!(
            ShardStrategy::parse("round-robin").unwrap(),
            ShardStrategy::RoundRobin
        );
        assert_eq!(
            ShardStrategy::parse("hash").unwrap(),
            ShardStrategy::ConsistentHash
        );
        assert_eq!(
            ShardStrategy::parse("duration").unwrap(),
            ShardStrategy::DurationWeighted
        );
        assert!(ShardStrategy::parse("random").is_err());
    }

    #[test]
    fn every_strategy_partitions_items_completely_and_disjointly() {
        let items: Vec<ShardItem> = (0..37)
            .map(|i| ShardItem::new(format!("job-{i:02}"), ((i * 97) % 500 + 10) as u64))
            .collect();
        let expected: BTreeSet<String> = items.iter().map(|i| i.key.clone()).collect();

        for strategy in [
            ShardStrategy::RoundRobin,
            ShardStrategy::ConsistentHash,
            ShardStrategy::DurationWeighted,
        ] {
            for total in [1u16, 2, 3, 5, 8] {
                let mut seen = BTreeSet::new();
                for index in 1..=total {
                    let shard =
                        assign_shard(&items, ShardSpec::new(index, total).unwrap(), strategy);
                    for key in shard {
                        assert!(
                            seen.insert(key.clone()),
                            "duplicate key {key:?} across shards for {strategy:?} total={total}"
                        );
                    }
                }
                assert_eq!(
                    seen, expected,
                    "union of shards did not match full set for {strategy:?} total={total}"
                );
            }
        }
    }

    #[test]
    fn duration_weighted_lpt_balances_heavy_and_light_items() {
        let items = vec![
            ShardItem::new("slow-a", 10_000),
            ShardItem::new("slow-b", 9_000),
            ShardItem::new("med-a", 4_000),
            ShardItem::new("med-b", 4_000),
            ShardItem::new("fast-a", 1_000),
            ShardItem::new("fast-b", 1_000),
        ];
        let s1 = assign_shard(
            &items,
            ShardSpec::new(1, 2).unwrap(),
            ShardStrategy::DurationWeighted,
        );
        let s2 = assign_shard(
            &items,
            ShardSpec::new(2, 2).unwrap(),
            ShardStrategy::DurationWeighted,
        );
        let load = |keys: &BTreeSet<String>| -> u64 {
            items
                .iter()
                .filter(|item| keys.contains(&item.key))
                .map(|item| item.estimated_duration_ms)
                .sum()
        };
        let diff = load(&s1).abs_diff(load(&s2));
        assert!(
            diff <= 2_000,
            "LPT imbalance too high: s1={}, s2={}",
            load(&s1),
            load(&s2)
        );
    }
}
