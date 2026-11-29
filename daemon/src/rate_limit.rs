// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded per-source sliding-window rate limiter protecting webhook endpoints from floods and
//! memory exhaustion.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_TRACKED_KEYS: usize = 1_024;

/// Thread-safe, bounded sliding-window rate limiter keyed by route/source identifier.
#[derive(Debug)]
pub struct RateLimiter {
    limit: usize,
    window: Duration,
    buckets: Mutex<BTreeMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    /// Creates a new rate limiter permitting at most `limit` requests per `window` for each key.
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit: (limit as usize).max(1),
            window,
            buckets: Mutex::new(BTreeMap::new()),
        }
    }

    /// Checks whether a request from `key` at `now` is permitted, recording the timestamp if so.
    pub fn allow_at(&self, key: &str, now: Instant) -> bool {
        let Ok(mut guard) = self.buckets.lock() else {
            return false;
        };
        if !guard.contains_key(key) && guard.len() >= MAX_TRACKED_KEYS {
            // Evict expired buckets first; if still full, drop the lexicographically first bucket
            // to guarantee bounded memory under key-spray attacks.
            guard.retain(|_, times| {
                while let Some(&front) = times.front() {
                    if now.saturating_duration_since(front) >= self.window {
                        times.pop_front();
                    } else {
                        break;
                    }
                }
                !times.is_empty()
            });
            if guard.len() >= MAX_TRACKED_KEYS
                && let Some(oldest_key) = guard.keys().next().cloned()
            {
                guard.remove(&oldest_key);
            }
        }

        let bucket = guard.entry(key.to_owned()).or_default();
        while let Some(&front) = bucket.front() {
            if now.saturating_duration_since(front) >= self.window {
                bucket.pop_front();
            } else {
                break;
            }
        }
        if bucket.len() >= self.limit {
            return false;
        }
        bucket.push_back(now);
        true
    }

    /// Convenience wrapper using [`Instant::now`].
    pub fn allow(&self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_key_limit_and_recovers_after_window() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(limiter.allow_at("github:127.0.0.1", t0));
        assert!(limiter.allow_at("github:127.0.0.1", t0 + Duration::from_secs(1)));
        assert!(!limiter.allow_at("github:127.0.0.1", t0 + Duration::from_secs(2)));
        // Separate key has its own quota.
        assert!(limiter.allow_at("gitlab:127.0.0.1", t0 + Duration::from_secs(2)));
        // Original key recovers after window elapses.
        assert!(limiter.allow_at("github:127.0.0.1", t0 + Duration::from_secs(61)));
    }
}
