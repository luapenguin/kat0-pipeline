# `kat0-pipeline-hub`

Opt-in distributed control plane and coordinator for
[`kat0-pipeline`](https://github.com/luapenguin/kat0-pipeline).

## Architecture & Security

- **Opt-in Layer 3 adapter**: keeps the local `kat0-pipeline` CLI completely standalone and
  loopback-only (`127.0.0.1`).
- **Strong Distributed Authentication**:
  - Supports **TLS 1.3 / mTLS** (`rustls` + `ring`, `#![forbid(unsafe_code)]`, zero OpenSSL) with
    mandatory client certificate verification when `--tls-client-ca` is configured.
  - Registration tokens exchanged for 256-bit rotatable `agent_token`s; admin endpoints require
    `admin_token` (fail closed `403` when unconfigured).
  - Ephemeral per-lease `lease_token`s scoped strictly to `(run_id, job_id, lease_id)`.
- **Least-Privilege Brokers & Resilience**:
  - Artifact broker (`kat0-pipeline-store` CAS) authorizes downloads ONLY for SHA-256 digests
    produced by a job's declared `needs` dependencies.
  - Secret broker resolves ONLY secrets explicitly declared by each job and records name-only
    audit trails in `HistoryStore`.
  - Background lease reaper automatically re-dispatches jobs when a runner agent disappears and
    propagates distributed cancellation (`Status::Cancelled`) via heartbeats.

## License

`AGPL-3.0-only`
