# `kat0-pipeline-daemon`

Opt-in cron scheduler and cryptographically verified webhook ingestion daemon for
[`kat0-pipeline`](https://github.com/luapenguin/kat0-pipeline).

## Architecture & Security

- **Strictly opt-in Layer 3 adapter**: keeps the core `kat0-pipeline` CLI strictly loopback-only
  (`127.0.0.1`) with zero external network ingestion dependencies.
- **Persistent Cron Scheduler**: evaluates `triggers.schedule` (`cron`, `timezone`, `overlap`,
  `misfire`) and persists last firing timestamps in `kat0-pipeline-store` (SQLite WAL) so daemon
  restarts never fire duplicate ticks.
- **Hardened Webhook Ingestion**:
  - Constant-time verification (`X-Hub-Signature-256` HMAC-SHA256 for GitHub, `X-Gitlab-Token` for
    GitLab, `X-Kat0-Timestamp` + `X-Kat0-Signature-256` for Generic). Rejects requests with
    `401`/`403` when no secret is configured (*Secure by Default*).
  - Anti-replay deduplication backed by SQLite (`webhook_deliveries`) + timestamp skew window.
  - Strict `DefaultBodyLimit` (`256 KiB`), per-source rate limiting (`429`), bounded execution
    queue backpressure (`503`), and graceful shutdown draining active runs.

## License

`AGPL-3.0-only`
