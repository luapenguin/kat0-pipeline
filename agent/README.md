# `kat0-pipeline-agent`

Opt-in outbound-only distributed runner worker for
[`kat0-pipeline`](https://github.com/luapenguin/kat0-pipeline).

## Architecture & Security

- **Zero inbound ports**: initiates outbound HTTP/TLS/mTLS (`rustls` + `ring`,
  `#![forbid(unsafe_code)]`, zero OpenSSL) connections exclusively to `kat0-pipeline-hub`.
- **Isolated ephemeral workspaces**: every job attempt runs inside a fresh private (`0700`)
  temporary directory with Unix process-group isolation (`process_group(0)`).
- **Least-privilege artifacts & secrets**: downloads only SHA-256-verified upstream `needs`
  artifacts using its ephemeral `lease_token`, injects only the job's declared secrets, redacts
  them from outputs, streams real-time NDJSON v3 step events back to the hub, and drains cleanly
  on `SIGINT`/`SIGTERM` or hub-initiated distributed cancellation.

## License

`AGPL-3.0-only`
