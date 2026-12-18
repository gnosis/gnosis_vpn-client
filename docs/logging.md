# Logging

How each GnosisVPN log is bounded ([logging.rs](../gnosis_vpn-lib/src/logging.rs)):

| Log    | Writer                      | Bound                                                                                                              |
| ------ | --------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| root   | one appended file           | installer's logrotate (Linux) or newsyslog (macOS), then SIGHUP; a custom `--log-file` path needs its own rotation |
| worker | `worker.log.YYYY-MM-DD`     | daily, `WORKER_MAX_LOG_FILES` (7) files, unbounded in bytes                                                        |
| app    | tracing-appender in the app | daily × 7, unbounded in bytes                                                                                      |

- tracing-appender rotates by time only; `max_log_files` caps the file count, not bytes. Upstream
  has no size rotation (tokio-rs/tracing#1940).
- The worker rotates itself because its log lives in the user's directory: a root rotator working
  inside user homes would be a symlink hole.
- An unopenable log falls back to stdout with one notice (`setup_file_or_stdout`); logging never
  stops a process.
- Field disks are capped: never raise log levels; prefer state-change lines and bounded summaries.
