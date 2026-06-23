# log-security-monitor

A small Rust CLI that scans log files for security-relevant patterns and prints structured alerts. Think of it as a regex watchdog you can point at `/var/log/auth.log` without standing up a full SIEM.

## Features

- JSON-defined pattern rules with severity labels
- Initial full-file scan plus simple tail-follow mode
- Library + binary crate layout for reuse in other tools

## Quick start

```bash
cargo build --release
cargo run -- --file /var/log/auth.log --config patterns.json
```

## Pattern config

`patterns.json`:

```json
{
  "patterns": [
    {
      "name": "failed_login",
      "regex": "Failed password for",
      "severity": "high"
    }
  ]
}
```

## Alert format

```
[ALERT] severity=high rule=failed_login line=42 text=Failed password for invalid user root
```

Pipe stdout to your notifier, Slack webhook script, or journald — whatever fits your stack.

## Development

```bash
cargo test
cargo clippy
```

## License

MIT
