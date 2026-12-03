# netprobe

**Bounded TCP reachability diagnostics in one dependency-free Rust binary.**

Resolve a host through the system resolver, probe a selected set of TCP ports,
and get ordered text or JSON results. IPv4 and IPv6 are supported, including
scoped IPv6 addresses used by link-local interfaces.

## Install

```bash
cargo install --git https://github.com/vantacorehq/netprobe
```

Or run from a checkout:

```bash
cargo run --release -- example.com 80,443,8000-8005
```

## Usage

```text
netprobe [OPTIONS] <host> [ports]

Options:
  --timeout-ms N   Connect timeout, 1..=10000 (default 800)
  --concurrency N  Parallel probes, 1..=64 (default 16)
  --json           Emit machine-readable JSON
  -h, --help       Show help
```

Ports accept comma-separated values and ranges. Duplicate ports are removed,
results preserve ascending port order, and a scan is limited to 256 unique
ports.

Examples:

```bash
# Default diagnostic ports
netprobe example.com

# A small explicit set
netprobe api.example.com 80,443,8080

# Bounded range with a longer connect timeout
netprobe --timeout-ms 1500 --concurrency 8 192.0.2.10 8000-8015

# Machine-readable output
netprobe --json example.com 80,443
```

## Result states

| State | Meaning |
|---|---|
| `open` | A TCP connection completed |
| `closed` | The destination actively refused the connection |
| `timed_out` | The connection attempt exceeded the configured timeout |
| `unreachable` | No address produced a conclusive TCP result |

For multi-address hostnames, a port is marked open if any resolved address
accepts the connection. The output includes the address that accepted it.

## Design limits

- Uses ordinary TCP connect calls; it does not send raw packets.
- Concurrency, timeout and total port count are bounded.
- DNS resolution uses the operating system resolver.
- No TLS certificate inspection, UDP probing, service fingerprinting, stealth
  mode or vulnerability exploitation is implemented.
- This is a reachability diagnostic, not a complete security audit.

Only scan hosts and networks you own or have explicit permission to test.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release --all-targets
```

Tests cover port parsing and limits, IPv4/IPv6 resolution, an actual local TCP
listener, concurrent result ordering and JSON escaping. They do not scan
external hosts.

## License

MIT
