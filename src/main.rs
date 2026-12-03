//! Bounded TCP reachability diagnostics for explicitly selected hosts.
//! No raw packets, stealth features, or third-party dependencies.

use std::collections::BTreeSet;
use std::env;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DEFAULT_PORTS: &[u16] = &[22, 80, 443, 8080, 8443];
const DEFAULT_TIMEOUT_MS: u64 = 800;
const DEFAULT_CONCURRENCY: usize = 16;
const MAX_CONCURRENCY: usize = 64;
const MAX_PORTS: usize = 256;
const MAX_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortStatus {
    Open,
    Closed,
    TimedOut,
    Unreachable,
}

impl PortStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::TimedOut => "timed_out",
            Self::Unreachable => "unreachable",
        }
    }
}

#[derive(Debug, Clone)]
struct ProbeResult {
    port: u16,
    status: PortStatus,
    address: Option<SocketAddr>,
    latency_ms: Option<u128>,
}

#[derive(Debug)]
struct Config {
    host: String,
    ports: Vec<u16>,
    timeout: Duration,
    concurrency: usize,
    json: bool,
}

fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = BTreeSet::new();
    for raw in spec.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            return Err("port list contains an empty item".to_owned());
        }

        if let Some((start_text, end_text)) = part.split_once('-') {
            let start: u16 = start_text
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range start: {start_text}"))?;
            let end: u16 = end_text
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range end: {end_text}"))?;
            if start == 0 || end == 0 || end < start {
                return Err(format!("invalid port range: {part}"));
            }
            if usize::from(end - start) + 1 > MAX_PORTS {
                return Err(format!(
                    "a port range may contain at most {MAX_PORTS} ports"
                ));
            }
            for port in start..=end {
                ports.insert(port);
                if ports.len() > MAX_PORTS {
                    return Err(format!(
                        "a scan may contain at most {MAX_PORTS} unique ports"
                    ));
                }
            }
        } else {
            let port: u16 = part.parse().map_err(|_| format!("invalid port: {part}"))?;
            if port == 0 {
                return Err("port 0 is not a valid TCP destination".to_owned());
            }
            ports.insert(port);
            if ports.len() > MAX_PORTS {
                return Err(format!(
                    "a scan may contain at most {MAX_PORTS} unique ports"
                ));
            }
        }
    }
    if ports.is_empty() {
        return Err("at least one port is required".to_owned());
    }
    Ok(ports.into_iter().collect())
}

fn parse_positive_u64(value: &str, name: &str, maximum: u64) -> Result<u64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| format!("{name} must be an integer"))?;
    if parsed == 0 || parsed > maximum {
        return Err(format!("{name} must be between 1 and {maximum}"));
    }
    Ok(parsed)
}

fn parse_config(args: &[String]) -> Result<Option<Config>, String> {
    let mut positional = Vec::new();
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut concurrency = DEFAULT_CONCURRENCY;
    let mut json = false;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--help" | "-h" => {
                print_help();
                return Ok(None);
            }
            "--json" => json = true,
            "--timeout-ms" => {
                index += 1;
                let value = args.get(index).ok_or("--timeout-ms requires a value")?;
                timeout_ms = parse_positive_u64(value, "timeout", MAX_TIMEOUT_MS)?;
            }
            "--concurrency" => {
                index += 1;
                let value = args.get(index).ok_or("--concurrency requires a value")?;
                concurrency =
                    parse_positive_u64(value, "concurrency", MAX_CONCURRENCY as u64)? as usize;
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown option: {value}"));
            }
            value => positional.push(value.to_owned()),
        }
        index += 1;
    }

    if positional.is_empty() || positional.len() > 2 {
        return Err("expected <host> and optional <ports>".to_owned());
    }
    let host = positional.remove(0);
    if host.is_empty() {
        return Err("host must not be empty".to_owned());
    }
    let ports = match positional.first() {
        Some(spec) => parse_ports(spec)?,
        None => DEFAULT_PORTS.to_vec(),
    };

    Ok(Some(Config {
        host,
        ports,
        timeout: Duration::from_millis(timeout_ms),
        concurrency,
        json,
    }))
}

fn print_help() {
    println!(
        "netprobe - bounded TCP reachability diagnostics\n\
         Usage: netprobe [OPTIONS] <host> [ports]\n\n\
         Options:\n\
           --timeout-ms N   Connect timeout, 1..={MAX_TIMEOUT_MS} (default {DEFAULT_TIMEOUT_MS})\n\
           --concurrency N  Parallel probes, 1..={MAX_CONCURRENCY} (default {DEFAULT_CONCURRENCY})\n\
           --json           Emit machine-readable JSON\n\
           -h, --help       Show this help\n\n\
         Ports accept comma-separated values and ranges; at most {MAX_PORTS} unique ports.\n\
         Example: netprobe --timeout-ms 1200 --concurrency 16 example.com 80,443,8000-8005"
    );
}

fn resolve_host(host: &str) -> Result<Vec<SocketAddr>, String> {
    let mut addresses = BTreeSet::new();
    for address in (host, 0)
        .to_socket_addrs()
        .map_err(|error| format!("could not resolve {host:?}: {error}"))?
    {
        // Keep IPv6 flow/scope metadata; rebuilding from IpAddr loses the
        // interface scope required by link-local destinations.
        addresses.insert(address);
    }
    if addresses.is_empty() {
        return Err(format!("no addresses resolved for {host:?}"));
    }
    Ok(addresses.into_iter().collect())
}

fn classify_failures(saw_refused: bool, saw_timeout: bool, saw_other: bool) -> PortStatus {
    if saw_timeout {
        PortStatus::TimedOut
    } else if saw_refused && !saw_other {
        PortStatus::Closed
    } else {
        PortStatus::Unreachable
    }
}

fn probe_port(addresses: &[SocketAddr], port: u16, timeout: Duration) -> ProbeResult {
    let mut saw_refused = false;
    let mut saw_timeout = false;
    let mut saw_other = false;

    for ip in addresses {
        let mut address = *ip;
        address.set_port(port);
        let started = Instant::now();
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                drop(stream);
                return ProbeResult {
                    port,
                    status: PortStatus::Open,
                    address: Some(address),
                    latency_ms: Some(started.elapsed().as_millis()),
                };
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                saw_refused = true;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                saw_timeout = true;
            }
            Err(_) => saw_other = true,
        }
    }

    let status = classify_failures(saw_refused, saw_timeout, saw_other);
    ProbeResult {
        port,
        status,
        address: None,
        latency_ms: None,
    }
}

fn scan_ports(
    addresses: &[SocketAddr],
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
) -> Vec<ProbeResult> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(vec![None; ports.len()]);
    let workers = concurrency.min(ports.len()).max(1);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= ports.len() {
                    break;
                }
                let result = probe_port(addresses, ports[index], timeout);
                results.lock().expect("probe result mutex poisoned")[index] = Some(result);
            });
        }
    });

    results
        .into_inner()
        .expect("probe result mutex poisoned")
        .into_iter()
        .map(|result| result.expect("every scheduled probe must produce a result"))
        .collect()
}

fn json_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_control() => escaped.push(' '),
            character => escaped.push(character),
        }
    }
    escaped
}

fn print_json(host: &str, results: &[ProbeResult]) {
    println!("{{");
    println!("  \"host\": \"{}\",", json_escape(host));
    println!("  \"results\": [");
    for (index, result) in results.iter().enumerate() {
        let comma = if index + 1 == results.len() { "" } else { "," };
        let address = result
            .address
            .map(|value| format!("\"{value}\""))
            .unwrap_or_else(|| "null".to_owned());
        let latency = result
            .latency_ms
            .map(|value| value.to_string())
            .unwrap_or_else(|| "null".to_owned());
        println!(
            "    {{\"port\": {}, \"status\": \"{}\", \"address\": {}, \"latency_ms\": {}}}{}",
            result.port,
            result.status.as_str(),
            address,
            latency,
            comma
        );
    }
    println!("  ]");
    println!("}}");
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(config) = parse_config(args)? else {
        return Ok(());
    };
    let addresses = resolve_host(&config.host)?;
    let results = scan_ports(
        &addresses,
        &config.ports,
        config.timeout,
        config.concurrency,
    );

    if config.json {
        print_json(&config.host, &results);
    } else {
        println!(
            "NETPROBE  {}  ({} resolved address(es))",
            config.host,
            addresses.len()
        );
        println!("────────────────────────────────────────────────");
        for result in &results {
            match result.status {
                PortStatus::Open => println!(
                    "  OPEN        {:>5}   {:>4} ms   {}",
                    result.port,
                    result.latency_ms.unwrap_or_default(),
                    result.address.unwrap()
                ),
                PortStatus::Closed => println!("  closed      {:>5}", result.port),
                PortStatus::TimedOut => println!("  timed out   {:>5}", result.port),
                PortStatus::Unreachable => println!("  unreachable {:>5}", result.port),
            }
        }
        println!("────────────────────────────────────────────────");
        println!(
            "{} open / {} checked",
            results
                .iter()
                .filter(|result| result.status == PortStatus::Open)
                .count(),
            results.len()
        );
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(error) = run(&args) {
        eprintln!("netprobe: {error}");
        eprintln!("Run 'netprobe --help' for usage.");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, TcpListener};

    #[test]
    fn parses_ports_and_ranges_deduplicated_and_sorted() {
        assert_eq!(
            parse_ports("443,80,80,8000-8002").unwrap(),
            vec![80, 443, 8000, 8001, 8002]
        );
    }

    #[test]
    fn rejects_invalid_or_oversized_port_specs() {
        for spec in ["0", "80,", "90-80", "1-257", "abc", "65536"] {
            assert!(parse_ports(spec).is_err(), "accepted {spec}");
        }
    }

    #[test]
    fn enforces_timeout_and_concurrency_bounds() {
        assert!(parse_config(&["--timeout-ms".into(), "0".into(), "localhost".into()]).is_err());
        assert!(
            parse_config(&["--timeout-ms".into(), "10001".into(), "localhost".into()]).is_err()
        );
        assert!(parse_config(&["--concurrency".into(), "65".into(), "localhost".into()]).is_err());
        assert!(parse_config(&["--concurrency".into(), "0".into(), "localhost".into()]).is_err());
    }

    #[test]
    fn resolves_ipv4_and_ipv6_loopback() {
        assert!(resolve_host("127.0.0.1")
            .unwrap()
            .iter()
            .any(|address| address.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(resolve_host("::1")
            .unwrap()
            .iter()
            .any(|address| address.ip() == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn changing_port_preserves_ipv6_scope_metadata() {
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            0,
            7,
            3,
        ));
        let mut destination = scoped;
        destination.set_port(443);
        match destination {
            SocketAddr::V6(address) => {
                assert_eq!(address.port(), 443);
                assert_eq!(address.flowinfo(), 7);
                assert_eq!(address.scope_id(), 3);
            }
            SocketAddr::V4(_) => panic!("IPv6 address changed family"),
        }
    }

    #[test]
    fn mixed_address_failures_are_not_reported_as_fully_closed() {
        assert_eq!(classify_failures(true, false, false), PortStatus::Closed);
        assert_eq!(
            classify_failures(true, false, true),
            PortStatus::Unreachable
        );
        assert_eq!(classify_failures(true, true, false), PortStatus::TimedOut);
        assert_eq!(
            classify_failures(false, false, true),
            PortStatus::Unreachable
        );
    }

    #[test]
    fn detects_an_open_local_tcp_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let result = probe_port(
            &[SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
            port,
            Duration::from_millis(500),
        );
        assert_eq!(result.status, PortStatus::Open);
        assert_eq!(result.port, port);
        assert!(result.address.is_some());
    }

    #[test]
    fn concurrent_scan_returns_one_result_per_port_in_input_order() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let ports = vec![open_port, 1, 2];
        let results = scan_ports(
            &[SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
            &ports,
            Duration::from_millis(250),
            3,
        );
        assert_eq!(results.len(), ports.len());
        assert_eq!(
            results.iter().map(|result| result.port).collect::<Vec<_>>(),
            ports
        );
        assert_eq!(results[0].status, PortStatus::Open);
    }

    #[test]
    fn json_escape_handles_control_characters() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }
}
