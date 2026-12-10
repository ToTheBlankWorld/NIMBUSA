//! NIMBUSA SHIELD — traffic telemetry engine.
//!
//! Everything on this path is a `/proc` read, never a subprocess: the engine
//! ticks every few seconds and must cost effectively nothing. Kernel counters
//! are cumulative, so each collector keeps the previous reading and reports the
//! delta as a rate.
//!
//! Sources
//!   /proc/net/dev      per-interface rx/tx bytes and packets
//!   /proc/net/snmp     TCP PassiveOpens (connection creation), CurrEstab, AttemptFails
//!   /proc/net/sockstat socket pressure (inuse / tw / orphan)
//!   /proc/net/tcp[6]   live connections with their remote address and state
use crate::util::{epoch, is_private};
use std::collections::HashMap;
use std::fs;

/// A raw cumulative reading of the kernel counters.
#[derive(Clone, Debug, Default)]
pub struct RawCounters {
    pub t: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    /// Sum over docker bridge interfaces (docker0, br-*) — internal cloud traffic.
    pub br_rx_bytes: u64,
    pub br_tx_bytes: u64,
    pub passive_opens: u64,
    pub active_opens: u64,
    pub attempt_fails: u64,
    pub curr_estab: u64,
}

/// One derived telemetry sample: rates, not totals.
#[derive(Clone, Debug, Default)]
#[allow(dead_code)] // full telemetry surface; some fields consumed only by future signals
pub struct Sample {
    pub t: u64,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_pps: f64,
    pub tx_pps: f64,
    /// Docker bridge throughput, bits/sec (internal cloud traffic).
    pub internal_bps: f64,
    /// Accepted inbound connections per second (TCP PassiveOpens delta).
    pub conn_rate: f64,
    /// Failed connection attempts per second (TCP AttemptFails delta).
    pub conn_fail_rate: f64,
    pub established: u32,
    pub syn_recv: u32,
    pub time_wait: u32,
    /// Distinct public remote addresses currently connected.
    pub conn_sources: u32,
    /// Connections whose remote address is inside a private/container range.
    pub internal_conns: u32,
    pub sockets_inuse: u32,
}

fn read(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_default()
}

/// The uplink interface. Cached: the default route does not move during a run,
/// and resolving it is the only fork in this module.
pub fn primary_iface() -> String {
    use std::sync::OnceLock;
    static C: OnceLock<String> = OnceLock::new();
    C.get_or_init(|| {
        let o = crate::util::sh("ip route get 1.1.1.1 2>/dev/null");
        o.split_whitespace()
            .skip_while(|t| *t != "dev")
            .nth(1)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "eth0".into())
    })
    .clone()
}

fn is_docker_bridge(name: &str) -> bool {
    name == "docker0" || name.starts_with("br-")
}

/// Parse /proc/net/dev for the uplink and (separately) the docker bridges.
fn read_net_dev(iface: &str, c: &mut RawCounters) {
    for line in read("/proc/net/dev").lines().skip(2) {
        let (name, rest) = match line.split_once(':') {
            Some((a, b)) => (a.trim(), b),
            None => continue,
        };
        let f: Vec<u64> = rest
            .split_whitespace()
            .map(|x| x.parse().unwrap_or(0))
            .collect();
        if f.len() < 10 {
            continue;
        }
        // columns: rx bytes packets errs drop fifo frame compressed multicast, then tx bytes packets ...
        let (rxb, rxp, txb, txp) = (f[0], f[1], f[8], f[9]);
        if name == iface {
            c.rx_bytes = rxb;
            c.rx_packets = rxp;
            c.tx_bytes = txb;
            c.tx_packets = txp;
        } else if is_docker_bridge(name) {
            c.br_rx_bytes += rxb;
            c.br_tx_bytes += txb;
        }
    }
}

/// Per-interface cumulative counters from /proc/net/dev — every real NIC, not
/// just the uplink. Used by the live Traffic view, which must work with no
/// vnstat installed because these counters are always present in the kernel.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IfaceRaw {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

/// Derived per-interface live rates.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct IfaceStat {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_pps: f64,
    pub tx_pps: f64,
    pub up: bool,
}

/// Parse every interface row out of a /proc/net/dev body.
pub fn parse_all_ifaces(body: &str) -> Vec<IfaceRaw> {
    let mut v = Vec::new();
    for line in body.lines().skip(2) {
        let (name, rest) = match line.split_once(':') {
            Some((a, b)) => (a.trim(), b),
            None => continue,
        };
        let f: Vec<u64> = rest
            .split_whitespace()
            .map(|x| x.parse().unwrap_or(0))
            .collect();
        if f.len() < 10 {
            continue;
        }
        v.push(IfaceRaw {
            name: name.to_string(),
            rx_bytes: f[0],
            rx_packets: f[1],
            tx_bytes: f[8],
            tx_packets: f[9],
        });
    }
    v
}

pub fn all_ifaces() -> Vec<IfaceRaw> {
    parse_all_ifaces(&read("/proc/net/dev"))
}

/// Is the link carrying? `operstate == up`, or a driver that only reports
/// `carrier`. Loopback (no carrier file, operstate "unknown") reads as up.
pub fn iface_up(name: &str) -> bool {
    let oper = read(&format!("/sys/class/net/{}/operstate", name));
    let oper = oper.trim();
    if oper == "up" {
        return true;
    }
    if name == "lo" {
        return true;
    }
    read(&format!("/sys/class/net/{}/carrier", name)).trim() == "1"
}

/// Derive per-interface rates from two consecutive raw readings `dt` apart.
/// Loopback is dropped: it is not a NIC and only confuses the Traffic table.
pub fn iface_rates(prev: &[IfaceRaw], now: &[IfaceRaw], dt: f64) -> Vec<IfaceStat> {
    let pmap: std::collections::HashMap<&str, &IfaceRaw> =
        prev.iter().map(|r| (r.name.as_str(), r)).collect();
    let mut out = Vec::new();
    for n in now {
        if n.name == "lo" {
            continue;
        }
        let (rb, rp, tb, tp) = match pmap.get(n.name.as_str()) {
            Some(p) => (p.rx_bytes, p.rx_packets, p.tx_bytes, p.tx_packets),
            None => (n.rx_bytes, n.rx_packets, n.tx_bytes, n.tx_packets),
        };
        out.push(IfaceStat {
            name: n.name.clone(),
            rx_bytes: n.rx_bytes,
            tx_bytes: n.tx_bytes,
            rx_bps: rate(n.rx_bytes, rb, dt) * 8.0,
            tx_bps: rate(n.tx_bytes, tb, dt) * 8.0,
            rx_pps: rate(n.rx_packets, rp, dt),
            tx_pps: rate(n.tx_packets, tp, dt),
            up: iface_up(&n.name),
        });
    }
    out.sort_by(|a, b| {
        (b.rx_bps + b.tx_bps)
            .partial_cmp(&(a.rx_bps + a.tx_bps))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.name.cmp(&b.name))
    });
    out
}

/// /proc/net/snmp is two lines per protocol: a header of field names and a
/// matching line of values, so fields are looked up by name rather than index
/// (the set differs between kernels).
fn read_snmp(c: &mut RawCounters) {
    let s = read("/proc/net/snmp");
    let lines: Vec<&str> = s.lines().collect();
    let mut i = 0;
    while i + 1 < lines.len() {
        if lines[i].starts_with("Tcp:") && !lines[i + 1].starts_with("Tcp:") {
            i += 1;
            continue;
        }
        if lines[i].starts_with("Tcp:") {
            let keys: Vec<&str> = lines[i].split_whitespace().collect();
            let vals: Vec<&str> = lines[i + 1].split_whitespace().collect();
            for (k, v) in keys.iter().zip(vals.iter()) {
                let n = v.parse::<i64>().unwrap_or(0).max(0) as u64;
                match *k {
                    "PassiveOpens" => c.passive_opens = n,
                    "ActiveOpens" => c.active_opens = n,
                    "AttemptFails" => c.attempt_fails = n,
                    "CurrEstab" => c.curr_estab = n,
                    _ => {}
                }
            }
            return;
        }
        i += 1;
    }
}

fn read_sockstat() -> u32 {
    for l in read("/proc/net/sockstat").lines() {
        if let Some(rest) = l.strip_prefix("TCP: inuse ") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|x| x.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

/// Decode the little-endian hex address used by /proc/net/tcp ("0100007F:1F90").
fn hex_ipv4(field: &str) -> Option<String> {
    let addr = field.split(':').next()?;
    if addr.len() != 8 {
        return None;
    }
    let v = u32::from_str_radix(addr, 16).ok()?;
    let b = v.to_le_bytes();
    Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
}

/// Decode a /proc/net/tcp6 hex address (four little-endian u32 words)
/// into canonical IPv6 text. Shared with the inventory module.
pub fn hex_ipv6(field: &str) -> Option<String> {
    let addr = field.split(':').next()?;
    if addr.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in addr.as_bytes().chunks(8).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        let v = u32::from_str_radix(s, 16).ok()?;
        bytes[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    Some(std::net::Ipv6Addr::from(bytes).to_string())
}

/// Live connection census. Returns state counts plus the per-source connection
/// map, which the detector uses for connection-concentration signals.
#[derive(Default)]
pub struct ConnCensus {
    pub established: u32,
    pub syn_recv: u32,
    pub time_wait: u32,
    pub internal: u32,
    /// remote public IP -> live connection count
    pub by_source: HashMap<String, u32>,
    /// container/private remote IP -> live connection count
    pub internal_by_source: HashMap<String, u32>,
}

pub fn connections() -> ConnCensus {
    let mut c = ConnCensus::default();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let body = read(path);
        let rows: Vec<Vec<&str>> = body
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().collect())
            .filter(|f: &Vec<&str>| f.len() >= 4)
            .collect();
        // Local ports of LISTEN sockets. Inbound (accepted) sockets share
        // their local addr:port with a listener; outbound sockets sit on
        // ephemeral local ports. Counting outbound destinations as attacker
        // "sources" inflated the census with the server's own API calls.
        let listen_ports: std::collections::HashSet<u16> = rows
            .iter()
            .filter(|f| f[3] == "0A")
            .filter_map(|f| {
                f[1].rsplit(':')
                    .next()
                    .and_then(|p| u16::from_str_radix(p, 16).ok())
            })
            .collect();
        for f in &rows {
            let st = f[3];
            match st {
                "01" => c.established += 1,
                "03" => c.syn_recv += 1,
                "06" => c.time_wait += 1,
                "0A" => continue, // LISTEN sockets have no peer
                _ => {}
            }
            let local_port = f[1]
                .rsplit(':')
                .next()
                .and_then(|p| u16::from_str_radix(p, 16).ok());
            if !local_port.map(|p| listen_ports.contains(&p)).unwrap_or(false) {
                continue; // outbound socket: its remote is a destination, not a source
            }
            // IPv4 and IPv6 remotes both resolve to source keys now.
            let remote = hex_ipv4(f[2]).or_else(|| hex_ipv6(f[2]));
            if let Some(ip) = remote {
                if ip == "0.0.0.0" || ip == "::" {
                    continue;
                }
                if is_private(&ip) {
                    c.internal += 1;
                    *c.internal_by_source.entry(ip).or_insert(0) += 1;
                } else {
                    *c.by_source.entry(ip).or_insert(0) += 1;
                }
            }
        }
    }
    c
}

pub fn raw() -> RawCounters {
    let mut c = RawCounters {
        t: epoch(),
        ..Default::default()
    };
    read_net_dev(&primary_iface(), &mut c);
    read_snmp(&mut c);
    c
}

/// Counter deltas are only meaningful when they go up: a reboot, an interface
/// reset or a 32-bit counter wrap makes them go down, and reporting a negative
/// rate as a huge positive one would fake an attack. Those samples read as 0.
fn rate(now: u64, prev: u64, dt: f64) -> f64 {
    if now < prev || dt <= 0.0 {
        return 0.0;
    }
    (now - prev) as f64 / dt
}

/// Turn two consecutive raw readings plus a connection census into a Sample.
pub fn derive(prev: &RawCounters, now: &RawCounters, cc: &ConnCensus, inuse: u32) -> Sample {
    let dt = (now.t.saturating_sub(prev.t)) as f64;
    Sample {
        t: now.t,
        rx_bps: rate(now.rx_bytes, prev.rx_bytes, dt) * 8.0,
        tx_bps: rate(now.tx_bytes, prev.tx_bytes, dt) * 8.0,
        rx_pps: rate(now.rx_packets, prev.rx_packets, dt),
        tx_pps: rate(now.tx_packets, prev.tx_packets, dt),
        internal_bps: (rate(now.br_rx_bytes, prev.br_rx_bytes, dt)
            + rate(now.br_tx_bytes, prev.br_tx_bytes, dt))
            * 8.0,
        conn_rate: rate(now.passive_opens, prev.passive_opens, dt),
        conn_fail_rate: rate(now.attempt_fails, prev.attempt_fails, dt),
        established: cc.established,
        syn_recv: cc.syn_recv,
        time_wait: cc.time_wait,
        conn_sources: cc.by_source.len() as u32,
        internal_conns: cc.internal,
        sockets_inuse: inuse,
    }
}

/// One full tick: read the counters, census the connections, derive a sample.
pub fn tick(prev: &RawCounters) -> (RawCounters, Sample, ConnCensus) {
    let now = raw();
    let cc = connections();
    let inuse = read_sockstat();
    let s = derive(prev, &now, &cc, inuse);
    (now, s, cc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_proc_net_tcp_address() {
        assert_eq!(hex_ipv4("0100007F:1F90").as_deref(), Some("127.0.0.1"));
        assert_eq!(hex_ipv4("0F02000A:0050").as_deref(), Some("10.0.2.15"));
        assert_eq!(hex_ipv4("short:0050"), None);
    }

    #[test]
    fn decodes_proc_net_tcp6_address() {
        // 2001:db8::1 as four little-endian u32 words + port 8080 (1F90)
        assert_eq!(
            hex_ipv6("b80d0120000000000000000001000000:1F90").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(hex_ipv6("00000000000000000000000000000000:0000").as_deref(), Some("::"));
        assert_eq!(hex_ipv6("0100007F:1F90"), None);
    }

    #[test]
    fn rates_are_per_second() {
        let prev = RawCounters {
            t: 100,
            rx_bytes: 1_000,
            passive_opens: 10,
            ..Default::default()
        };
        let now = RawCounters {
            t: 110,
            rx_bytes: 11_000,
            passive_opens: 110,
            ..Default::default()
        };
        let s = derive(&prev, &now, &ConnCensus::default(), 0);
        assert_eq!(s.rx_bps, 1_000.0 * 8.0); // 10 kB over 10 s = 1 kB/s = 8 kbps
        assert_eq!(s.conn_rate, 10.0);
    }

    #[test]
    fn counter_reset_reads_as_zero_not_as_a_spike() {
        let prev = RawCounters {
            t: 100,
            rx_bytes: 5_000_000,
            ..Default::default()
        };
        let now = RawCounters {
            t: 105,
            rx_bytes: 12,
            ..Default::default()
        };
        assert_eq!(derive(&prev, &now, &ConnCensus::default(), 0).rx_bps, 0.0);
    }

    #[test]
    fn zero_interval_does_not_divide_by_zero() {
        let c = RawCounters {
            t: 100,
            rx_bytes: 10,
            ..Default::default()
        };
        let s = derive(&c, &c, &ConnCensus::default(), 0);
        assert!(s.rx_bps.is_finite() && s.rx_bps == 0.0);
    }

    #[test]
    fn bridge_interfaces_are_recognised() {
        assert!(is_docker_bridge("docker0"));
        assert!(is_docker_bridge("br-1a2b3c"));
        assert!(!is_docker_bridge("eth0"));
        assert!(!is_docker_bridge("vethabc"));
    }

    #[test]
    fn parses_every_interface_row() {
        let body = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  100      2    0    0    0     0          0         0      100      2    0    0    0     0       0          0
  eth0: 5000     40    0    0    0     0          0         0     2000     30    0    0    0     0       0          0";
        let v = parse_all_ifaces(body);
        assert_eq!(v.len(), 2);
        let eth = v.iter().find(|i| i.name == "eth0").unwrap();
        assert_eq!(eth.rx_bytes, 5000);
        assert_eq!(eth.tx_bytes, 2000);
        assert_eq!(eth.rx_packets, 40);
    }

    #[test]
    fn iface_rates_are_per_second_and_drop_loopback() {
        let prev = vec![
            IfaceRaw {
                name: "eth0".into(),
                rx_bytes: 1_000,
                tx_bytes: 500,
                rx_packets: 10,
                tx_packets: 5,
            },
            IfaceRaw {
                name: "lo".into(),
                ..Default::default()
            },
        ];
        let now = vec![
            IfaceRaw {
                name: "eth0".into(),
                rx_bytes: 11_000,
                tx_bytes: 2_500,
                rx_packets: 110,
                tx_packets: 25,
            },
            IfaceRaw {
                name: "lo".into(),
                rx_bytes: 9_999,
                ..Default::default()
            },
        ];
        let r = iface_rates(&prev, &now, 10.0);
        assert_eq!(r.len(), 1, "loopback is excluded");
        assert_eq!(r[0].name, "eth0");
        assert_eq!(r[0].rx_bps, 1_000.0 * 8.0); // 10kB / 10s = 1kB/s
        assert_eq!(r[0].tx_pps, 2.0);
    }

    #[test]
    fn a_new_interface_reports_zero_not_a_spike() {
        let now = vec![IfaceRaw {
            name: "eth0".into(),
            rx_bytes: 9_000_000,
            tx_bytes: 1_000,
            rx_packets: 100,
            tx_packets: 10,
        }];
        let r = iface_rates(&[], &now, 5.0);
        assert_eq!(r[0].rx_bps, 0.0);
        assert_eq!(r[0].tx_bps, 0.0);
    }
}
