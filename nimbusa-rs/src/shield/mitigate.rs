//! Mitigation engine — the part that actually touches the firewall.
//!
//! Two rules govern everything here.
//!
//! 1. **Temporary state is isolated.** Every automatic rule lives in the
//!    `NIMBUSA-DDOS` chain and the `nimbusa_ddos*` ipsets, which nothing else
//!    writes to. Rolling back is a flush of structures NIMBUSA owns, so a
//!    failed or half-applied mitigation can never damage the permanent
//!    blacklist, the whitelist, fail2ban's chains, or Docker's own rules.
//!
//! 2. **Nothing is applied that cannot expire.** Every ipset entry carries a
//!    kernel-side `timeout`, so even if the process is killed mid-incident the
//!    blocks drain by themselves. The recorded rule carries the incident id,
//!    the reason, the level and the expiry so the audit trail explains itself.
use super::detect::Suspect;
use crate::config::Config;
use crate::firewall;
use crate::paths;
use crate::util::{epoch, have, run_status, valid_ip_or_cidr, write_atomic};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// ipset holding individually blocked source addresses (kernel-timed).
pub const DDOS_SET: &str = "nimbusa_ddos";
/// ipset holding blocked networks when a flood is spread across a /24.
pub const DDOS_NET_SET: &str = "nimbusa_ddos_net";
/// The chain that holds every automatic rule. Nothing else writes to it.
pub const CHAIN: &str = "NIMBUSA-DDOS";
/// IPv6 mirrors: same layout over ip6tables + inet6 ipsets.
pub const DDOS6_SET: &str = "nimbusa_ddos6";
pub const DDOS6_NET_SET: &str = "nimbusa_ddos6_net";
pub const CHAIN6: &str = "NIMBUSA-DDOS6";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub enum Level {
    Observe = 0,
    RateLimit = 1,
    SourceScoring = 2,
    Filtering = 3,
    Aggressive = 4,
    Emergency = 5,
}

impl Level {
    pub fn from_u8(n: u8) -> Level {
        match n {
            1 => Level::RateLimit,
            2 => Level::SourceScoring,
            3 => Level::Filtering,
            4 => Level::Aggressive,
            5 => Level::Emergency,
            _ => Level::Observe,
        }
    }
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Observe => "L0 OBSERVE",
            Level::RateLimit => "L1 ADAPTIVE RATE LIMIT",
            Level::SourceScoring => "L2 SOURCE SCORING",
            Level::Filtering => "L3 TEMPORARY FILTERING",
            Level::Aggressive => "L4 AGGRESSIVE PROTECTION",
            Level::Emergency => "L5 EMERGENCY PROTECTION",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum RuleKind {
    RateLimit,
    ConnLimit,
    SynProtect,
    BlockIp,
    BlockNet,
    DockerGuard,
}

impl RuleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleKind::RateLimit => "rate-limit",
            RuleKind::ConnLimit => "conn-limit",
            RuleKind::SynProtect => "syn-protect",
            RuleKind::BlockIp => "block-ip",
            RuleKind::BlockNet => "block-net",
            RuleKind::DockerGuard => "docker-guard",
        }
    }
}

/// One automatic rule, as recorded on disk. Requirement: every automated rule
/// carries incident_id, reason, timestamp, expiration and mitigation level.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rule {
    pub incident_id: String,
    pub kind: RuleKind,
    /// IP, CIDR, or "-" for chain-wide rules.
    pub target: String,
    pub reason: String,
    pub level: u8,
    pub created: u64,
    pub expires: u64,
    /// False when the rule was recorded but the firewall refused it (or the
    /// process is not privileged). The UI shows this instead of claiming
    /// protection that does not exist.
    pub applied: bool,
}

impl Rule {
    pub fn expired(&self, now: u64) -> bool {
        self.expires != 0 && now >= self.expires
    }
    pub fn ttl_left(&self, now: u64) -> u64 {
        self.expires.saturating_sub(now)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RuleStore {
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub level: u8,
    #[serde(default)]
    pub updated: u64,
}

/// Result of one mitigation pass — what changed, and what was refused.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
    pub failed: Vec<String>,
}

#[allow(dead_code)]
impl Outcome {
    pub fn is_empty(&self) -> bool {
        self.applied.is_empty() && self.skipped.is_empty() && self.failed.is_empty()
    }
}

fn is_root() -> bool {
    static R: OnceLock<bool> = OnceLock::new();
    *R.get_or_init(|| crate::util::sh("id -u").trim() == "0")
}

/// Can mitigation actually be enforced on this box right now?
///
/// Binary presence is not enough: kernels without ipset/xt modules (some
/// container/WSL kernels, minimal images) have the tools but every rule
/// fails. Probe once per process with a throwaway ipset + chain, cleaned
/// up immediately (and kernel-expired within a minute even if interrupted).
pub fn capable() -> bool {
    static P: OnceLock<bool> = OnceLock::new();
    *P.get_or_init(|| {
        if !is_root() || !have("ipset") || !have("iptables") {
            return false;
        }
        let set = format!("nimbusa_probe{}", std::process::id() % 100_000);
        let (created, _) = run_status("ipset", &[
            "create", &set, "hash:ip", "family", "inet", "timeout", "60", "-exist",
        ]);
        let mut ok = created;
        if ok {
            let (added, _) = run_status("ipset", &["add", &set, "192.0.2.1", "timeout", "60", "-exist"]);
            ok = added;
            let _ = run_status("ipset", &["del", &set, "192.0.2.1"]);
        }
        let _ = run_status("ipset", &["destroy", &set]);
        ok
    })
}

fn ipt(args: &[&str]) -> (bool, String) {
    run_status("iptables", args)
}

fn ipt6(args: &[&str]) -> (bool, String) {
    run_status("ip6tables", args)
}

/// IPv6 mitigation probe (throwaway inet6 set + chain, cleaned up).
/// Independent of the IPv4 probe: plenty of kernels have one family only.
pub fn v6_capable() -> bool {
    static P: OnceLock<bool> = OnceLock::new();
    *P.get_or_init(|| {
        if !is_root() || !have("ipset") || !have("ip6tables") {
            return false;
        }
        let set = format!("nimbusa6probe{}", std::process::id() % 100_000);
        let chain = format!("NIMBUSA6PROBE{}", std::process::id() % 100_000);
        let (created, _) = run_status("ipset", &[
            "create", &set, "hash:ip", "family", "inet6", "timeout", "60", "-exist",
        ]);
        let mut ok = created;
        if ok {
            let (added, _) =
                run_status("ipset", &["add", &set, "2001:db8::1", "timeout", "60", "-exist"]);
            ok = added;
            let _ = run_status("ipset", &["del", &set, "2001:db8::1"]);
        }
        let _ = run_status("ipset", &["destroy", &set]);
        if ok {
            let (made, _) = ipt6(&["-N", &chain]);
            ok = made;
            if made {
                let _ = ipt6(&["-X", &chain]);
            }
        }
        ok
    })
}

/// Is `ip` inside the IPv6 CIDR `net` ("2001:db8::/32" or bare addr = /128)?
fn ip_in_v6_net(ip: &str, net: &str) -> bool {
    let (addr_s, prefix) = match net.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().unwrap_or(128)),
        None => (net, 128),
    };
    let (Ok(ipv), Ok(netv)) = (
        ip.parse::<std::net::Ipv6Addr>(),
        addr_s.parse::<std::net::Ipv6Addr>(),
    ) else {
        return false;
    };
    if prefix > 128 {
        return false;
    }
    let (a, b) = (u128::from(ipv), u128::from(netv));
    if prefix == 0 {
        return true;
    }
    (a >> (128 - prefix)) == (b >> (128 - prefix))
}

/// Addresses that must never be auto-blocked, whatever the score says.
/// The operator's own SSH source is in here for the same reason the whitelist
/// is: a DDoS response that locks the operator out of the box has made the
/// incident worse.
pub fn protected_addresses() -> Vec<String> {
    let mut v = firewall::whitelist_list();
    if let Ok(c) = std::env::var("SSH_CLIENT") {
        if let Some(ip) = c.split_whitespace().next().and_then(crate::util::valid_ip_any) {
            v.push(ip);
        }
    }
    if let Ok(c) = std::env::var("SSH_CONNECTION") {
        if let Some(ip) = c.split_whitespace().next().and_then(crate::util::valid_ip_any) {
            v.push(ip);
        }
    }
    v.push("127.0.0.1".into());
    v.sort();
    v.dedup();
    v
}

/// Whitelist / self-protection check. Returns Some(reason) when the address
/// must be left alone.
pub fn refuse_reason(ip: &str, protected: &[String], allow_v6: bool) -> Option<String> {
    let bare = ip.split('/').next().unwrap_or(ip);
    if crate::util::valid_ip6(bare).is_some() {
        if !allow_v6 {
            return Some(format!(
                "MITIGATION_SKIPPED_IPV6 {} (ip6tables/ipset inet6 unavailable on this host)",
                ip
            ));
        }
        if protected.iter().any(|w| w == ip || ip_in_v6_net(bare, w)) {
            return Some(format!("MITIGATION_SKIPPED_WHITELIST {}", ip));
        }
        if crate::util::is_private(bare) {
            return Some(format!("MITIGATION_SKIPPED_PRIVATE {}", ip));
        }
        return None;
    }
    if !valid_ip_or_cidr(ip) {
        return Some(format!("MITIGATION_SKIPPED_INVALID target '{}'", ip));
    }
    if protected.iter().any(|w| w == ip) {
        return Some(format!("MITIGATION_SKIPPED_WHITELIST {}", ip));
    }
    // a whitelisted /24 protects its members
    if protected
        .iter()
        .any(|w| w.ends_with("/24") && crate::util::slash24(ip) == *w)
    {
        return Some(format!("MITIGATION_SKIPPED_WHITELIST {} (network)", ip));
    }
    if crate::util::is_private(ip) {
        return Some(format!("MITIGATION_SKIPPED_PRIVATE {}", ip));
    }
    None
}

pub struct Mitigator {
    pub store: RuleStore,
    pub capable: bool,
    /// IPv6 enforcement available (probed independently of `capable`).
    pub v6_capable: bool,
    /// Set once the chain and ipsets exist.
    pub installed: bool,
}

impl Default for Mitigator {
    fn default() -> Self {
        Self::new()
    }
}

impl Mitigator {
    pub fn new() -> Self {
        Mitigator {
            store: load_store(),
            capable: capable(),
            v6_capable: v6_capable(),
            installed: false,
        }
    }

    pub fn level(&self) -> Level {
        Level::from_u8(self.store.level)
    }

    /// Create the ipsets and the chain, and hook the chain into INPUT and
    /// DOCKER-USER. Idempotent — safe to call on every start.
    pub fn install(&mut self) -> Outcome {
        let mut o = Outcome::default();
        if !self.capable {
            o.skipped.push(
                "not privileged or ipset/iptables missing — shield runs in observe-only mode"
                    .into(),
            );
            return o;
        }
        for (set, kind) in [(DDOS_SET, "hash:ip"), (DDOS_NET_SET, "hash:net")] {
            let (ok, err) = run_status(
                "ipset",
                &[
                    "create", set, kind, "family", "inet", "timeout", "300", "hashsize", "4096",
                    "maxelem", "65536", "-exist",
                ],
            );
            if !ok {
                o.failed.push(format!("ipset create {}: {}", set, err));
            }
        }
        // dedicated chain, so rollback never touches anyone else's rules.
        // NOT flushed here: re-installing must never silently drop live
        // rate/conn/SYN rules that the store still records as active.
        let _ = ipt(&["-N", CHAIN]);
        for parent in ["INPUT", "DOCKER-USER"] {
            if !ipt(&["-L", parent, "-n"]).0 {
                continue; // DOCKER-USER only exists when docker is installed
            }
            if !ipt(&["-C", parent, "-j", CHAIN]).0 {
                let (ok, err) = ipt(&["-I", parent, "1", "-j", CHAIN]);
                if ok {
                    o.applied.push(format!("{} -> {}", parent, CHAIN));
                } else {
                    o.failed.push(format!("hook {}: {}", parent, err));
                }
            }
        }
        // the two drop rules are the permanent floor of the chain; per-entry
        // TTL lives in the ipsets, so these never need to be removed.
        // Added only when missing, so re-install never duplicates them.
        for set in [DDOS_SET, DDOS_NET_SET] {
            let spec = ["-m", "set", "--match-set", set, "src", "-j", "DROP"];
            let mut check: Vec<&str> = vec!["-C", CHAIN];
            check.extend_from_slice(&spec);
            if ipt(&check).0 {
                continue;
            }
            let mut add: Vec<&str> = vec!["-A", CHAIN];
            add.extend_from_slice(&spec);
            let (ok, err) = ipt(&add);
            if !ok {
                o.failed.push(format!("drop rule for {}: {}", set, err));
            }
        }
        self.installed = o.failed.is_empty();
        if self.installed {
            o.applied
                .push(format!("{} + {} ready", DDOS_SET, DDOS_NET_SET));
        }
        // IPv6 mirror (independent): inet6 sets + ip6tables chain/hooks.
        // Failures here are reported but never un-install the IPv4 path.
        if self.v6_capable {
            let v6_failed_before = o.failed.len();
            for (set, kind) in [(DDOS6_SET, "hash:ip"), (DDOS6_NET_SET, "hash:net")] {
                let (ok, err) = run_status(
                    "ipset",
                    &[
                        "create", set, kind, "family", "inet6", "timeout", "300", "hashsize",
                        "4096", "maxelem", "65536", "-exist",
                    ],
                );
                if !ok {
                    o.failed.push(format!("ipset create {}: {}", set, err));
                }
            }
            let _ = ipt6(&["-N", CHAIN6]);
            for parent in ["INPUT", "DOCKER-USER"] {
                if !ipt6(&["-L", parent, "-n"]).0 {
                    continue;
                }
                if !ipt6(&["-C", parent, "-j", CHAIN6]).0 {
                    let (ok, err) = ipt6(&["-I", parent, "1", "-j", CHAIN6]);
                    if ok {
                        o.applied.push(format!("{} -> {}", parent, CHAIN6));
                    } else {
                        o.failed.push(format!("hook6 {}: {}", parent, err));
                    }
                }
            }
            for set in [DDOS6_SET, DDOS6_NET_SET] {
                let spec = ["-m", "set", "--match-set", set, "src", "-j", "DROP"];
                let mut check: Vec<&str> = vec!["-C", CHAIN6];
                check.extend_from_slice(&spec);
                if ipt6(&check).0 {
                    continue;
                }
                let mut add: Vec<&str> = vec!["-A", CHAIN6];
                add.extend_from_slice(&spec);
                let (ok, err) = ipt6(&add);
                if !ok {
                    o.failed.push(format!("drop rule6 for {}: {}", set, err));
                }
            }
            if o.failed.len() == v6_failed_before {
                o.applied
                    .push(format!("{} + {} ready (IPv6)", DDOS6_SET, DDOS6_NET_SET));
            }
        }
        o
    }

    /// Is the enforcement path present right now (not just recorded)?
    pub fn enforcing(&self) -> bool {
        if !self.capable {
            return false;
        }
        crate::util::run("ipset", &["list", "-n"])
            .lines()
            .any(|l| l.trim() == DDOS_SET)
            && crate::util::run("iptables", &["-S", CHAIN]).contains(DDOS_SET)
    }

    fn record(&mut self, r: Rule) {
        self.store
            .rules
            .retain(|x| !(x.kind == r.kind && x.target == r.target));
        self.store.rules.push(r);
    }

    /// Block one source for `ttl` seconds. Returns Err(reason) when refused.
    pub fn block_ip(
        &mut self,
        ip: &str,
        incident: &str,
        reason: &str,
        level: Level,
        ttl: u64,
        protected: &[String],
    ) -> Result<(), String> {
        if let Some(r) = refuse_reason(ip, protected, self.v6_capable) {
            return Err(r);
        }
        if self
            .store
            .rules
            .iter()
            .filter(|r| r.kind == RuleKind::BlockIp && !r.expired(epoch()))
            .count()
            >= 65_536
        {
            return Err("MITIGATION_SKIPPED_CAP block set full".into());
        }
        let now = epoch();
        let mut applied = false;
        if self.capable {
            let ttl_s = ttl.to_string();
            let set = if ip.contains(':') { DDOS6_SET } else { DDOS_SET };
            let (ok, err) =
                run_status("ipset", &["add", set, ip, "timeout", &ttl_s, "-exist"]);
            if !ok {
                return Err(format!("ipset add {}: {}", ip, err));
            }
            applied = true;
        }
        self.record(Rule {
            incident_id: incident.into(),
            kind: RuleKind::BlockIp,
            target: ip.into(),
            reason: reason.into(),
            level: level.as_u8(),
            created: now,
            expires: now + ttl,
            applied,
        });
        Ok(())
    }

    pub fn block_net(
        &mut self,
        net: &str,
        incident: &str,
        reason: &str,
        level: Level,
        ttl: u64,
        protected: &[String],
    ) -> Result<(), String> {
        let is_v6 = net.contains(':');
        let set = if is_v6 {
            if !self.v6_capable {
                return Err(format!(
                    "MITIGATION_SKIPPED_IPV6 network {} (ip6tables/ipset inet6 unavailable)",
                    net
                ));
            }
            let (addr, prefix_ok) = match net.split_once('/') {
                Some((a, p)) => (a, p.parse::<u32>().map(|n| n <= 128).unwrap_or(false)),
                None => (net, true),
            };
            if crate::util::valid_ip6(addr).is_none() || !prefix_ok {
                return Err(format!("MITIGATION_SKIPPED_INVALID network '{}'", net));
            }
            // never take out a network containing a protected v6 address
            for p in protected {
                let base = p.split('/').next().unwrap_or(p);
                if base.contains(':') && ip_in_v6_net(base, net) {
                    return Err(format!(
                        "MITIGATION_SKIPPED_WHITELIST {} contains protected {}",
                        net, p
                    ));
                }
            }
            DDOS6_NET_SET
        } else {
            if !valid_ip_or_cidr(net) {
                return Err(format!("MITIGATION_SKIPPED_INVALID network '{}'", net));
            }
            // never take out a network that contains a protected address
            for p in protected {
                let base = p.split('/').next().unwrap_or(p);
                if crate::util::slash24(base) == net {
                    return Err(format!(
                        "MITIGATION_SKIPPED_WHITELIST {} contains protected {}",
                        net, p
                    ));
                }
            }
            DDOS_NET_SET
        };
        let now = epoch();
        let mut applied = false;
        if self.capable {
            let ttl_s = ttl.to_string();
            let (ok, err) = run_status(
                "ipset",
                &["add", set, net, "timeout", &ttl_s, "-exist"],
            );
            if !ok {
                return Err(format!("ipset add {}: {}", net, err));
            }
            applied = true;
        }
        self.record(Rule {
            incident_id: incident.into(),
            kind: RuleKind::BlockNet,
            target: net.into(),
            reason: reason.into(),
            level: level.as_u8(),
            created: now,
            expires: now + ttl,
            applied,
        });
        Ok(())
    }

    /// Adaptive per-source rate limiting on the web ports. Tighter at higher
    /// levels; always leaves a burst allowance so ordinary browsing survives.
    pub fn rate_limit(&mut self, incident: &str, level: Level, cfg: &Config) -> Result<(), String> {
        let (rate, burst) = match level {
            Level::Emergency => ("15/second", "30"),
            Level::Aggressive => ("30/second", "60"),
            _ => ("60/second", "120"),
        };
        let now = epoch();
        let mut applied = false;
        if self.capable {
            self.clear_kind_rules(RuleKind::RateLimit);
            for port in ["80", "443"] {
                let name = format!("nimbusa{}", port);
                let (ok, err) = ipt(&[
                    "-I",
                    CHAIN,
                    "1",
                    "-p",
                    "tcp",
                    "--dport",
                    port,
                    "-m",
                    "hashlimit",
                    "--hashlimit-above",
                    rate,
                    "--hashlimit-burst",
                    burst,
                    "--hashlimit-mode",
                    "srcip",
                    "--hashlimit-name",
                    &name,
                    "--hashlimit-htable-expire",
                    "60000",
                    "-j",
                    "DROP",
                ]);
                if !ok {
                    return Err(format!("hashlimit :{}: {}", port, err));
                }
                applied = true;
            }
        }
        self.record(Rule {
            incident_id: incident.into(),
            kind: RuleKind::RateLimit,
            target: "-".into(),
            reason: format!("per-source HTTP(S) rate limit {} burst {}", rate, burst),
            level: level.as_u8(),
            created: now,
            expires: now + cfg.block_ttl_secs.max(120),
            applied,
        });
        Ok(())
    }

    /// Cap simultaneous connections per source address.
    pub fn conn_limit(&mut self, incident: &str, level: Level, cfg: &Config) -> Result<(), String> {
        let n = if level >= Level::Emergency {
            (cfg.connlimit / 2).max(5)
        } else {
            cfg.connlimit
        };
        let now = epoch();
        let mut applied = false;
        if self.capable {
            self.clear_kind_rules(RuleKind::ConnLimit);
            let ns = n.to_string();
            for port in ["80", "443"] {
                let (ok, err) = ipt(&[
                    "-I",
                    CHAIN,
                    "1",
                    "-p",
                    "tcp",
                    "--syn",
                    "--dport",
                    port,
                    "-m",
                    "connlimit",
                    "--connlimit-above",
                    &ns,
                    "--connlimit-mask",
                    "32",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "tcp-reset",
                ]);
                if !ok {
                    return Err(format!("connlimit :{}: {}", port, err));
                }
                applied = true;
            }
        }
        self.record(Rule {
            incident_id: incident.into(),
            kind: RuleKind::ConnLimit,
            target: "-".into(),
            reason: format!("max {} simultaneous connections per source", n),
            level: level.as_u8(),
            created: now,
            expires: now + cfg.block_ttl_secs.max(120),
            applied,
        });
        Ok(())
    }

    /// Half-open connection protection for SYN floods.
    pub fn syn_protect(
        &mut self,
        incident: &str,
        level: Level,
        cfg: &Config,
    ) -> Result<(), String> {
        let now = epoch();
        let mut applied = false;
        if self.capable {
            self.clear_kind_rules(RuleKind::SynProtect);
            let (ok, err) = ipt(&[
                "-I",
                CHAIN,
                "1",
                "-p",
                "tcp",
                "--syn",
                "-m",
                "limit",
                "--limit",
                "200/second",
                "--limit-burst",
                "400",
                "-j",
                "RETURN",
            ]);
            if !ok {
                return Err(format!("syn limit: {}", err));
            }
            let (ok2, err2) = ipt(&["-I", CHAIN, "2", "-p", "tcp", "--syn", "-j", "DROP"]);
            if !ok2 {
                let _ = ipt(&[
                    "-D",
                    CHAIN,
                    "-p",
                    "tcp",
                    "--syn",
                    "-m",
                    "limit",
                    "--limit",
                    "200/second",
                    "--limit-burst",
                    "400",
                    "-j",
                    "RETURN",
                ]);
                return Err(format!("syn drop: {}", err2));
            }
            applied = true;
        }
        self.record(Rule {
            incident_id: incident.into(),
            kind: RuleKind::SynProtect,
            target: "-".into(),
            reason: "SYN rate ceiling 200/s (burst 400)".into(),
            level: level.as_u8(),
            created: now,
            expires: now + cfg.block_ttl_secs.max(120),
            applied,
        });
        Ok(())
    }

    /// Remove the iptables rules of one kind from our chain (ipset entries are
    /// left to their kernel TTL).
    fn clear_kind_rules(&mut self, kind: RuleKind) {
        if !self.capable {
            return;
        }
        let spec = crate::util::run("iptables", &["-S", CHAIN]);
        let needle = match kind {
            RuleKind::RateLimit => "hashlimit",
            RuleKind::ConnLimit => "connlimit",
            RuleKind::SynProtect => "--syn",
            _ => return,
        };
        let mut all_ok = true;
        for line in spec.lines() {
            if !line.starts_with("-A ") || !line.contains(needle) {
                continue;
            }
            // `-A CHAIN <spec...>` -> `-D CHAIN <spec...>`: tokens after the
            // chain name are the rule spec, verbatim.
            let rest: Vec<String> = line
                .split_whitespace()
                .skip(2)
                .map(|s| s.to_string())
                .collect();
            let mut full: Vec<&str> = vec!["-D", CHAIN];
            full.extend(rest.iter().map(|s| s.as_str()));
            if !ipt(&full).0 {
                all_ok = false;
            }
        }
        // Only forget the recorded rules if the kernel rules actually went;
        // otherwise the store would claim a replacement while the old rule
        // still exists (the old code dropped "-p" and always failed here).
        if all_ok {
            self.store.rules.retain(|r| r.kind != kind);
        }
    }

    /// Drop everything NIMBUSA added. Permanent rules, the blacklist ipset,
    /// fail2ban and Docker's own chains are untouched by construction.
    pub fn rollback(&mut self) -> Outcome {
        let mut o = Outcome::default();
        if self.capable {
            let (ok, err) = ipt(&["-F", CHAIN]);
            if ok {
                o.applied.push(format!("flushed {}", CHAIN));
            } else {
                o.failed.push(format!("flush {}: {}", CHAIN, err));
            }
            // re-add the ipset drop floor so the chain stays wired for next time
            for set in [DDOS_SET, DDOS_NET_SET] {
                let _ = ipt(&[
                    "-A",
                    CHAIN,
                    "-m",
                    "set",
                    "--match-set",
                    set,
                    "src",
                    "-j",
                    "DROP",
                ]);
                let (fok, ferr) = run_status("ipset", &["flush", set]);
                if fok {
                    o.applied.push(format!("cleared {}", set));
                } else {
                    o.failed.push(format!("flush {}: {}", set, ferr));
                }
            }
            if self.v6_capable {
                let _ = ipt6(&["-F", CHAIN6]);
                for set in [DDOS6_SET, DDOS6_NET_SET] {
                    let _ = ipt6(&[
                        "-A", CHAIN6, "-m", "set", "--match-set", set, "src", "-j", "DROP",
                    ]);
                    let (fok, ferr) = run_status("ipset", &["flush", set]);
                    if fok {
                        o.applied.push(format!("cleared {}", set));
                    } else {
                        o.failed.push(format!("flush {}: {}", set, ferr));
                    }
                }
            }
        } else {
            o.skipped
                .push("not privileged — nothing to roll back".into());
        }
        let n = self.store.rules.len();
        self.store.rules.clear();
        self.store.level = 0;
        self.save();
        o.applied.push(format!("released {} automatic rules", n));
        o
    }

    /// Drop rules whose TTL has passed. The kernel already expired the ipset
    /// entries; this keeps the recorded state honest.
    pub fn prune(&mut self) -> usize {
        let now = epoch();
        let before = self.store.rules.len();
        let expired: Vec<Rule> = self
            .store
            .rules
            .iter()
            .filter(|r| r.expired(now))
            .cloned()
            .collect();
        for r in &expired {
            if !self.capable {
                continue;
            }
            match r.kind {
                RuleKind::BlockIp => {
                    let set = if r.target.contains(':') { DDOS6_SET } else { DDOS_SET };
                    let _ = run_status("ipset", &["del", set, &r.target]);
                }
                RuleKind::BlockNet => {
                    let set = if r.target.contains(':') { DDOS6_NET_SET } else { DDOS_NET_SET };
                    let _ = run_status("ipset", &["del", set, &r.target]);
                }
                _ => {}
            }
        }
        // iptables-kind rules have no kernel TTL of their own: when their
        // recorded TTL passes, the kernel rules must be removed too, or
        // they outlive their record until some later rollback flushes them.
        if self.capable {
            for kind in [RuleKind::RateLimit, RuleKind::ConnLimit, RuleKind::SynProtect] {
                if expired.iter().any(|r| r.kind == kind) {
                    self.clear_kind_rules(kind);
                }
            }
        }
        self.store.rules.retain(|r| !r.expired(now));
        if self.store.rules.len() != before {
            self.save();
        }
        before - self.store.rules.len()
    }

    pub fn active(&self) -> Vec<&Rule> {
        let now = epoch();
        self.store
            .rules
            .iter()
            .filter(|r| !r.expired(now))
            .collect()
    }

    pub fn blocked_count(&self) -> usize {
        self.active()
            .iter()
            .filter(|r| matches!(r.kind, RuleKind::BlockIp | RuleKind::BlockNet))
            .count()
    }

    pub fn has(&self, kind: RuleKind) -> bool {
        self.active().iter().any(|r| r.kind == kind)
    }

    pub fn save(&mut self) {
        self.store.updated = epoch();
        if let Ok(s) = serde_json::to_string_pretty(&self.store) {
            let _ = write_atomic(&paths::ddos("active_rules.json"), &s);
        }
    }

    /// Apply the mitigation appropriate to `target` level. Escalation is
    /// cumulative: level 4 keeps the level 1-3 protections in place.
    pub fn apply_level(
        &mut self,
        target: Level,
        incident: &str,
        suspects: &[Suspect],
        cfg: &Config,
    ) -> Outcome {
        let mut o = Outcome::default();
        if !cfg.mitigation_enabled {
            o.skipped.push("mitigation disabled in config".into());
            return o;
        }
        if target > Level::Observe && !self.installed && self.capable {
            let inst = self.install();
            o.failed.extend(inst.failed.clone());
            o.applied.extend(inst.applied.clone());
        }
        let protected = protected_addresses();

        if target >= Level::RateLimit {
            match self.rate_limit(incident, target, cfg) {
                Ok(_) => o.applied.push("adaptive rate limiting".into()),
                Err(e) => o.failed.push(e),
            }
        }
        if target >= Level::Filtering {
            // Only sources that scored high enough on their own evidence.
            let cut = if target >= Level::Emergency { 30 } else { 45 };
            // Cumulative across passes within the TTL window, not per-call:
            // rotating suspects must not be able to exceed the configured cap.
            let mut blocked = self
                .active()
                .iter()
                .filter(|r| r.kind == RuleKind::BlockIp)
                .count();
            for s in suspects.iter().filter(|s| s.score >= cut) {
                if blocked >= cfg.max_auto_blocks {
                    o.skipped.push(format!(
                        "block cap {} reached — remaining sources left to rate limiting",
                        cfg.max_auto_blocks
                    ));
                    break;
                }
                match self.block_ip(
                    &s.ip,
                    incident,
                    &s.reason,
                    target,
                    cfg.block_ttl_secs,
                    &protected,
                ) {
                    Ok(_) => blocked += 1,
                    Err(e) => o.skipped.push(e),
                }
            }
            if blocked > 0 {
                o.applied.push(format!(
                    "temporary filtering: {} sources ({}s TTL)",
                    blocked, cfg.block_ttl_secs
                ));
            }
        }
        if target >= Level::Aggressive {
            match self.conn_limit(incident, target, cfg) {
                Ok(_) => o.applied.push("connection limiting".into()),
                Err(e) => o.failed.push(e),
            }
            // a flood spread thinly across a /24 is cheaper to stop at the network
            for (net, members, _) in super::detect::network_suspects(suspects, 12) {
                match self.block_net(
                    &net,
                    incident,
                    &format!("{} distinct sources from this network", members),
                    target,
                    cfg.block_ttl_secs,
                    &protected,
                ) {
                    Ok(_) => o.applied.push(format!("network block {}", net)),
                    Err(e) => o.skipped.push(e),
                }
            }
        }
        if target >= Level::Emergency {
            match self.syn_protect(incident, target, cfg) {
                Ok(_) => o.applied.push("SYN flood protection".into()),
                Err(e) => o.failed.push(e),
            }
        }
        self.store.level = target.as_u8();
        self.save();
        o
    }
}

pub fn load_store() -> RuleStore {
    match std::fs::read_to_string(paths::ddos("active_rules.json")) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
        Err(_) => RuleStore::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suspect(ip: &str, score: u32) -> Suspect {
        Suspect {
            ip: ip.into(),
            requests: 900,
            rpm: 1800.0,
            connections: 40,
            score,
            reason: "test".into(),
        }
    }

    /// A mitigator with no privileges: it records intent but claims nothing.
    fn offline() -> Mitigator {
        Mitigator {
            store: RuleStore::default(),
            capable: false,
            v6_capable: false,
            installed: false,
        }
    }

    #[test]
    fn whitelisted_source_is_never_blocked() {
        let mut m = offline();
        let protected = vec!["203.0.113.5".to_string()];
        let err = m
            .block_ip(
                "203.0.113.5",
                "INC-1",
                "flood",
                Level::Filtering,
                300,
                &protected,
            )
            .unwrap_err();
        assert!(err.starts_with("MITIGATION_SKIPPED_WHITELIST"));
        assert!(m.store.rules.is_empty(), "no rule may be recorded either");
    }

    #[test]
    fn whitelisted_network_protects_its_members() {
        let mut m = offline();
        let protected = vec!["203.0.113.0/24".to_string()];
        assert!(m
            .block_ip(
                "203.0.113.99",
                "INC-1",
                "flood",
                Level::Filtering,
                300,
                &protected
            )
            .is_err());
    }

    #[test]
    fn network_block_refuses_to_swallow_a_protected_address() {
        let mut m = offline();
        let protected = vec!["45.66.77.10".to_string()];
        let err = m
            .block_net(
                "45.66.77.0/24",
                "INC-1",
                "flood",
                Level::Aggressive,
                300,
                &protected,
            )
            .unwrap_err();
        assert!(err.contains("contains protected"));
    }

    #[test]
    fn private_and_invalid_targets_are_refused() {
        let p: Vec<String> = vec![];
        assert!(refuse_reason("10.1.2.3", &p, false).unwrap().contains("PRIVATE"));
        assert!(refuse_reason("not-an-ip", &p, false).unwrap().contains("INVALID"));
        assert!(refuse_reason("1.2.3.4; reboot", &p, false)
            .unwrap()
            .contains("INVALID"));
        assert!(refuse_reason("8.8.8.8", &p, false).is_none());
    }

    #[test]
    fn ipv6_refusal_matrix() {
        let p: Vec<String> = vec!["2001:db8:1:2::/64".into()];
        // not capable -> honest refusal, never silent pretence
        assert!(refuse_reason("2001:db8:9::9", &p, false)
            .unwrap()
            .contains("IPV6"));
        // capable: private/ULA refused, whitelisted /64 member refused
        assert!(refuse_reason("fd00::9", &p, true).unwrap().contains("PRIVATE"));
        assert!(refuse_reason("2001:db8:1:2::5", &p, true)
            .unwrap()
            .contains("WHITELIST"));
        assert!(refuse_reason("2606:4700:4700::1111", &p, true).is_none());
        assert!(ip_in_v6_net("2001:db8:1:2::5", "2001:db8:1:2::/64"));
        assert!(!ip_in_v6_net("2001:db8:1:3::5", "2001:db8:1:2::/64"));
        assert!(ip_in_v6_net("2001:db8::1", "2001:db8::/32"));
    }

    #[test]
    fn recorded_rules_carry_the_full_audit_fields() {
        let mut m = offline();
        m.block_ip(
            "8.8.4.4",
            "NIMBUSA-DDOS-20260829-0001",
            "1800 req/min",
            Level::Filtering,
            300,
            &[],
        )
        .unwrap();
        let r = &m.store.rules[0];
        assert_eq!(r.incident_id, "NIMBUSA-DDOS-20260829-0001");
        assert_eq!(r.reason, "1800 req/min");
        assert_eq!(r.level, 3);
        assert!(r.created > 0);
        assert_eq!(r.expires, r.created + 300);
        assert!(!r.applied, "unprivileged run must not claim enforcement");
    }

    #[test]
    fn every_automatic_rule_has_a_ttl() {
        let mut m = offline();
        let cfg = Config::default();
        m.apply_level(Level::Emergency, "INC-9", &[suspect("9.9.9.9", 90)], &cfg);
        assert!(!m.store.rules.is_empty());
        for r in &m.store.rules {
            assert!(r.expires > r.created, "{:?} has no expiry", r.kind);
        }
    }

    #[test]
    fn expired_rules_are_pruned() {
        let mut m = offline();
        let now = epoch();
        m.store.rules.push(Rule {
            incident_id: "INC-1".into(),
            kind: RuleKind::BlockIp,
            target: "8.8.8.8".into(),
            reason: "old".into(),
            level: 3,
            created: now - 1000,
            expires: now - 1,
            applied: false,
        });
        m.store.rules.push(Rule {
            incident_id: "INC-1".into(),
            kind: RuleKind::BlockIp,
            target: "8.8.4.4".into(),
            reason: "fresh".into(),
            level: 3,
            created: now,
            expires: now + 600,
            applied: false,
        });
        assert_eq!(m.prune(), 1);
        assert_eq!(m.active().len(), 1);
        assert_eq!(m.active()[0].target, "8.8.4.4");
    }

    #[test]
    fn escalation_is_cumulative() {
        let cfg = Config::default();
        let mut m = offline();
        m.apply_level(Level::RateLimit, "INC-2", &[], &cfg);
        assert!(m.has(RuleKind::RateLimit));
        assert!(!m.has(RuleKind::ConnLimit));

        m.apply_level(Level::Aggressive, "INC-2", &[suspect("9.9.9.9", 90)], &cfg);
        assert!(m.has(RuleKind::RateLimit), "lower levels stay in place");
        assert!(m.has(RuleKind::ConnLimit));
        assert!(m.has(RuleKind::BlockIp));
    }

    #[test]
    fn low_scoring_sources_are_not_blocked() {
        let cfg = Config::default();
        let mut m = offline();
        m.apply_level(
            Level::Filtering,
            "INC-3",
            &[suspect("9.9.9.9", 22), suspect("8.8.8.8", 80)],
            &cfg,
        );
        let blocked: Vec<&str> = m
            .active()
            .iter()
            .filter(|r| r.kind == RuleKind::BlockIp)
            .map(|r| r.target.as_str())
            .collect();
        assert_eq!(blocked, vec!["8.8.8.8"]);
    }

    #[test]
    fn block_cap_is_respected() {
        let cfg = Config {
            max_auto_blocks: 3,
            ..Config::default()
        };
        let mut m = offline();
        let suspects: Vec<Suspect> = (0..50)
            .map(|i| suspect(&format!("45.0.0.{}", i + 1), 90))
            .collect();
        let o = m.apply_level(Level::Filtering, "INC-4", &suspects, &cfg);
        assert_eq!(
            m.active()
                .iter()
                .filter(|r| r.kind == RuleKind::BlockIp)
                .count(),
            3
        );
        assert!(o.skipped.iter().any(|s| s.contains("block cap")));
    }

    #[test]
    fn rollback_clears_recorded_state() {
        let cfg = Config::default();
        let mut m = offline();
        m.apply_level(Level::Aggressive, "INC-5", &[suspect("9.9.9.9", 90)], &cfg);
        assert!(!m.store.rules.is_empty());
        m.rollback();
        assert!(m.store.rules.is_empty());
        assert_eq!(m.store.level, 0);
    }

    #[test]
    fn disabled_mitigation_applies_nothing() {
        let cfg = Config {
            mitigation_enabled: false,
            ..Config::default()
        };
        let mut m = offline();
        let o = m.apply_level(Level::Emergency, "INC-6", &[suspect("9.9.9.9", 99)], &cfg);
        assert!(m.store.rules.is_empty());
        assert!(o.skipped.iter().any(|s| s.contains("disabled")));
    }

    #[test]
    fn levels_round_trip() {
        for n in 0..=5u8 {
            assert_eq!(Level::from_u8(n).as_u8(), n);
        }
        assert_eq!(Level::from_u8(99), Level::Observe);
    }
}
