//! Scriptable CLI. Every DDoS command reads a live snapshot from a
//! short-lived shield engine, so `nimbusa ddos status` reflects the real
//! detector, not a re-implementation. `--json` is available where a machine is
//! likely to consume the output.
use crate::config::Config;
use crate::firewall;
use crate::shield::engine::{self, Command as SC};
use crate::shield::simulate::Scenario;
use crate::shield::{audit, Shield};
use crate::system::*;
use crate::util::*;
use crate::{config, paths};
use std::cmp::Reverse;
use std::io;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help() {
    println!(
        "NIMBUSA {} — Autonomous Cloud DDoS Detection, Mitigation, Recovery & Security Control Center\n\
\n\
  (no args)                 launch the NIMBUSA SHIELD command center (TUI)\n\
\n\
CONTROL CENTER\n\
  status                    host + service + security summary\n\
  services                  containers, status, domains\n\
  ssh                       sshd policy + live sessions\n\
  users                     system users\n\
  ips [filter]              IP intelligence (attackers|banned|whitelist|new|logins|all)\n\
  attackers [N]             top SSH brute-force sources\n\
  ban|unban <ip>            fail2ban ban/unban\n\
  blacklist [add|del <x>]   permanent firewall blacklist\n\
  whitelist [add|del <x>]   protected whitelist (never auto-blocked)\n\
  geo <ip>                  country of an IP\n\
  health                    application/service health probe\n\
\n\
NIMBUSA SHIELD (ddos)\n\
  ddos status [--json]      live risk score, threat, posture\n\
  ddos score                just the number\n\
  ddos top [--json]         top sources / endpoints / networks now\n\
  ddos why                  full explainable breakdown of the current score\n\
  ddos incidents [--json]   recorded incidents\n\
  ddos incident <id>        one incident report\n\
  ddos baseline [reset]     learned normal traffic (reset relearns from scratch)
  alerts test               send a test alert webhook
  fleet serve [port]        fleet controller listener (incident ingest)\n\
  ddos policy               detection thresholds + mitigation policy\n\
  ddos mitigation           active automatic firewall rules\n\
  ddos recover              force rollback of automatic rules now\n\
  ddos enable | disable     arm / disarm the enforcement path\n\
  ddos daemon               run the headless SHIELD engine (used by systemd)\n\
  ddos simulate <kind> [--confirm-local-test] [--duration N]\n\
                            local-only synthetic attack (http-flood|distributed|\n\
                            burst|connection|internal|surge)\n\
  ddos export [file]        export incidents + audit as JSON\n\
\n\
AUDIT\n\
  audit verify              verify the tamper-evident incident chain\n\
  audit diagnose            explain exactly why verification passes/fails\n\
  audit migrate             seal an incompatible legacy chain, start a fresh one (auditable)\n\
  audit head                current chain head hash\n\
  audit log [N]             last N audit records\n\
\n\
CONFIG\n\
  config validate           check /etc/nimbusa/config.toml\n\
  config show               print the effective configuration\n\
  config init               write a default config if none exists\n\
\n\
USER MANAGEMENT\n\
  adduser <u> [pw] · sudo <u> · unsudo <u> · deluser <u> · activity <u>\n\
  access · grant <u> · revoke <u>\n\
\n\
  --help · --version",
        VERSION
    );
}

/// Run the shield engine until it has produced two real ticks, then read the
/// result. Used by the CLI so it reflects the real detector without needing
/// the daemon to already run. (The first tick is immediate but has a zero
/// sample delta; the second, one interval later, carries real rates.)
/// Fresh daemon/TUI status snapshot published by the owning engine, if any.
/// Lets one-shot CLI commands read live state instead of spawning a rival
/// engine (which would be lock-out observe-only anyway).
fn status_file_snapshot(cfg: &Config) -> Option<engine::ShieldSnapshot> {
    let p = std::path::Path::new(&paths::RUN).join("status.json");
    let m = std::fs::metadata(&p).ok()?;
    let modified = m.modified().ok()?;
    let age = epoch().saturating_sub(
        modified
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs(),
    );
    if age > cfg.sample_interval_secs * 3 + 10 {
        return None;
    }
    let s = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(&s).ok()
}

fn quick_snapshot(cfg: &Config) -> engine::ShieldSnapshot {
    if let Some(s) = status_file_snapshot(cfg) {
        return s;
    }
    let shield = Shield::spawn(cfg.clone());
    let (svcs, doms) = docker_snapshot();
    let hour: usize = sh("date +%H").parse().unwrap_or(12);
    shield.set_context(
        doms.iter().map(|(d, _)| d.clone()).collect(),
        svcs.iter()
            .map(|s| (s.name.clone(), s.status.clone()))
            .collect(),
        hour,
    );
    let budget = std::time::Duration::from_secs(10 + cfg.sample_interval_secs * 2);
    let start = std::time::Instant::now();
    let mut s = shield.read();
    while s.uptime_ticks < 2 && start.elapsed() < budget {
        std::thread::sleep(std::time::Duration::from_millis(100));
        s = shield.read();
    }
    shield.shutdown_and_wait(std::time::Duration::from_secs(5));
    s
}

pub fn run(args: &[String]) -> io::Result<()> {
    let loaded = Config::load();
    let cfg = loaded.config;
    match args[0].as_str() {
        "--help" | "-h" | "help" => help(),
        "--version" | "-V" | "version" => println!("NIMBUSA {}", VERSION),

        "status" => {
            let o = overview();
            let s = services();
            let up = s.iter().filter(|x| x.status.starts_with("Up")).count();
            let snap = quick_snapshot(&cfg);
            println!("NIMBUSA {} — {} ({})", VERSION, o.host, o.ip);
            println!(
                "  load {:.2} {:.2} {:.2} · ram {}/{}MB · disk {}%",
                o.load[0], o.load[1], o.load[2], o.mem_used, o.mem_total, o.disk_pct
            );
            println!(
                "  services {}/{} · domains {} · banned {} · blacklist {}",
                up,
                s.len(),
                domains().len(),
                firewall::f2b_count(),
                firewall::blacklist_list().len()
            );
            let (posture, _) = engine::posture(&snap);
            println!("  SHIELD {} · {}", posture, engine::status_line(&snap));
        }
        "services" => {
            for s in services() {
                println!(
                    "  {} {:<34}{:<26}{}",
                    if s.status.starts_with("Up") {
                        "●"
                    } else {
                        "○"
                    },
                    s.name,
                    s.status,
                    s.domain
                );
            }
        }
        "ips" => {
            let last = SUBS.len() - 1;
            let which = args
                .get(1)
                .map(|s| {
                    SUBS.iter()
                        .position(|x| x.eq_ignore_ascii_case(s))
                        .unwrap_or(last)
                })
                .unwrap_or(last);
            let reg = reg_update();
            let rows = if which == last {
                let mut v: Vec<_> = reg.iter().map(|(k, r)| (k.clone(), r.clone())).collect();
                v.sort_by_key(|(_, e)| Reverse(e.attempts));
                v
            } else {
                reg_filter(&reg, which)
            };
            println!(
                "  {} : {} IPs (tracked {})",
                SUBS[which],
                rows.len(),
                reg.len()
            );
            for (ip, e) in rows.iter().take(40) {
                println!(
                    "  {:<16}{:<14}{:>8}{:>6}  {:<10}{}",
                    ip,
                    e.country,
                    e.attempts,
                    e.logins,
                    status_of(e),
                    e.last
                );
            }
        }
        "attackers" => {
            let reg = reg_update();
            let mut v: Vec<_> = reg.iter().filter(|(_, e)| e.attempts > 0).collect();
            v.sort_by_key(|(_, e)| Reverse(e.attempts));
            for (ip, e) in v
                .iter()
                .take(args.get(1).and_then(|n| n.parse().ok()).unwrap_or(15))
            {
                println!("  {:>7} {:<16}{}", e.attempts, ip, e.country);
            }
        }
        "ban" if args.len() > 1 => println!("{}", firewall::ban(&args[1])),
        "unban" if args.len() > 1 => println!("{}", firewall::unban(&args[1])),
        "blacklist" => {
            if args.len() > 2 && args[1] == "add" {
                println!("{}", firewall::blacklist_add(&args[2]));
            } else if args.len() > 2 && args[1] == "del" {
                println!("{}", firewall::blacklist_del(&args[2]));
            } else {
                for x in firewall::blacklist_list() {
                    println!("  {}  {}", x, geo(x.split('/').next().unwrap_or(&x)));
                }
            }
        }
        "whitelist" => {
            if args.len() > 2 && args[1] == "add" {
                println!("{}", firewall::whitelist_add(&args[2]));
            } else if args.len() > 2 && args[1] == "del" {
                println!("{}", firewall::whitelist_del(&args[2]));
            } else {
                for x in firewall::whitelist_list() {
                    println!("  {}  {}", x, geo(x.split('/').next().unwrap_or(&x)));
                }
            }
        }
        "geo" if args.len() > 1 => println!("{}", geo(&args[1])),
        "ssh" => {
            let c = ssh_cfg();
            println!(
                "  root={} pass={} pubkey={} port={}",
                c.root, c.pass, c.pubkey, c.port
            );
            for s in sessions() {
                println!("  {}@{:<8}{:<16}({})", s.user, s.tty, s.from, s.country);
            }
        }
        "users" => {
            for u in users_list() {
                println!(
                    "  {:<12}{:<6} sudo={} live={} lock={} key={} {}",
                    u.user, u.uid, u.sudo, u.live, u.locked, u.key, u.last
                );
            }
        }
        "health" => {
            let (svcs, doms) = docker_snapshot();
            let r = crate::shield::health::collect(
                &doms.iter().map(|(d, _)| d.clone()).collect::<Vec<_>>(),
                &svcs
                    .iter()
                    .map(|s| (s.name.clone(), s.status.clone()))
                    .collect::<Vec<_>>(),
                &cfg,
            );
            println!("  overall: {}", r.overall().as_str());
            for c in &r.checks {
                println!("  {:<28} {:<12} {}", c.name, c.state.as_str(), c.detail);
            }
        }

        "ddos" => return ddos(&args[1..], &cfg),
        "fleet" => {
            match args.get(1).map(|s| s.as_str()) {
                Some("serve") => {
                    let port: u16 = args
                        .get(2)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(cfg.fleet_port);
                    return fleet_serve(&cfg, port);
                }
                _ => println!("nimbusa fleet: serve [port]  (controller listener; agents push via [fleet] push_url)"),
            }
        }
        "alerts" => return alerts_cmd(&args[1..], &cfg),
        "audit" => return audit_cmd(&args[1..]),
        "config" => return config_cmd(&args[1..], &loaded.warnings),

        "adduser" if args.len() > 1 => println!("{}", create_user(&args[1..].join(" "))),
        "sudo" if args.len() > 1 => println!("{}", grant_sudo(&args[1])),
        "unsudo" if args.len() > 1 => println!("{}", revoke_sudo(&args[1])),
        "deluser" if args.len() > 1 => println!("{}", del_user(&args[1])),
        "activity" if args.len() > 1 => println!("{}", user_activity(&args[1])),
        "access" => {
            println!(
                "root\n{}",
                sh(&format!("getent group {}", paths::ACCESS_GROUP))
                    .rsplit(':')
                    .next()
                    .unwrap_or("")
                    .split(',')
                    .filter(|u| !u.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
        "grant" if args.len() > 1 => println!("{}", grant_access(&args[1])),
        "revoke" if args.len() > 1 => println!("{}", revoke_access(&args[1])),

        other => {
            println!("nimbusa: unknown command '{}'. Try: nimbusa --help", other);
        }
    }
    Ok(())
}

fn has_flag(args: &[String], f: &str) -> bool {
    args.iter().any(|a| a == f)
}

fn ddos(args: &[String], cfg: &Config) -> io::Result<()> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    let json = has_flag(args, "--json");
    match sub {
        "status" => {
            let s = quick_snapshot(cfg);
            if json {
                println!("{}", status_json(&s));
            } else {
                let (posture, note) = engine::posture(&s);
                println!("NIMBUSA SHIELD — {} ({})", posture, note);
                println!("  {}", engine::status_line(&s));
                println!(
                    "  attack: {}   confidence: {}",
                    s.assessment.attack.as_str(),
                    s.assessment.confidence.as_str()
                );
                if !s.baseline_warm {
                    println!("  baseline: learning ({}%)", s.baseline_pct);
                }
                println!(
                    "  mitigation: {} active rule(s), {} sources blocked, level {}",
                    s.active_rules,
                    s.blocked_sources,
                    s.level.as_str()
                );
                if let Some(sc) = s.simulating {
                    println!("  ⚠ SIMULATION ACTIVE: {}", sc.as_str());
                }
            }
        }
        "score" => println!("{}", quick_snapshot(cfg).assessment.score),
        "why" => {
            let s = quick_snapshot(cfg);
            let a = &s.assessment;
            println!(
                "NIMBUSA SHIELD\n\nDDOS RISK SCORE: {}/100\nTHREAT: {}\nATTACK: {}\nCONFIDENCE: {}\n",
                a.score,
                a.threat.as_str(),
                a.attack.as_str(),
                a.confidence.as_str()
            );
            println!("REASONS:");
            for r in &a.reasons {
                println!("  + {}", r);
            }
            if let Some(d) = &a.damped {
                println!("\nFALSE-POSITIVE DAMPING:\n  {}", d);
            }
        }
        "top" => {
            let s = quick_snapshot(cfg);
            let a = &s.assessment;
            if json {
                println!("{}", top_json(a));
            } else {
                println!("TOP SOURCES");
                for (ip, n) in &a.top_sources {
                    println!("  {:<18} {:>8} req   {}", ip, n, geo(ip));
                }
                println!("TOP ENDPOINTS");
                for (ep, n) in &a.top_endpoints {
                    println!("  {:<40} {:>8} req", ep, n);
                }
                println!("TOP NETWORKS");
                for (net, n) in &a.top_networks {
                    println!("  {:<20} {:>8} req", net, n);
                }
            }
        }
        "incidents" => {
            let store = crate::shield::incident::load();
            if json {
                println!("{}", serde_json::to_string_pretty(&store.incidents).unwrap_or_default());
            } else if store.incidents.is_empty() {
                println!("no incidents recorded");
            } else {
                for i in store.incidents.iter().rev().take(30) {
                    println!(
                        "  {}  {:<24} score {:>3} {:<9} {}s down, {:.2}% avail  {}",
                        i.id,
                        i.attack.as_str(),
                        i.peak_score,
                        i.severity.as_str(),
                        i.downtime_secs,
                        i.availability_pct(),
                        if i.simulated { "[SIM]" } else { "" }
                    );
                }
            }
        }
        "incident" if args.len() > 1 => {
            let store = crate::shield::incident::load();
            match store.incidents.iter().find(|i| i.id == args[1]) {
                Some(i) => {
                    if has_flag(args, "--html") {
                        let html = html_report(i);
                        match args.iter().skip(2).find(|a| !a.starts_with("--")) {
                            Some(path) => {
                                std::fs::write(path, &html)?;
                                println!("HTML report written to {}", path);
                            }
                            None => print!("{html}"),
                        }
                    } else {
                        print_incident(i);
                    }
                }
                None => println!("no such incident: {}", args[1]),
            }
        }
        "baseline" => {
            if args.get(1).map(|s| s.as_str()) == Some("reset") {
                // Through a real engine so a running daemon/TUI cannot just
                // re-save its in-memory baseline over the reset.
                let shield = Shield::spawn(cfg.clone());
                shield.command(SC::ResetBaseline);
                let start = std::time::Instant::now();
                let mut done = false;
                while start.elapsed() < std::time::Duration::from_secs(6) {
                    let s = shield.read();
                    if s.state_locked {
                        println!("baseline reset ignored: another shield engine owns the state files");
                        done = true;
                        break;
                    }
                    if s.uptime_ticks >= 1 && s.baseline.samples == 0 {
                        done = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                shield.shutdown_and_wait(std::time::Duration::from_secs(5));
                if done && !shield.read().state_locked {
                    println!("baseline reset — shield relearning normal traffic (scoring resumes when warm)");
                }
                return Ok(());
            }
            let b = crate::shield::baseline::Baseline::load();
            println!("NIMBUSA SHIELD baseline (samples: {})", b.samples);
            println!("  request rate   {:.2} req/s  ± {:.2}", b.rps.mean, b.rps.sd());
            println!(
                "  inbound        {} ± {}",
                human_bps(b.rx_bps.mean),
                human_bps(b.rx_bps.sd())
            );
            println!("  packets        {:.0}/s ± {:.0}", b.pps.mean, b.pps.sd());
            println!("  conn rate      {:.2}/s ± {:.2}", b.conn_rate.mean, b.conn_rate.sd());
            println!("  established    {:.0} ± {:.0}", b.established.mean, b.established.sd());
            println!("  sources        {:.0} ± {:.0}", b.sources.mean, b.sources.sd());
            println!("  error rate     {:.1}%", b.error_rate.mean * 100.0);
            println!("  latency        {:.0} ms", b.latency_ms.mean);
            println!("  frozen ticks   {} (samples ignored during attacks)", b.frozen_ticks);
        }
        "policy" => {
            println!("NIMBUSA SHIELD policy");
            println!("  detection window     {} s", cfg.window_seconds);
            println!(
                "  score bands          ELEVATED {} · SUSPICIOUS {} · ATTACK {} · CRITICAL {}",
                cfg.score_elevated, cfg.score_suspicious, cfg.score_attack, cfg.score_critical
            );
            println!("  baseline warmup      {} samples, freeze at score {}", cfg.baseline_warmup_samples, cfg.baseline_freeze_score);
            println!("  mitigation           {}", if cfg.mitigation_enabled { "ENABLED" } else { "disabled" });
            println!("  block TTL            {} s", cfg.block_ttl_secs);
            println!("  max auto-blocks      {}", cfg.max_auto_blocks);
            println!("  conn limit           {} per source", cfg.connlimit);
            println!("  recovery             {} healthy samples, {} s cooldown", cfg.recovery_healthy_samples, cfg.cooldown_secs);
            println!("  audit                {}", if cfg.audit_enabled { "ENABLED (hash chain)" } else { "disabled" });
            println!("  alerts               {} (cooldown {}s)", if cfg.alerts_enabled { "ENABLED" } else { "disabled" }, cfg.alerts_cooldown_secs);
            println!("  metrics              {} (127.0.0.1:{})", if cfg.metrics_enabled { "ENABLED" } else { "disabled" }, cfg.metrics_port);
            println!("  upstream escalate    {} after {}s sustained volumetric", if cfg.upstream_escalate_cmd.trim().is_empty() { "disabled" } else { "ENABLED" }, cfg.upstream_escalate_after_secs);
            println!("  fleet push           {}", if cfg.fleet_push_url.trim().is_empty() { "disabled" } else { "ENABLED" });
        }
        "mitigation" => {
            let store = crate::shield::mitigate::load_store();
            let now = epoch();
            let active: Vec<_> = store.rules.iter().filter(|r| !r.expired(now)).collect();
            if active.is_empty() {
                println!("no active automatic mitigation");
            } else {
                println!("active NIMBUSA automatic rules (level {}):", store.level);
                for r in active {
                    println!(
                        "  {:<12} {:<20} L{} ttl {:>4}s  {}  [{}]",
                        r.kind.as_str(),
                        r.target,
                        r.level,
                        r.ttl_left(now),
                        r.reason,
                        r.incident_id
                    );
                }
            }
        }
        "recover" => {
            let shield = Shield::spawn(cfg.clone());
            shield.command(SC::ForceRecover);
            std::thread::sleep(std::time::Duration::from_millis(300));
            shield.shutdown_and_wait(std::time::Duration::from_secs(5));
            println!("forced rollback of automatic rules — permanent rules untouched");
        }
        "enable" => {
            // Route through a real engine so the change is audited and the
            // single-writer lock is honoured (a fresh Mitigator here used to
            // flush the chain behind the running engine's back).
            let shield = Shield::spawn(cfg.clone());
            shield.command(SC::Enable);
            std::thread::sleep(std::time::Duration::from_millis(800));
            let s = shield.read();
            shield.shutdown_and_wait(std::time::Duration::from_secs(5));
            if s.state_locked {
                println!("enable ignored: another shield engine owns the state files");
            } else if s.enforcing {
                println!("shield enforcement armed");
            } else if s.capable {
                println!("shield enforcement requested — see audit log for details");
            } else {
                println!("note: not privileged or ipset/iptables missing — observe-only");
            }
        }
        "disable" => {
            let shield = Shield::spawn(cfg.clone());
            shield.command(SC::Disable);
            std::thread::sleep(std::time::Duration::from_millis(800));
            let s = shield.read();
            shield.shutdown_and_wait(std::time::Duration::from_secs(5));
            if s.state_locked {
                println!("disable ignored: another shield engine owns the state files");
            } else {
                println!("shield automatic rules released (permanent firewall untouched)");
            }
        }
        "daemon" => return daemon(cfg),
        "simulate" if args.len() > 1 => return simulate(&args[1..], cfg),
        "export" => {
            let store = crate::shield::incident::load();
            let v = audit::verify();
            let out = serde_json::json!({
                "product": "NIMBUSA",
                "version": VERSION,
                "exported_at": now_str(),
                "audit": { "verified": v.ok, "records": v.records, "head": v.head },
                "incidents": store.incidents,
            });
            let text = serde_json::to_string_pretty(&out).unwrap_or_default();
            match args.get(1).filter(|a| !a.starts_with("--")) {
                Some(path) => {
                    std::fs::write(path, &text)?;
                    println!("exported to {}", path);
                }
                None => println!("{}", text),
            }
        }
        _ => println!("nimbusa ddos: try status|score|why|top|incidents|incident <id>|baseline|policy|mitigation|recover|enable|disable|simulate <kind>|export"),
    }
    Ok(())
}

#[cfg(unix)]
static SIGHUP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(unix)]
extern "C" fn on_sighup(_sig: i32) {
    SIGHUP.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Headless engine (systemd `nimbusa-shield.service`). Runs the full pipeline
/// forever, refreshing the docker/traefik context every few seconds. It owns
/// the shared /var/lib/nimbusa state (single-writer lock); CLI/TUI engines
/// beside it observe only. Config edits reload live (file mtime watch +
/// SIGHUP). Never exits on its own; never disables the firewall.
fn daemon(cfg: &Config) -> io::Result<()> {
    println!("NIMBUSA SHIELD daemon starting — {}", now_str());
    #[cfg(unix)]
    unsafe {
        libc::signal(
            libc::SIGHUP,
            on_sighup as *const () as libc::sighandler_t,
        );
    }
    let shield = Shield::spawn(cfg.clone());
    if cfg.metrics_enabled {
        let sh2 = shield.clone();
        let port = cfg.metrics_port;
        std::thread::spawn(move || serve_metrics(sh2, port));
    }
    let mut interval = cfg.sample_interval_secs.max(1);
    let mut stamp = Config::stamp();
    let mut last_ctx = 0u64;
    loop {
        // sleep in 1s chunks so config reloads are picked up promptly
        let mut slept = 0u64;
        while slept < interval {
            slept += 1;
            std::thread::sleep(std::time::Duration::from_secs(1));
            #[cfg(unix)]
            let hup = SIGHUP.swap(false, std::sync::atomic::Ordering::SeqCst);
            #[cfg(not(unix))]
            let hup = false;
            let cur = Config::stamp();
            if hup || (cur.is_some() && stamp.is_some() && cur != stamp) {
                let fresh = Config::load().config;
                interval = fresh.sample_interval_secs.max(1);
                stamp = cur;
                shield.command(SC::ReloadConfig(fresh));
                println!("config reloaded — {}", now_str());
            }
        }
        let now = epoch();
        // refresh docker/traefik context at most every 15 s (it forks docker)
        if now.saturating_sub(last_ctx) >= 15 {
            let (svcs, doms) = docker_snapshot();
            let hour: usize = sh("date +%H").parse().unwrap_or(12);
            shield.set_context(
                doms.iter().map(|(d, _)| d.clone()).collect(),
                svcs.iter()
                    .map(|s| (s.name.clone(), s.status.clone()))
                    .collect(),
                hour,
            );
            last_ctx = now;
        }
    }
}

fn simulate(args: &[String], cfg: &Config) -> io::Result<()> {
    if args[0] == "stop" {
        println!("no persistent simulation to stop from the CLI (use the TUI Shield tab for live control)");
        return Ok(());
    }
    let scenario = match Scenario::parse(&args[0]) {
        Some(s) => s,
        None => {
            println!("unknown scenario '{}'. try: http-flood|distributed|burst|connection|internal|surge", args[0]);
            return Ok(());
        }
    };
    if scenario.needs_confirm() && !has_flag(args, "--confirm-local-test") {
        println!(
            "'{}' is a higher-volume synthetic test. Re-run with --confirm-local-test to proceed.\n(This never sends traffic to anyone — it injects synthetic telemetry into the local detector.)",
            scenario.as_str()
        );
        return Ok(());
    }
    let duration: u64 = args
        .iter()
        .position(|a| a == "--duration")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);

    println!("NIMBUSA SHIELD — LOCAL SIMULATION (synthetic telemetry only)");
    println!("scenario: {}  ({})", scenario.as_str(), scenario.describe());
    println!(
        "running ~{}s — watch the score climb and mitigation engage:\n",
        duration
    );

    let shield = Shield::spawn(cfg.clone());
    let (svcs, doms) = docker_snapshot();
    let hour: usize = sh("date +%H").parse().unwrap_or(12);
    shield.set_context(
        doms.iter().map(|(d, _)| d.clone()).collect(),
        svcs.iter()
            .map(|s| (s.name.clone(), s.status.clone()))
            .collect(),
        hour,
    );
    shield.command(SC::Simulate(scenario));
    let interval = cfg.sample_interval_secs.max(1);
    let steps = (duration / interval).max(6);
    for i in 0..steps {
        std::thread::sleep(std::time::Duration::from_secs(interval));
        let s = shield.read();
        let (posture, _) = engine::posture(&s);
        println!(
            "  t+{:>3}s  score {:>3}/100  {:<10} {:<16} {:<12} rps {:>5}  blocked {}",
            (i + 1) * interval,
            s.assessment.score,
            s.assessment.threat.as_str(),
            s.assessment.attack.as_str(),
            posture,
            s.assessment.metrics.rps as u64,
            s.blocked_sources
        );
        // stop the attack ~2/3 through so recovery is visible
        if i == steps * 2 / 3 {
            shield.command(SC::StopSimulation);
            println!("  --- attack stopped, observing recovery ---");
        }
    }
    let s = shield.read();
    println!("\nfinal posture: {}", engine::posture(&s).0);
    if let Some(inc) = s.recent_incidents.first() {
        println!(
            "incident recorded: {} (nimbusa ddos incident {})",
            inc.id, inc.id
        );
    }
    shield.shutdown_and_wait(std::time::Duration::from_secs(5));
    Ok(())
}

fn print_incident(i: &crate::shield::incident::Incident) {
    println!(
        "═══ {} ═══{}",
        i.id,
        if i.simulated { "  [SIMULATION]" } else { "" }
    );
    println!("attack        {}", i.attack.as_str());
    println!(
        "severity      {} (peak score {})",
        i.severity.as_str(),
        i.peak_score
    );
    println!("confidence    {}", i.confidence);
    println!("started       {}", i.started_time);
    if !i.ended_time.is_empty() {
        println!("ended         {}", i.ended_time);
    }
    println!("duration      {}", dur_str(i.duration_secs));
    println!("peak req/s    {:.0}", i.peak_rps);
    println!("peak inbound  {}", human_bps(i.peak_bps));
    println!(
        "sources       {}  ({} networks)",
        i.source_count, i.network_count
    );
    println!("target        {} {}", i.target_domain, i.target_endpoint);
    println!("blocked       {} sources", i.blocked_sources);
    println!("detection     {}s", i.detection_secs);
    println!("mitigation    {}s", i.mitigation_secs);
    println!("recovery      {}s", i.recovery_secs);
    println!("downtime      {}s", i.downtime_secs);
    println!("availability  {:.3}%", i.availability_pct());
    println!("recovery      {}", i.recovery_state);
    println!("audit hash    {}", i.audit_hash);
    println!("\nWHY DETECTED:");
    for r in &i.reasons {
        println!("  + {}", r);
    }
    println!("\nMITIGATION:");
    for m in &i.mitigations {
        println!("  ✓ {}", m);
    }
    println!("\nTIMELINE:");
    for e in &i.timeline {
        println!("  {}  {:<12} {}", e.time, e.kind, e.detail);
    }
}

fn audit_cmd(args: &[String]) -> io::Result<()> {
    match args.first().map(|s| s.as_str()).unwrap_or("verify") {
        "verify" => {
            let v = audit::verify();
            if v.ok {
                println!("✓ audit chain VERIFIED — {} records intact", v.records);
                println!("  head: {}", v.head);
            } else {
                println!("✗ audit chain TAMPERED");
                println!("  {}", v.reason);
                if let Some(seq) = v.broken_at {
                    println!("  first broken record: seq {}", seq);
                }
                std::process::exit(2);
            }
        }
        "head" => println!("{}", audit::verify().head),
        "diagnose" => {
            let v = audit::verify();
            if v.ok {
                println!("✓ chain verifies — {} records, head {}", v.records, v.head);
            } else {
                println!("✗ chain does NOT verify");
                println!("  reason : {}", v.reason);
                if let Some(seq) = v.broken_at {
                    println!("  broken : seq {}", seq);
                }
                println!("  records verified before the break: {}", v.records);
                println!(
                    "\n  If this followed a NIMBUSA version/format change (not a real edit),\n  seal the old chain auditably with:  nimbusa audit migrate"
                );
            }
        }
        "migrate" => match audit::migrate() {
            Ok(msg) => println!("✓ {}", msg),
            Err(e) => {
                println!("migration not performed: {}", e);
                std::process::exit(2);
            }
        },
        "log" => {
            let n: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
            let path = audit::LocalHashChainSink::default_path();
            match std::fs::read_to_string(&path) {
                Ok(body) => {
                    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
                    for l in lines.iter().rev().take(n).rev() {
                        if let Ok(r) = serde_json::from_str::<audit::Record>(l) {
                            println!(
                                "  #{:<4} {}  {:<11} {:<26} {:<9} {}",
                                r.seq, r.time, r.event_type, r.incident_id, r.severity, r.action
                            );
                        }
                    }
                }
                Err(_) => println!("no audit chain yet"),
            }
        }
        _ => println!("nimbusa audit: verify | diagnose | migrate | head | log [N]"),
    }
    Ok(())
}

fn config_cmd(args: &[String], warnings: &[String]) -> io::Result<()> {
    match args.first().map(|s| s.as_str()).unwrap_or("validate") {
        "validate" => {
            let path = paths::config_file();
            if !path.exists() {
                println!(
                    "no config file at {} — defaults in use (all valid)",
                    path.display()
                );
                return Ok(());
            }
            if warnings.is_empty() {
                println!("✓ {} is valid", path.display());
            } else {
                println!("⚠ {} loaded with corrections:", path.display());
                for w in warnings {
                    println!("  - {}", w);
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Ok(m) = std::fs::metadata(&path) {
                    if m.mode() & 0o022 != 0 {
                        println!(
                            "⚠ {} is group/world-writable (mode {:o}) — audit.anchor_cmd runs via sh as root; chmod 0640 {}",
                            path.display(),
                            m.mode() & 0o777,
                            path.display()
                        );
                    }
                }
            }
        }
        "show" => print!("{}", config::Config::load().config.to_toml()),
        "init" => {
            let path = paths::config_file();
            if path.exists() {
                println!(
                    "config already exists at {} (not overwritten)",
                    path.display()
                );
            } else {
                let _ = write_atomic(&path, &Config::default().to_toml());
                println!("wrote default config to {}", path.display());
            }
        }
        _ => println!("nimbusa config: validate | show | init"),
    }
    Ok(())
}

// ------------------------------------------------------------------ json out
fn status_json(s: &engine::ShieldSnapshot) -> String {
    let a = &s.assessment;
    serde_json::json!({
        "score": a.score,
        "threat": a.threat.as_str(),
        "attack": a.attack.as_str(),
        "confidence": a.confidence.as_str(),
        "posture": engine::posture(s).0,
        "recovery_state": s.recovery.state.as_str(),
        "enforcing": s.enforcing,
        "capable": s.capable,
        "baseline_warm": s.baseline_warm,
        "baseline_pct": s.baseline_pct,
        "metrics": {
            "rps": a.metrics.rps,
            "rps_baseline": a.metrics.rps_base,
            "rx_bps": a.metrics.rx_bps,
            "sources": a.metrics.sources,
            "networks": a.metrics.networks,
            "established": a.metrics.established,
            "top_endpoint": a.metrics.top_endpoint,
            "top_endpoint_share": a.metrics.top_endpoint_share,
            "error_rate": a.metrics.error_rate,
            "health": a.metrics.health_state,
        },
        "mitigation": {
            "level": s.level.as_str(),
            "active_rules": s.active_rules,
            "blocked_sources": s.blocked_sources,
        },
        "reasons": a.reasons,
        "simulating": s.simulating.map(|x| x.as_str()),
        "audit": { "verified": s.audit_verified, "records": s.audit_records, "head": s.audit_head },
    })
    .to_string()
}

fn top_json(a: &crate::shield::detect::Assessment) -> String {
    serde_json::json!({
        "sources": a.top_sources,
        "endpoints": a.top_endpoints,
        "networks": a.top_networks,
        "user_agents": a.top_uas,
        "suspects": a.suspects,
    })
    .to_string()
}

fn alerts_cmd(args: &[String], cfg: &Config) -> io::Result<()> {
    match args.first().map(|s| s.as_str()).unwrap_or("test") {
        "test" => {
            let a = crate::shield::alerts::Alert {
                kind: "TEST".into(),
                incident_id: "-".into(),
                severity: "NORMAL".into(),
                attack: "NONE".into(),
                score: 0,
                detail: "NIMBUSA alert delivery test".into(),
            };
            match crate::shield::alerts::send_blocking(cfg, &a) {
                Ok(m) => println!("✓ {m}"),
                Err(e) => {
                    println!("✗ alert test failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        _ => println!("nimbusa alerts: test"),
    }
    Ok(())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Self-contained HTML incident report (inline CSS, no external assets).
fn html_report(i: &crate::shield::incident::Incident) -> String {
    let e = html_escape;
    let mut sig_rows = String::new();
    for s in &i.signals {
        let pct = s
            .points
            .saturating_mul(100)
            .checked_div(s.weight)
            .map(|p| p.min(100))
            .unwrap_or(0);
        sig_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}/{} (+{})</td><td><div class=\"bar\"><i style=\"width:{}%\"></i></div></td><td>{}</td></tr>\n",
            e(&s.label),
            s.points,
            s.weight,
            s.points,
            pct,
            e(&s.evidence)
        ));
    }
    let mut tl_rows = String::new();
    for ev in &i.timeline {
        tl_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            e(&ev.time),
            e(&ev.kind),
            e(&ev.detail)
        ));
    }
    let mit = if i.mitigations.is_empty() {
        "<li>none</li>".to_string()
    } else {
        i.mitigations
            .iter()
            .map(|m| format!("<li>{}</li>", e(m)))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let reasons = i
        .reasons
        .iter()
        .map(|r| format!("<li>{}</li>", e(r)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<title>{} — NIMBUSA incident report</title>\n\
<style>body{{font-family:system-ui,sans-serif;background:#0e0a09;color:#f2ddc0;margin:2rem}}table{{border-collapse:collapse;margin:1rem 0}}td,th{{border:1px solid #554;padding:.35rem .6rem;text-align:left}}th{{color:#ffd9a0}}.bar{{background:#332;width:180px;height:.8rem}}.bar i{{display:block;height:100%;background:#ff5c3c}}code{{color:#8fd3ff}}</style></head><body>\n\
<h1>NIMBUSA SHIELD incident {}</h1>\n\
<p>attack <b>{}</b> · severity {} (peak {}) · confidence {} {}</p>\n\
<table>\n\
<tr><th>started</th><td>{}</td><td>ended</td><td>{}</td></tr>\n\
<tr><th>duration</th><td>{}</td><td>downtime</td><td>{}s ({:.3}% availability)</td></tr>\n\
<tr><th>detection</th><td>{}s</td><td>mitigation</td><td>{}s</td></tr>\n\
<tr><th>recovery</th><td>{}s</td><td>peak req/s</td><td>{:.0}</td></tr>\n\
<tr><th>sources</th><td>{} ({} networks)</td><td>blocked</td><td>{}</td></tr>\n\
<tr><th>target</th><td>{} {}</td><td>audit hash</td><td><code>{}</code></td></tr>\n\
</table>\n<h2>Why detected</h2><ul>{}</ul>\n\
<h2>Signals</h2><table><tr><th>signal</th><th>points</th><th></th><th>evidence</th></tr>{}</table>\n\
<h2>Mitigation</h2><ul>{}</ul>\n\
<h2>Timeline</h2><table><tr><th>time</th><th>kind</th><th>detail</th></tr>{}</table>\n\
<p><small>Generated by NIMBUSA · {} · audit head {} · verify with nimbusa audit verify</small></p>\n\
</body></html>\n",
        e(&i.id),
        e(&i.id),
        e(i.attack.as_str()),
        e(i.severity.as_str()),
        i.peak_score,
        e(&i.confidence),
        if i.simulated { "(SIMULATION — synthetic telemetry)" } else { "" },
        e(&i.started_time),
        e(&i.ended_time),
        crate::util::dur_str(i.duration_secs),
        i.downtime_secs,
        i.availability_pct(),
        i.detection_secs,
        i.mitigation_secs,
        i.recovery_secs,
        i.peak_rps,
        i.source_count,
        i.network_count,
        i.blocked_sources,
        e(&i.target_domain),
        e(&i.target_endpoint),
        e(&i.audit_hash),
        reasons,
        sig_rows,
        mit,
        tl_rows,
        e(&i.started_time),
        e(&i.audit_hash),
    )
}

/// Prometheus text exposition for the current snapshot.
fn format_metrics(s: &engine::ShieldSnapshot) -> String {
    let a = &s.assessment;
    let label = |v: &str| -> String {
        v.chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == ' ' || c == '_' { c } else { '-' })
            .collect()
    };
    format!(
        "# HELP nimbusa_ddos_score Current DDoS risk score (0-100)\n# TYPE nimbusa_ddos_score gauge\nnimbusa_ddos_score {score}\n\
# HELP nimbusa_ddos_rps Requests per second\n# TYPE nimbusa_ddos_rps gauge\nnimbusa_ddos_rps {rps}\n\
# HELP nimbusa_ddos_rx_bps Inbound bits per second\n# TYPE nimbusa_ddos_rx_bps gauge\nnimbusa_ddos_rx_bps {rx}\n\
# HELP nimbusa_ddos_established Established connections\n# TYPE nimbusa_ddos_established gauge\nnimbusa_ddos_established {est}\n\
# HELP nimbusa_ddos_blocked_sources Sources currently blocked by SHIELD\n# TYPE nimbusa_ddos_blocked_sources gauge\nnimbusa_ddos_blocked_sources {blocked}\n\
# HELP nimbusa_ddos_active_rules Active automatic mitigation rules\n# TYPE nimbusa_ddos_active_rules gauge\nnimbusa_ddos_active_rules {rules}\n\
# HELP nimbusa_ddos_baseline_warm 1 when the baseline is warm\n# TYPE nimbusa_ddos_baseline_warm gauge\nnimbusa_ddos_baseline_warm {warm}\n\
# HELP nimbusa_ddos_audit_verified 1 when the audit chain verifies\n# TYPE nimbusa_ddos_audit_verified gauge\nnimbusa_ddos_audit_verified {audit}\n\
# HELP nimbusa_ddos_incident_open 1 while an incident is open\n# TYPE nimbusa_ddos_incident_open gauge\nnimbusa_ddos_incident_open {open}\n\
# HELP nimbusa_ddos_threat Threat band indicator (1 = current)\n# TYPE nimbusa_ddos_threat gauge\nnimbusa_ddos_threat{{level=\"{threat}\"}} 1\n\
# HELP nimbusa_ddos_attack Attack classification indicator (1 = current)\n# TYPE nimbusa_ddos_attack gauge\nnimbusa_ddos_attack{{type=\"{attack}\"}} 1\n\
# HELP nimbusa_ddos_uptime_ticks Engine ticks since start\n# TYPE nimbusa_ddos_uptime_ticks counter\nnimbusa_ddos_uptime_ticks {up}\n",
        score = a.score,
        rps = a.metrics.rps,
        rx = a.metrics.rx_bps,
        est = a.metrics.established,
        blocked = s.blocked_sources,
        rules = s.active_rules,
        warm = s.baseline_warm as u8,
        audit = s.audit_verified as u8,
        open = s.current_incident.is_some() as u8,
        threat = label(a.threat.as_str()),
        attack = label(a.attack.as_str()),
        up = s.uptime_ticks,
    )
}

/// Loopback-only metrics HTTP server (Prometheus scrape target). Minimal
/// HTTP/1.1: GET /metrics and GET /healthz, one request per connection.
fn serve_metrics(shield: Shield, port: u16) {
    use std::io::{Read as _, Write as _};
    let listener = match std::net::TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("nimbusa metrics: cannot bind 127.0.0.1:{port}: {e}");
            return;
        }
    };
    println!("metrics listening on 127.0.0.1:{port} (/metrics, /healthz)");
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let first = req.lines().next().unwrap_or("");
        let (code, body) = if first.contains("GET /healthz") {
            (200, "ok\n".to_string())
        } else if first.contains("GET /metrics") {
            (200, format_metrics(&shield.read()))
        } else {
            (404, "not found\n".to_string())
        };
        let resp = format!(
            "HTTP/1.1 {code} OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}

/// Fleet controller: loopback HTTP listener receiving HMAC-signed incident
/// pushes from other NIMBUSA instances (`[fleet] push_url`). Ingested
/// incidents are deduped by id into the local store and audited.
fn fleet_serve(cfg: &Config, port: u16) -> io::Result<()> {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
    println!("fleet controller listening on 127.0.0.1:{port} (POST incident JSON, HMAC-verified when fleet.push_secret set)");
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        // read headers first, then exactly Content-Length body bytes
        let mut header_end: Option<usize> = None;
        let mut clen: usize = 0;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                            clen = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                        }
                    }
                    if let Some(he) = header_end {
                        if buf.len() >= he + clen {
                            break;
                        }
                    }
                    if buf.len() > 1_048_576 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let (code, msg) = handle_fleet_request(cfg, &buf);
        println!("fleet: {code} {msg}");
        let resp = format!(
            "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            msg.len(),
            msg
        );
        let _ = stream.write_all(resp.as_bytes());
    }
    Ok(())
}

fn handle_fleet_request(cfg: &Config, buf: &[u8]) -> (u16, String) {
    let text = String::from_utf8_lossy(buf);
    let Some(split) = text.find("\r\n\r\n") else {
        return (400, "bad request".into());
    };
    let (head, body) = (&text[..split], &text[split + 4..]);
    if !head.starts_with("POST ") {
        return (405, "POST only".into());
    }
    if !cfg.fleet_push_secret.trim().is_empty() {
        let sig = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("x-nimbusa-signature") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let expect =
            crate::sha256::hmac_sha256_hex(cfg.fleet_push_secret.as_bytes(), body.as_bytes());
        let ct_eq = sig.len() == expect.len()
            && sig
                .bytes()
                .zip(expect.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        if !ct_eq {
            return (401, "bad signature".into());
        }
    }
    let inc: crate::shield::incident::Incident = match serde_json::from_str(body.trim()) {
        Ok(v) => v,
        Err(_) => return (400, "invalid incident json".into()),
    };
    let mut store = crate::shield::incident::load();
    if store.incidents.iter().any(|i| i.id == inc.id) {
        return (200, "duplicate ignored".into());
    }
    let id = inc.id.clone();
    store.incidents.push(inc);
    crate::shield::incident::save(&mut store);
    let mut auditor = audit::Auditor::open(cfg.audit_enabled, &cfg.audit_anchor_cmd);
    auditor.record("FLEET_INGEST", &id, "NORMAL", "ingest", &format!("incident {id} received from fleet agent"));
    (200, "stored".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_attacker_controlled_text() {
        assert_eq!(html_escape("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
        let mut i = crate::shield::incident::Incident::open_new(
            "INC-1".into(),
            &crate::shield::detect::Assessment::default(),
            false,
        );
        i.reasons = vec!["<script>alert(1)</script>".into()];
        let h = html_report(&i);
        assert!(h.contains("&lt;script&gt;"));
        assert!(!h.contains("<script>alert"));
        assert!(h.contains("INC-1"));
    }

    #[test]
    fn metrics_exposition_shape() {
        let s = engine::ShieldSnapshot::default();
        let m = format_metrics(&s);
        assert!(m.contains("nimbusa_ddos_score 0"));
        assert!(m.contains("nimbusa_ddos_threat{level=\"NORMAL\"} 1"));
        assert!(m.contains("# TYPE nimbusa_ddos_rps gauge"));
    }
}
