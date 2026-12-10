//! The shield engine — one background worker that runs the whole pipeline and
//! publishes an immutable snapshot the TUI/CLI read.
//!
//! Threading model: the engine owns all mutable shield state and runs on its
//! own thread. The rest of the program never locks that state; it reads an
//! `Arc<Mutex<ShieldSnapshot>>` that the engine swaps out once per tick. So the
//! render loop can never block on a firewall call, and the firewall can never
//! be touched from the render loop.
use super::accesslog::Tailer;
use super::audit::{self, Auditor};
use super::baseline::{Baseline, Observation};
use super::detect::{self, Assessment};
use super::health::{self, Report};
use super::incident::{self, Incident, Store};
use super::mitigate::{Level, Mitigator, RuleKind};
use super::recovery::{Action, Input, Machine, State as RState};
use super::simulate::{Scenario, Simulation};
use super::telemetry::{self, IfaceRaw, IfaceStat, RawCounters};
use super::window::{TickAgg, Window};
use crate::config::Config;
use crate::util::{epoch, human_bps};
use std::sync::{Arc, Mutex};

/// The read-only view the UI and CLI consume. Cheap to clone; contains no locks.
/// Serialized to /run/nimbusa/status.json each tick by the owning engine so
/// the CLI can read a live daemon's state without spawning its own engine.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[allow(dead_code)] // published UI surface; not every field is read by every consumer
pub struct ShieldSnapshot {
    pub enabled: bool,
    pub capable: bool,
    pub enforcing: bool,
    pub assessment: Assessment,
    pub recovery: Machine,
    pub level: Level,
    pub baseline: Baseline,
    pub baseline_warm: bool,
    pub baseline_pct: u32,
    pub active_rules: usize,
    pub blocked_sources: usize,
    pub has_rate_limit: bool,
    pub has_conn_limit: bool,
    pub has_filtering: bool,
    pub has_docker_guard: bool,
    pub health: Report,
    pub current_incident: Option<Incident>,
    pub recent_incidents: Vec<Incident>,
    pub audit_head: String,
    pub audit_records: u64,
    pub audit_verified: bool,
    /// When not verified, the exact verifier reason (surfaced, never hidden).
    pub audit_reason: String,
    pub audit_enabled: bool,
    pub anchor_configured: bool,
    pub anchor_state: String,
    pub simulating: Option<Scenario>,
    pub access_log_present: bool,
    pub access_log_parsed: u64,
    pub last_tick: u64,
    pub sample_series_rps: Vec<u64>,
    pub sample_series_bps: Vec<u64>,
    pub sample_series_conn: Vec<u64>,
    pub sample_series_score: Vec<u64>,
    /// Live per-interface traffic (native /proc/net/dev, no vnstat needed).
    pub ifaces: Vec<IfaceStat>,
    /// Latest uplink live rates, for the Traffic totals row.
    pub live_rx_bps: f64,
    pub live_tx_bps: f64,
    pub live_rx_pps: f64,
    pub live_tx_pps: f64,
    pub uptime_ticks: u64,
    pub notes: Vec<String>,
    /// True when another engine (daemon/TUI) owns the state files: this
    /// instance still detects and publishes, but writes nothing.
    pub state_locked: bool,
}

impl Default for ShieldSnapshot {
    fn default() -> Self {
        ShieldSnapshot {
            enabled: true,
            capable: false,
            enforcing: false,
            assessment: Assessment::default(),
            recovery: Machine::default(),
            level: Level::Observe,
            baseline: Baseline::default(),
            baseline_warm: false,
            baseline_pct: 0,
            active_rules: 0,
            blocked_sources: 0,
            has_rate_limit: false,
            has_conn_limit: false,
            has_filtering: false,
            has_docker_guard: false,
            health: Report::default(),
            current_incident: None,
            recent_incidents: vec![],
            audit_head: audit::GENESIS.into(),
            audit_records: 0,
            audit_verified: true,
            audit_reason: String::new(),
            audit_enabled: true,
            anchor_configured: false,
            anchor_state: "local only".into(),
            simulating: None,
            access_log_present: false,
            access_log_parsed: 0,
            last_tick: 0,
            sample_series_rps: vec![],
            sample_series_bps: vec![],
            sample_series_conn: vec![],
            sample_series_score: vec![],
            ifaces: vec![],
            live_rx_bps: 0.0,
            live_tx_bps: 0.0,
            live_rx_pps: 0.0,
            live_tx_pps: 0.0,
            uptime_ticks: 0,
            notes: vec![],
            state_locked: false,
        }
    }
}

/// Commands the UI/CLI post to the running engine.
#[allow(dead_code)]
#[allow(clippy::large_enum_variant)] // ReloadConfig carries a Config by design; commands are rare
pub enum Command {
    Enable,
    Disable,
    Simulate(Scenario),
    StopSimulation,
    ForceRecover,
    ReloadConfig(Config),
    ResetBaseline,
    Shutdown,
}

/// Live inputs the engine needs but does not own: domains and container states
/// come from the main snapshot (docker/traefik), refreshed by the UI.
#[derive(Clone, Default)]
pub struct Context {
    pub domains: Vec<String>,
    pub containers: Vec<(String, String)>,
    pub hour: usize,
}

pub struct Shield {
    pub snapshot: Arc<Mutex<ShieldSnapshot>>,
    pub tx: std::sync::mpsc::Sender<Command>,
    pub ctx: Arc<Mutex<Context>>,
    done: Arc<std::sync::atomic::AtomicBool>,
}

impl Clone for Shield {
    fn clone(&self) -> Self {
        Shield {
            snapshot: self.snapshot.clone(),
            tx: self.tx.clone(),
            ctx: self.ctx.clone(),
            done: self.done.clone(),
        }
    }
}

impl Shield {
    /// Spawn the background engine. Returns a handle whose snapshot the UI reads.
    pub fn spawn(cfg: Config) -> Shield {
        let snapshot = Arc::new(Mutex::new(ShieldSnapshot {
            enabled: cfg.ddos_enabled,
            audit_enabled: cfg.audit_enabled,
            ..Default::default()
        }));
        let ctx = Arc::new(Mutex::new(Context::default()));
        let (tx, rx) = std::sync::mpsc::channel();
        let snap2 = snapshot.clone();
        let ctx2 = ctx.clone();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done2 = done.clone();
        std::thread::Builder::new()
            .name("nimbusa-shield".into())
            .spawn(move || {
                let mut engine = Engine::new(cfg, snap2, ctx2, rx);
                engine.run();
                done2.store(true, std::sync::atomic::Ordering::SeqCst);
            })
            .expect("spawn shield engine");
        Shield {
            snapshot,
            tx,
            ctx,
            done,
        }
    }

    pub fn read(&self) -> ShieldSnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub fn set_context(
        &self,
        domains: Vec<String>,
        containers: Vec<(String, String)>,
        hour: usize,
    ) {
        let mut c = self.ctx.lock().unwrap_or_else(|e| e.into_inner());
        c.domains = domains;
        c.containers = containers;
        c.hour = hour;
    }
    pub fn command(&self, c: Command) {
        let _ = self.tx.send(c);
    }
    /// Send Shutdown and wait for the engine thread to finish (including
    /// finalizing any open incident). Without the wait, a short-lived CLI
    /// process exits first and the engine is killed mid-finalize.
    pub fn shutdown_and_wait(&self, timeout: std::time::Duration) {
        self.command(Command::Shutdown);
        let start = std::time::Instant::now();
        while !self.done.load(std::sync::atomic::Ordering::SeqCst) && start.elapsed() < timeout {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

struct Engine {
    cfg: Config,
    snap: Arc<Mutex<ShieldSnapshot>>,
    ctx: Arc<Mutex<Context>>,
    rx: std::sync::mpsc::Receiver<Command>,

    win: Window,
    prev_raw: RawCounters,
    baseline: Baseline,
    mitigator: Mitigator,
    recovery: Machine,
    auditor: Auditor,
    tailer: Tailer,
    store: Store,
    current: Option<Incident>,

    sim: Option<Simulation>,
    tick_n: u64,
    /// Held flock fd when this engine owns the state files. `None` on Unix
    /// means another engine is already running: this instance observes only.
    lock_file: Option<std::fs::File>,
    /// Cached publish-time probes (full audit verify + enforcement checks),
    /// refreshed periodically instead of every tick.
    verify_cache: Option<audit::Verification>,
    last_verify_tick: u64,
    cached_enforcing: bool,
    cached_docker_guard: bool,
    last_probe_tick: Option<u64>,
    last_alerts: std::collections::HashMap<String, u64>,
    prev_audit_ok: bool,
    upstream_since: u64,
    last_upstream: u64,
    last_cert_check: u64,
    last_health: u64,
    health: Report,
    last_baseline_save: u64,
    ser_rps: Vec<u64>,
    ser_bps: Vec<u64>,
    ser_conn: Vec<u64>,
    ser_score: Vec<u64>,

    prev_ifaces: Vec<IfaceRaw>,
    prev_ifaces_t: u64,
    live_ifaces: Vec<IfaceStat>,
    live_rx_bps: f64,
    live_tx_bps: f64,
    live_rx_pps: f64,
    live_tx_pps: f64,
}

const SERIES_LEN: usize = 120;

/// Acquire the single-writer lock over the shared state files
/// (baseline/incidents/mitigation/audit). Without it, a daemon + TUI (or two
/// CLI simulations) interleave audit seq numbers and corrupt the chain.
/// Unix: `flock(LOCK_EX|LOCK_NB)`. Other platforms: always the owner.
#[cfg(unix)]
fn try_flock(path: &std::path::Path) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .ok()?;
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Some(f)
    } else {
        None
    }
}

#[cfg(unix)]
fn acquire_engine_lock() -> Option<std::fs::File> {
    // Primary: alongside the other state files. The fallback (system temp
    // dir, e.g. unprivileged CI runners that cannot create
    // /var/lib/nimbusa) is used ONLY when the primary file cannot be
    // opened — never when it is merely contended, or a second engine
    // would become a second writer via the fallback path.
    use std::os::unix::io::AsRawFd;
    let path = crate::paths::var("engine.lock");
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
    {
        Ok(f) => {
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 { Some(f) } else { None }
        }
        Err(_) => try_flock(&std::env::temp_dir().join("nimbusa-engine.lock")),
    }
}

/// Is another engine currently holding the single-writer lock? (doctor)
#[cfg(unix)]
pub fn engine_lock_held() -> bool {
    use std::os::unix::io::AsRawFd;
    for path in [
        crate::paths::var("engine.lock"),
        std::env::temp_dir().join("nimbusa-engine.lock"),
    ] {
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&path) {
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
                return false;
            }
            return true;
        }
    }
    false
}

#[cfg(not(unix))]
pub fn engine_lock_held() -> bool {
    false
}

#[cfg(not(unix))]
fn acquire_engine_lock() -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(crate::paths::var("engine.lock"))
        .ok()
}

impl Engine {
    /// This engine may write shared state (false when another engine owns it).
    fn writable(&self) -> bool {
        self.lock_file.is_some()
    }

    /// Fire an outbound alert (deduped per kind+incident by cooldown).
    /// Best-effort: delivery happens on a detached thread.
    fn fire_alert(&mut self, kind: &str, incident_id: &str, severity: &str, attack: &str, score: u32, detail: &str) {
        if !self.cfg.alerts_enabled {
            return;
        }
        let key = format!("{kind}:{incident_id}");
        let now = epoch();
        if now.saturating_sub(*self.last_alerts.get(&key).unwrap_or(&0)) < self.cfg.alerts_cooldown_secs
            && self.last_alerts.contains_key(&key)
        {
            return;
        }
        self.last_alerts.insert(key, now);
        super::alerts::send(
            self.cfg.clone(),
            super::alerts::Alert {
                kind: kind.into(),
                incident_id: incident_id.into(),
                severity: severity.into(),
                attack: attack.into(),
                score,
                detail: detail.into(),
            },
        );
    }

    fn new(
        cfg: Config,
        snap: Arc<Mutex<ShieldSnapshot>>,
        ctx: Arc<Mutex<Context>>,
        rx: std::sync::mpsc::Receiver<Command>,
    ) -> Engine {
        let mut tailer = Tailer::new(&cfg.access_log);
        tailer.seek_to_end();
        let mut mitigator = Mitigator::new();
        // reattach to whatever protection survived a restart, and check it is real
        mitigator.installed = mitigator.enforcing();
        // Single-writer rule: only the lock holder may touch shared state.
        // A second engine (e.g. CLI status while the daemon runs) observes.
        let lock_file = acquire_engine_lock();
        let writable = lock_file.is_some();
        let mut auditor = Auditor::open(cfg.audit_enabled, &cfg.audit_anchor_cmd);
        if !writable {
            auditor.enabled = false;
        }
        Engine {
            win: Window::new(cfg.window_seconds.max(60) * 2),
            prev_raw: telemetry::raw(),
            baseline: Baseline::load(),
            mitigator,
            recovery: Machine::default(),
            auditor,
            tailer,
            store: incident::load(),
            current: None,
            sim: None,
            tick_n: 0,
            lock_file,
            verify_cache: None,
            last_verify_tick: 0,
            cached_enforcing: false,
            cached_docker_guard: false,
            last_probe_tick: None,
            last_alerts: std::collections::HashMap::new(),
            prev_audit_ok: true,
            upstream_since: 0,
            last_upstream: 0,
            last_cert_check: 0,
            last_health: 0,
            health: Report::default(),
            last_baseline_save: 0,
            ser_rps: vec![],
            ser_bps: vec![],
            ser_conn: vec![],
            ser_score: vec![],
            prev_ifaces: telemetry::all_ifaces(),
            prev_ifaces_t: epoch(),
            live_ifaces: vec![],
            live_rx_bps: 0.0,
            live_tx_bps: 0.0,
            live_rx_pps: 0.0,
            live_tx_pps: 0.0,
            cfg,
            snap,
            ctx,
            rx,
        }
    }

    fn run(&mut self) {
        if !self.writable() {
            self.note("another shield engine owns the state files — this instance is observe-only for writes".into());
        }
        // an initial publish so the UI has something before the first tick lands
        self.publish(&Assessment::default());
        // Tick once immediately: short-lived CLI engines must not wait a full
        // sample interval for their first real assessment.
        self.tick();
        loop {
            let interval = self.cfg.sample_interval_secs.max(1);
            // drain commands, waiting up to one interval for the next one
            match self
                .rx
                .recv_timeout(std::time::Duration::from_secs(interval))
            {
                Ok(Command::Shutdown) => {
                    self.finalize_incident();
                    break;
                }
                Ok(c) => {
                    self.handle(c);
                    // keep draining without blocking
                    while let Ok(c) = self.rx.try_recv() {
                        if matches!(c, Command::Shutdown) {
                            self.finalize_incident();
                            return;
                        }
                        self.handle(c);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => {
                    self.finalize_incident();
                    break;
                }
            }
            self.tick();
        }
    }

    fn handle(&mut self, c: Command) {
        match c {
            Command::Enable => {
                self.cfg.ddos_enabled = true;
                if self.writable() {
                    let o = self.mitigator.install();
                    self.mitigator.installed = self.mitigator.enforcing();
                    self.auditor.record(
                        "SHIELD_STATE",
                        "-",
                        "NORMAL",
                        "enable",
                        &summarize(&o),
                    );
                    self.note(format!("shield enabled — {}", summarize(&o)));
                } else {
                    self.note("enable ignored: another engine owns the state files".into());
                }
            }
            Command::Disable => {
                self.cfg.ddos_enabled = false;
                if self.writable() {
                    let o = self.mitigator.rollback();
                    self.auditor.record(
                        "SHIELD_STATE",
                        "-",
                        "NORMAL",
                        "disable",
                        &summarize(&o),
                    );
                }
                self.note("shield disabled — automatic rules released".into());
            }
            Command::Simulate(s) => {
                self.sim = Some(Simulation::new(s));
                self.note(format!("SIMULATION started: {}", s.describe()));
            }
            Command::StopSimulation => {
                self.sim = None;
                self.note("simulation stopped".into());
            }
            Command::ForceRecover => {
                if self.writable() {
                    let o = self.mitigator.rollback();
                    let id = self.current_id().to_string();
                    let h = self
                        .auditor
                        .record("ROLLBACK", &id, "RECOVERING", "manual-recover", &summarize(&o))
                        .map(|r| r.hash)
                        .unwrap_or_default();
                    if let Some(inc) = self.current.as_mut() {
                        inc.note("MANUAL_RECOVER", "operator forced rollback", &h);
                    }
                    self.finalize_incident();
                    self.fire_alert("MANUAL_RECOVER", &id, "NORMAL", "", 0, &summarize(&o));
                    self.note(format!("manual recovery — {}", summarize(&o)));
                } else {
                    self.note("manual recovery ignored: another engine owns the state files".into());
                }
                self.recovery = Machine::default();
            }
            Command::ReloadConfig(cfg) => {
                if cfg.access_log != self.cfg.access_log {
                    self.tailer = Tailer::new(&cfg.access_log);
                    self.tailer.seek_to_end();
                }
                self.cfg = cfg;
                self.note("configuration reloaded".into());
            }
            Command::ResetBaseline => {
                if self.writable() {
                    self.baseline = Baseline::default();
                    self.baseline.save();
                    self.auditor.record(
                        "BASELINE",
                        "-",
                        "NORMAL",
                        "reset",
                        "operator reset the learned baseline — relearn required before scoring",
                    );
                    self.note("baseline reset — relearning normal traffic".into());
                } else {
                    self.note("baseline reset ignored: another engine owns the state files".into());
                }
            }
            Command::Shutdown => {}
        }
    }

    fn note(&mut self, s: String) {
        let mut snap = self.snap.lock().unwrap_or_else(|e| e.into_inner());
        if snap.notes.len() >= 8 {
            snap.notes.remove(0);
        }
        snap.notes.push(s);
    }

    fn tick(&mut self) {
        self.tick_n += 1;
        let ctx = self.ctx.lock().unwrap_or_else(|e| e.into_inner()).clone();

        // ---- COLLECT ------------------------------------------------------
        let (raw, mut sample, census) = telemetry::tick(&self.prev_raw);
        self.prev_raw = raw;

        // per-interface live rates from real /proc counters (never simulated,
        // never vnstat) — captured here before any simulation overlay below.
        let now_ifaces = telemetry::all_ifaces();
        let now_t = epoch();
        let idt = (now_t.saturating_sub(self.prev_ifaces_t)) as f64;
        self.live_ifaces = telemetry::iface_rates(&self.prev_ifaces, &now_ifaces, idt);
        self.prev_ifaces = now_ifaces;
        self.prev_ifaces_t = now_t;
        self.live_rx_bps = sample.rx_bps;
        self.live_tx_bps = sample.tx_bps;
        self.live_rx_pps = sample.rx_pps;
        self.live_tx_pps = sample.tx_pps;

        let mut reqs = self.tailer.read_new();

        // ---- SIMULATION overlay (clearly flagged everywhere downstream) ---
        let base_rps = self.baseline.rps.mean;
        let mut sim_census = std::collections::HashMap::new();
        if let Some(sim) = self.sim.as_mut() {
            let (sreqs, ssample) = sim.tick(&sample, base_rps);
            reqs.extend(sreqs);
            sample = ssample;
            sim_census = sim.conn_census();
            // burst finishes on its own after a handful of ticks
            if sim.ticks > sim.ramp_ticks + 8 && sim.scenario == Scenario::Burst {
                self.sim = None;
            }
        }

        // ---- NORMALIZE into the rolling window ----------------------------
        let agg = TickAgg::from_requests(sample.t, &reqs);
        self.win.push(agg, sample.clone());
        self.win.conn_by_source = if sim_census.is_empty() {
            census.by_source
        } else {
            let mut m = census.by_source;
            m.extend(sim_census);
            m
        };
        self.win.internal_by_source = census.internal_by_source;

        // ---- HEALTH (on its own slower cadence) ---------------------------
        if self.cfg.health_enabled
            && epoch().saturating_sub(self.last_health) >= self.cfg.health_interval_secs
        {
            self.health = health::collect(&ctx.domains, &ctx.containers, &self.cfg);
            self.last_health = epoch();
        }

        // ---- CERT EXPIRY (daily; alerts at <14 days) -----------------------
        if self.writable()
            && epoch().saturating_sub(self.last_cert_check) >= 86_400
        {
            self.last_cert_check = epoch();
            for domain in ctx.domains.iter().take(12) {
                if let Some(days) = cert_days_left(domain) {
                    if days < 14 {
                        self.fire_alert(
                            "CERT_EXPIRY",
                            domain,
                            if days < 0 { "CRITICAL" } else { "WARNING" },
                            "",
                            0,
                            &format!("TLS certificate for {domain} expires in {days} day(s)"),
                        );
                    }
                }
            }
        }

        // ---- DETECT / CLASSIFY / SCORE / EXPLAIN --------------------------
        let assessment = if self.cfg.ddos_enabled {
            detect::assess(&self.win, &self.baseline, &self.health, &self.cfg, ctx.hour)
        } else {
            Assessment::default()
        };

        // ---- BASELINE (attack-aware; frozen while scoring high) -----------
        let obs = Observation {
            rps: assessment.metrics.rps,
            rx_bps: sample.rx_bps,
            tx_bps: sample.tx_bps,
            pps: sample.rx_pps,
            conn_rate: sample.conn_rate,
            established: sample.established as f64,
            sources: assessment.metrics.sources as f64,
            error_rate: assessment.metrics.error_rate,
            latency_ms: assessment.metrics.latency_ms,
            internal_bps: sample.internal_bps,
            internal_conns: sample.internal_conns as f64,
            hour: ctx.hour,
        };
        self.baseline.update(&obs, assessment.score, &self.cfg);

        // ---- RECOVER / MITIGATE (state machine drives actions) ------------
        if self.cfg.ddos_enabled {
            self.drive(&assessment);
        }
        if self.writable() {
            self.mitigator.prune();
        }

        // ---- series for the UI graphs -------------------------------------
        push_series(&mut self.ser_rps, assessment.metrics.rps as u64);
        push_series(&mut self.ser_bps, (sample.rx_bps / 1000.0) as u64);
        push_series(&mut self.ser_conn, sample.established as u64);
        push_series(&mut self.ser_score, assessment.score as u64);

        // periodic persistence (never every tick — atomic writes cost a rename)
        if self.writable() && epoch().saturating_sub(self.last_baseline_save) >= 30 {
            self.baseline.save();
            self.last_baseline_save = epoch();
        }

        self.publish(&assessment);
    }

    /// Run the recovery state machine and execute whatever actions it emits.
    fn drive(&mut self, a: &Assessment) {
        let input = Input {
            now: a.at.max(epoch()),
            score: a.score,
            threat: a.threat,
            attack: a.attack,
            health_ok: matches!(
                self.health.overall(),
                health::State::Healthy | health::State::Unknown
            ),
            health_down: self.health.unavailable() > 0,
        };
        let actions = self.recovery.step(input, &self.cfg);
        if !self.writable() {
            // Another engine owns mitigation/audit/incident writes. This
            // instance still tracks the state machine for its snapshot.
            return;
        }

        for act in actions {
            match act {
                Action::OpenIncident(_) => self.open_incident(a),
                Action::ApplyLevel(level) => self.apply(level, a),
                Action::BeginCooldown => {
                    if let Some(inc) = self.current.as_mut() {
                        inc.recovery_state = "RECOVERY_PENDING".into();
                    }
                    let id = self.current_id().to_string();
                    let h = self
                        .auditor
                        .record(
                            "COOLDOWN",
                            &id,
                            a.threat.as_str(),
                            "cooldown-start",
                            "attack subsiding — cooldown started before rollback",
                        )
                        .map(|r| r.hash)
                        .unwrap_or_default();
                    if let Some(inc) = self.current.as_mut() {
                        inc.note("COOLDOWN", "attack subsiding — cooldown started", &h);
                    }
                }
                Action::Rollback => {
                    let o = self.mitigator.rollback();
                    let id = self.current_id().to_string();
                    let h = self
                        .auditor
                        .record("ROLLBACK", &id, "RECOVERING", "rollback", &summarize(&o))
                        .map(|r| r.hash)
                        .unwrap_or_default();
                    if let Some(inc) = self.current.as_mut() {
                        inc.recovery_state = "RECOVERING".into();
                        inc.note("ROLLBACK", &summarize(&o), &h);
                    }
                }
                Action::CloseIncident => self.finalize_incident(),
            }
        }

        // absorb the worst-case view and keep the live copy's metrics current
        if let Some(inc) = self.current.as_mut() {
            inc.absorb(a);
            inc.downtime_secs = self.recovery.downtime_secs;
            inc.detection_secs = self.recovery.detection_secs();
            inc.mitigation_secs = self.recovery.mitigation_secs();
            inc.max_level = inc.max_level.max(self.recovery.level);
            inc.escalations = self.recovery.escalations;
            inc.recovery_state = self.recovery.state.as_str().into();
            inc.blocked_sources = self.mitigator.blocked_count() as u32;
        }

        // ---- UPSTREAM escalation (volumetric saturating the local link) --
        // Host-local mitigation cannot drop packets the ISP link already
        // discarded; after a sustained volumetric classification, hand off
        // to the operator's upstream command (provider API etc.), audited.
        let now = input.now;
        if a.attack == detect::AttackType::VolumetricAnomaly {
            if self.upstream_since == 0 {
                self.upstream_since = now;
            }
            if upstream_due(
                self.upstream_since,
                self.last_upstream,
                now,
                self.cfg.upstream_escalate_after_secs,
                self.cfg.upstream_escalate_cooldown_secs,
                !self.cfg.upstream_escalate_cmd.trim().is_empty(),
            ) {
                self.last_upstream = now;
                let payload = serde_json::json!({
                    "event": "UPSTREAM_ESCALATION",
                    "attack": a.attack.as_str(),
                    "score": a.score,
                    "rx_bps": a.metrics.rx_bps,
                    "rps": a.metrics.rps,
                    "time": crate::util::now_str(),
                })
                .to_string();
                let cmd = self.cfg.upstream_escalate_cmd.clone();
                let detail = format!(
                    "volumetric sustained {}s (score {}, {:.1} kB/s in) — upstream command fired",
                    now.saturating_sub(self.upstream_since),
                    a.score,
                    a.metrics.rx_bps / 1000.0
                );
                self.auditor.record("UPSTREAM", "-", "CRITICAL", "escalate", &detail);
                std::thread::Builder::new()
                    .name("nimbusa-upstream".into())
                    .spawn(move || {
                        let _ = std::process::Command::new("sh")
                            .arg("-c")
                            .arg(&cmd)
                            .env("NIMBUSA_UPSTREAM_JSON", &payload)
                            .output();
                    })
                    .ok();
                self.note(format!("upstream escalation fired — {}", detail));
            }
        } else {
            self.upstream_since = 0;
        }
    }

    fn open_incident(&mut self, a: &Assessment) {
        let day = incident::today();
        let id = incident::next_id(&mut self.store, &day);
        let simulated = self.sim.is_some();
        let mut inc = Incident::open_new(id.clone(), a, simulated);
        inc.services = self
            .ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .containers
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        let detail = format!(
            "{} — score {}/100, {} confidence; {}",
            a.attack.as_str(),
            a.score,
            a.confidence.as_str(),
            a.reasons.first().cloned().unwrap_or_default()
        );
        let h = self
            .auditor
            .record(
                "DETECTION",
                &id,
                a.threat.as_str(),
                "open-incident",
                &detail,
            )
            .map(|r| r.hash)
            .unwrap_or_default();
        inc.audit_hash = h.clone();
        inc.note("DETECTION", &detail, &h);
        self.note(format!(
            "{} {} DETECTED — score {} ({})",
            id,
            a.attack.as_str(),
            a.score,
            a.confidence.as_str()
        ));
        self.fire_alert(
            "DETECTION",
            &id,
            a.threat.as_str(),
            a.attack.as_str(),
            a.score,
            &detail,
        );
        self.current = Some(inc);
    }

    fn apply(&mut self, level: Level, a: &Assessment) {
        if level == Level::Observe {
            return;
        }
        let id = self.current_id().to_string();
        let o = self
            .mitigator
            .apply_level(level, &id, &a.suspects, &self.cfg);
        let summary = summarize(&o);
        let h = self
            .auditor
            .record(
                "MITIGATION",
                &id,
                a.threat.as_str(),
                level.as_str(),
                &summary,
            )
            .map(|r| r.hash)
            .unwrap_or_default();
        if let Some(inc) = self.current.as_mut() {
            for line in &o.applied {
                if !inc.mitigations.contains(line) {
                    inc.mitigations.push(line.clone());
                }
            }
            inc.blocked_sources = self.mitigator.blocked_count() as u32;
            inc.note(
                "MITIGATION",
                &format!("{} — {}", level.as_str(), summary),
                &h,
            );
        }
    }

    fn finalize_incident(&mut self) {
        if let Some(mut inc) = self.current.take() {
            inc.recovery_secs = self.recovery.recovery_secs();
            inc.downtime_secs = self.recovery.downtime_secs;
            inc.peak_score = inc.peak_score.max(self.recovery.peak_score);
            inc.close(epoch());
            let detail = format!(
                "duration {}, downtime {}s, availability {:.3}%, detection {}s, mitigation {}s, recovery {}s",
                crate::util::dur_str(inc.duration_secs),
                inc.downtime_secs,
                inc.availability_pct(),
                inc.detection_secs,
                inc.mitigation_secs,
                inc.recovery_secs
            );
            let h = self
                .auditor
                .record("RECOVERY", &inc.id, "NORMAL", "close-incident", &detail)
                .map(|r| r.hash)
                .unwrap_or_default();
            inc.note("RECOVERY", &detail, &h);
            inc.audit_hash = self.auditor.head().to_string();
            self.note(format!(
                "{} RESOLVED — {} downtime, {:.2}% availability",
                inc.id,
                inc.downtime_secs,
                inc.availability_pct()
            ));
            self.fire_alert(
                "RECOVERY",
                &inc.id,
                "NORMAL",
                inc.attack.as_str(),
                inc.peak_score,
                &detail,
            );
            if self.writable() && !self.cfg.fleet_push_url.trim().is_empty() {
                if let Ok(payload) = serde_json::to_string(&inc) {
                    let cfg = self.cfg.clone();
                    fleet_push(&cfg, &payload);
                }
            }
            self.store.incidents.push(inc);
            if self.writable() {
                incident::save(&mut self.store);
            }
            // downtime accounting resets for the next episode
            self.recovery.downtime_secs = 0;
        }
    }

    fn current_id(&self) -> &str {
        self.current.as_ref().map(|i| i.id.as_str()).unwrap_or("-")
    }

    fn publish(&mut self, a: &Assessment) {
        // Full-chain verification is O(chain) and the enforcement probes
        // fork; both are refreshed periodically, not every tick. (The
        // `audit verify` CLI always walks the whole chain on demand.)
        if self.verify_cache.is_none()
            || self.tick_n.saturating_sub(self.last_verify_tick) >= 30
        {
            let v = audit::verify_path(&self.auditor.local.path);
            self.last_verify_tick = self.tick_n;
            self.verify_cache = Some(v);
        }
        let v = self.verify_cache.clone().unwrap_or_default();
        if !v.ok && self.prev_audit_ok {
            self.fire_alert(
                "AUDIT_TAMPER",
                "-",
                "CRITICAL",
                "",
                0,
                &format!("audit chain verification failed: {}", v.reason),
            );
        }
        self.prev_audit_ok = v.ok;
        if self.last_probe_tick.is_none_or(|t| self.tick_n.saturating_sub(t) >= 6) {
            self.last_probe_tick = Some(self.tick_n);
            self.cached_enforcing = self.mitigator.enforcing();
            self.cached_docker_guard = self.mitigator.capable
                && crate::util::run("iptables", &["-S", "DOCKER-USER"])
                    .contains(mitigate_chain());
        }
        let anchor_state = match self.auditor.anchor.as_ref() {
            None => "local hash chain only".to_string(),
            Some(an) if an.failures > 0 => {
                format!(
                    "anchored {} · {} failures (protection unaffected)",
                    an.anchored, an.failures
                )
            }
            Some(an) => format!("anchored {} heads", an.anchored),
        };
        let recent: Vec<Incident> = self
            .store
            .incidents
            .iter()
            .rev()
            .take(20)
            .cloned()
            .collect();
        let active = self.mitigator.active();
        let snap = ShieldSnapshot {
            enabled: self.cfg.ddos_enabled,
            capable: self.mitigator.capable,
            enforcing: self.cached_enforcing,
            level: self.mitigator.level(),
            active_rules: active.len(),
            blocked_sources: self.mitigator.blocked_count(),
            has_rate_limit: self.mitigator.has(RuleKind::RateLimit),
            has_conn_limit: self.mitigator.has(RuleKind::ConnLimit),
            has_filtering: self.mitigator.has(RuleKind::BlockIp)
                || self.mitigator.has(RuleKind::BlockNet),
            has_docker_guard: self.cached_docker_guard,
            recovery: self.recovery.clone(),
            baseline_warm: self.baseline.warm(&self.cfg),
            baseline_pct: self.baseline.warmup_pct(&self.cfg),
            baseline: self.baseline.clone(),
            health: self.health.clone(),
            current_incident: self.current.clone(),
            recent_incidents: recent,
            audit_head: v.head.clone(),
            audit_records: v.records,
            audit_verified: v.ok,
            audit_reason: v.reason.clone(),
            audit_enabled: self.cfg.audit_enabled,
            anchor_configured: self
                .auditor
                .anchor
                .as_ref()
                .map(|a| a.configured())
                .unwrap_or(false),
            anchor_state,
            simulating: self.sim.as_ref().map(|s| s.scenario),
            access_log_present: self.tailer.present,
            access_log_parsed: self.tailer.parsed,
            last_tick: a.at.max(epoch()),
            sample_series_rps: self.ser_rps.clone(),
            sample_series_bps: self.ser_bps.clone(),
            sample_series_conn: self.ser_conn.clone(),
            sample_series_score: self.ser_score.clone(),
            ifaces: self.live_ifaces.clone(),
            live_rx_bps: self.live_rx_bps,
            live_tx_bps: self.live_tx_bps,
            live_rx_pps: self.live_rx_pps,
            live_tx_pps: self.live_tx_pps,
            uptime_ticks: self.tick_n,
            notes: self
                .snap
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .notes
                .clone(),
            state_locked: !self.writable(),
            assessment: a.clone(),
        };
        if self.writable() {
            // Live status snapshot for the CLI/supervisors (atomic replace).
            if let Ok(s) = serde_json::to_string(&snap) {
                let p = std::path::Path::new(&crate::paths::RUN).join("status.json");
                let _ = crate::util::write_atomic(&p, &s);
            }
        }
        *self.snap.lock().unwrap_or_else(|e| e.into_inner()) = snap;
    }
}

fn mitigate_chain() -> &'static str {
    super::mitigate::CHAIN
}

/// Days until TLS cert expiry for a domain, via openssl enddate -> epoch.
/// Domain is validated before it reaches the shell string.
fn cert_days_left(domain: &str) -> Option<i64> {
    if !crate::util::valid_domain(domain) {
        return None;
    }
    let out = crate::util::sh(&format!(
        "echo | timeout 6 openssl s_client -servername {} -connect {}:443 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null",
        domain, domain
    ));
    let enddate = out.trim().strip_prefix("notAfter=")?.trim();
    if !enddate
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | ':' | '+' | '-'))
    {
        return None;
    }
    let expiry: i64 = crate::util::sh(&format!("date -d '{}' +%s", enddate))
        .trim()
        .parse()
        .ok()?;
    Some((expiry - epoch() as i64) / 86_400)
}

/// Pure upstream-escalation trigger: sustained volumetric classification
/// past `after_secs`, at most once per `cooldown_secs`, only when a command
/// is configured.
fn upstream_due(since: u64, last: u64, now: u64, after: u64, cooldown: u64, cmd_set: bool) -> bool {
    cmd_set
        && after > 0
        && since > 0
        && now.saturating_sub(since) >= after
        && now.saturating_sub(last) >= cooldown
}

/// POST a finalized incident to the fleet controller (HMAC-signed with
/// fleet_push_secret). Synchronous with a 5s curl cap: called from
/// finalize_incident, often immediately before process exit, where a
/// detached thread would be killed before it ever ran.
fn fleet_push(cfg: &Config, payload: &str) {
    let sig =
        crate::sha256::hmac_sha256_hex(cfg.fleet_push_secret.as_bytes(), payload.as_bytes());
    let header = format!("X-Nimbusa-Signature: {sig}");
    let _ = crate::util::run_status(
        "curl",
        &[
            "-s",
            "-m",
            "5",
            "-o",
            "/dev/null",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-H",
            &header,
            "-d",
            payload,
            &cfg.fleet_push_url,
        ],
    );
}

fn push_series(v: &mut Vec<u64>, x: u64) {
    v.push(x);
    if v.len() > SERIES_LEN {
        v.remove(0);
    }
}

fn summarize(o: &super::mitigate::Outcome) -> String {
    let mut parts = Vec::new();
    if !o.applied.is_empty() {
        parts.push(format!("applied: {}", o.applied.join(", ")));
    }
    if !o.skipped.is_empty() {
        let n = o.skipped.len();
        parts.push(format!("{} skipped", n));
    }
    if !o.failed.is_empty() {
        parts.push(format!("failed: {}", o.failed.join(", ")));
    }
    if parts.is_empty() {
        "no change".into()
    } else {
        parts.join("; ")
    }
}

/// One-line human status used by the CLI `ddos status`.
pub fn status_line(s: &ShieldSnapshot) -> String {
    format!(
        "score {}/100 {} · {} · {} req/s (baseline {:.1}) · {} · {}",
        s.assessment.score,
        s.assessment.threat.as_str(),
        s.recovery.state.as_str(),
        s.assessment.metrics.rps as u64,
        s.assessment.metrics.rps_base,
        human_bps(s.assessment.metrics.rx_bps),
        if s.enforcing {
            "ENFORCING"
        } else if s.capable {
            "ready"
        } else {
            "observe-only"
        }
    )
}

/// The dashboard "PROTECTED / NORMAL / …" line.
pub fn posture(s: &ShieldSnapshot) -> (&'static str, &'static str) {
    if !s.enabled {
        return ("DISABLED", "shield is turned off");
    }
    match s.recovery.state {
        RState::Normal | RState::Anomaly => {
            if s.enforcing {
                ("PROTECTED", "monitoring · enforcement path armed")
            } else if s.capable {
                (
                    "READY",
                    "monitoring · run `nimbusa ddos enable` to arm enforcement",
                )
            } else {
                ("OBSERVING", "monitoring · not privileged to enforce")
            }
        }
        RState::RecoveryPending | RState::Recovering | RState::HealthVerification => (
            "RECOVERING",
            "attack subsided · verifying health before rollback",
        ),
        _ => ("UNDER ATTACK", "active mitigation in progress"),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;
    use super::upstream_due;
    #[cfg(unix)]
    use std::time::Duration;

    #[cfg(unix)]
    fn test_cfg() -> Config {
        Config {
            sample_interval_secs: 1,
            ..Config::default()
        }
    }

    #[cfg(unix)]
    fn poll_until<F: Fn(&ShieldSnapshot) -> bool>(sh: &Shield, what: &str, f: F) {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            if f(&sh.read()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("timed out waiting for {what}");
    }

    #[test]
    fn upstream_escalation_trigger_timing() {
        let t0 = 1_700_000_000u64; // realistic epoch base (last=0 means never fired)
        // not before `after`, not without a command, not inside cooldown
        assert!(!upstream_due(t0, 0, t0 + 9, 10, 600, true));
        assert!(upstream_due(t0, 0, t0 + 10, 10, 600, true));
        assert!(!upstream_due(t0, 0, t0 + 10, 10, 600, false));
        assert!(!upstream_due(t0, 0, t0 + 10, 0, 600, true));
        assert!(!upstream_due(t0, t0 + 15, t0 + 20, 10, 600, true));
        assert!(upstream_due(t0, t0 + 15, t0 + 615, 10, 600, true));
        assert!(!upstream_due(0, 0, t0 + 9999, 10, 600, true));
    }

    #[cfg(unix)]
    #[test]
    fn engine_ticks_immediately_and_second_engine_is_locked_out() {
        // One combined test: two engine tests running in parallel would race
        // for the single-writer lock and flake each other.
        let a = Shield::spawn(test_cfg());
        // tick-on-start: a real assessment well within one sample interval.
        poll_until(&a, "first tick", |s| s.assessment.at > 0);
        // uptime_ticks>=1: the default snapshot has state_locked=false too,
        // so only a published snapshot proves ownership either way.
        poll_until(&a, "first engine owning the lock", |s| {
            s.uptime_ticks >= 1 && !s.state_locked
        });
        let b = Shield::spawn(test_cfg());
        poll_until(&b, "second engine reporting locked", |s| s.state_locked);
        b.shutdown_and_wait(Duration::from_secs(5));
        a.shutdown_and_wait(Duration::from_secs(5));
    }
}
