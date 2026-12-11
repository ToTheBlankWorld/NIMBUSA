<div align="center">

# NIMBUSA

**Autonomous Cloud DDoS Defense & Security Control Center for Linux VPS**

[![CI](https://img.shields.io/github/actions/workflow/status/ToTheBlankWorld/NIMBUSA/ci.yml?branch=main&label=CI)](https://github.com/ToTheBlankWorld/NIMBUSA/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Built_with-Rust-CE422B?style=flat-square&logo=rust&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux_VPS-FCC624?style=flat-square&logo=linux&logoColor=black)
![Tests](https://img.shields.io/badge/Unit_tests-173_passing-2ea44f?style=flat-square)
![Deploy](https://img.shields.io/badge/Deploy-Single_binary-blue?style=flat-square)

Autonomous DDoS detection · mitigation · recovery · tamper-evident security audit

SIH1649 — DDoS Protection System for Cloud · Ministry of Defence (MoD) · SAG, DRDO · Theme: Blockchain & Cybersecurity

![NIMBUSA SHIELD active incident](docs/screenshots/03-active-incident.png)

*Active incident view: every point of the 80/100 score is explained by a live measurement.*

</div>

---

## Overview

NIMBUSA is a single self-contained Rust binary that turns a bare Linux cloud VPS into a security operations center in your terminal. Alongside a full server/firewall control center, it runs **NIMBUSA SHIELD** — an autonomous DDoS defense pipeline that continuously learns what normal traffic looks like, detects abnormal patterns from nine independent signals, classifies the attack, applies layered and reversible mitigation, verifies application health, rolls protections back when the storm passes, and records every step in a tamper-evident SHA-256 audit chain.

```
OBSERVE -> COLLECT -> NORMALIZE -> BASELINE -> DETECT -> CLASSIFY
        -> SCORE -> EXPLAIN -> MITIGATE -> VERIFY -> RECOVER -> AUDIT
```

No configuration to get started. No external services, databases, or ML runtime. One binary, a few megabytes of RAM.

<p align="center">
  <img src="docs/screenshots/02-shield-dashboard.png" width="49%" alt="SHIELD dashboard">
  <img src="docs/screenshots/05-cli.png" width="49%" alt="CLI status, explainability, and audit verification">
</p>

*Left: SHIELD dashboard mid-simulation — score climbing, top source already risk-scored. Right: the same explainable verdict from the CLI.*

![Traffic tab: live per-interface rates and bandwidth history](docs/screenshots/06-traffic.png)

*Traffic tab: live per-interface rates straight from `/proc/net/dev` (no vnstat needed), with historical bandwidth below.*

## Why NIMBUSA

| Design choice | What it means |
|---|---|
| **No magic thresholds** | The risk score is a weighted sum of 9 independent signals. Every point carries the exact measurement behind it — the dashboard never says "AI detected DDoS" without evidence (`nimbusa ddos why`). |
| **False-positive aware** | A viral flash crowd (20× traffic, diverse sources, healthy app) is classified as a **traffic surge**, never auto-blocked. Blocking your own launch day is the outage. |
| **Attack-aware baseline** | The learning model freezes at score ≥ 50, so a 10-minute flood can never teach the system that a flood is normal. |
| **Reversible by design** | Every automatic rule lives in an isolated firewall chain (`NIMBUSA-DDOS` / `NIMBUSA-DDOS6`) with kernel-side TTLs. The permanent blacklist, whitelist, fail2ban, and Docker rules are untouchable, and rollback flushes only what NIMBUSA owns. |
| **Earned recovery** | Rollback requires a cooldown **and** consecutive healthy samples **and** a falling score. One quiet second proves nothing. |
| **Measured metrics** | Detection time, mitigation time, recovery time, and downtime are measured from probes and timestamps — never hard-coded. |
| **Tamper-evident ledger** | Every security event is SHA-256 hash-chained. Any edit, deletion, or reorder is detected by `nimbusa audit verify`, which names the first broken record. |
| **Single-writer state** | A `flock` guarantees exactly one engine (daemon, TUI, or CLI) writes shared state. Concurrent instances observe only — the audit chain can never be corrupted by racing writers. |

## Detection: nine signals, one explainable score

| Signal | Weight | Question it answers |
|---|---:|---|
| Traffic anomaly | 20 | Is the pipe (edge or internal Docker bridge) carrying far more than normal? |
| Request-rate anomaly | 20 | Is the application being asked for far more? |
| Source concentration | 15 | Is one address or network responsible? |
| Endpoint concentration | 10 | Is one resource absorbing everything? |
| Behaviour similarity | 10 | Do many sources act like one coordinated script? |
| Connection anomaly | 10 | Are sockets being created abnormally fast or left half-open? |
| Error-rate anomaly | 5 | Is the application starting to fail? |
| Temporal anomaly | 5 | Is this abnormal *for this hour of the day*? |
| Application health | 5 | Are the protected services actually hurting? |

**Bands:** `0–29` NORMAL · `30–49` ELEVATED · `50–69` SUSPICIOUS · `70–84` ATTACK · `85–100` CRITICAL

**Classifications:** HTTP flood · distributed HTTP flood · endpoint exhaustion · connection/SYN exhaustion · burst attack · slow-request anomaly · volumetric anomaly · internal container-origin anomaly · traffic surge (legitimate).

IPv6 sources are fully detected, scored, and grouped (/64, /32); IPv6 blocking uses a mirrored `ip6tables` + inet6-ipset path where the kernel supports it, and is refused honestly (`MITIGATION_SKIPPED_IPV6`) where it does not.

## Mitigation & recovery

Escalation is cumulative and level-gated by threat band and application health:

| Level | Action |
|---|---|
| L0 | Observe only |
| L1 | Adaptive per-source rate limiting (hashlimit on :80/:443) |
| L2 | Source scoring (worst-offender ranking) |
| L3 | Temporary filtering — block worst-scoring sources (TTL'd ipset entries) |
| L4 | + per-source connection limits + /24 (v6: /64) and /16 (v6: /32) network blocks |
| L5 | + SYN-flood rate ceiling |

Safety rails: whitelisted addresses (and the operator's own SSH source) can never be auto-blocked; private/invalid targets are refused before any firewall call; a hard cap on simultaneous auto-blocks bounds blast radius; every rule carries incident id, reason, level, creation time, expiry, and an honest `applied` flag.

Recovery is a state machine — `NORMAL → ANOMALY → ATTACK_DETECTED → MITIGATING → PROTECTED → RECOVERY_PENDING → RECOVERING → HEALTH_VERIFICATION → NORMAL` — that re-escalates automatically if the attack returns during cooldown, and only rolls back after cooldown + healthy streak + falling score.

## Control center & CLI

The TUI provides nine tabs: Overview, Shield, Services, Domains & Services, Traffic, Security, SSH, Users, and Settings. Everything is also scriptable:

```bash
nimbusa                        # TUI control center
nimbusa doctor                 # environment/capability self-check with fix hints
nimbusa setup web              # first-run preset wizard (quiet|web|api)
nimbusa status                 # host + services + SHIELD summary
nimbusa ddos status            # live risk score, threat, posture (--json available)
nimbusa ddos why               # full explainable breakdown of the current score
nimbusa ddos incidents         # recorded incidents with measured metrics
nimbusa ddos baseline reset    # relearn normal traffic from scratch
nimbusa ddos simulate distributed --confirm-local-test
nimbusa ddos replay access.log # replay a saved log through the detector
nimbusa audit verify           # verify the tamper-evident chain
nimbusa alerts test            # test webhook delivery
nimbusa backup state.tgz       # config+state+audit bundle (SHA-256 manifest)
nimbusa web serve              # read-only web dashboard (loopback)
```

## Quick start

On your VPS, as root:

```bash
git clone https://github.com/ToTheBlankWorld/NIMBUSA.git
cd NIMBUSA
sudo bash scripts/install.sh   # build · install · arm the shield
nimbusa doctor                 # verify the environment
nimbusa                        # launch the control center
```

Always-on, headless (no TUI): `sudo WITH_SERVICE=1 bash scripts/install.sh`, then `systemctl status nimbusa-shield`. The daemon live-reloads config changes (file watch + SIGHUP) and publishes `/run/nimbusa/status.json` each tick, so CLI commands answer instantly from the running engine's state.

## Observability & integrations

- **Status snapshot** — `/run/nimbusa/status.json` for supervisors and tooling.
- **Prometheus metrics** — optional loopback endpoint (`[metrics]`, default `127.0.0.1:9898/metrics` + `/healthz`).
- **Alerts** — JSON webhook POSTs (or an operator command) on detection, recovery, manual rollback, audit-tamper, and TLS cert expiry (<14 days), cooldown-deduped. Presets for Telegram, Discord, and Slack (`nimbusa alerts preset …`).
- **Web dashboard** — `nimbusa web serve`: read-only HTML + `/api/status` JSON, loopback-bound, optional token.
- **Fleet mode** — agents push finalized incidents (HMAC-SHA256 signed) to a `nimbusa fleet serve` controller that verifies, dedupes, stores, and audits them.
- **Upstream escalation** — when a volumetric attack saturates the local link, a configurable operator command fires with a JSON payload (provider API/scrubbing hook; Cloudflare preset included).
- **Reports & bundles** — HTML incident reports (`--html`), evidence bundles with SHA-256 manifest (`--bundle`), and full backup/restore with verified hashes.

## Configuration

`/etc/nimbusa/config.toml` — a small, validated subset (sections + `key = value`). Missing or partially corrupt values keep documented defaults; `nimbusa config validate` reports every correction instead of failing silently. Copy of the effective config: `nimbusa config show`. State lives under `/var/lib/nimbusa` (owner-only permissions) and the audit chain at `/var/lib/nimbusa/audit/chain.jsonl`.

## Security model

See [docs/SECURITY.md](docs/SECURITY.md) for the full model. Highlights:

- Runs as root (it programs ipset/iptables); non-root access requires membership in the `nimbusa` group plus existing admin rights, elevated via a scoped sudoers drop-in. Without privilege it runs **observe-only** and says so.
- No shell-injection surface: external values go through argv exec after strict validation (`valid_ip`, `valid_ip_or_cidr`, `valid_domain`, `valid_username`); the few `sh()` interpolations are constants or validated names only.
- Automatic mitigation is fully isolated from permanent firewall state and expires by kernel TTL even if the process dies.
- The audit anchor (`[audit] anchor_cmd`) is best-effort by design: detection and mitigation never depend on it.
- Parser robustness is regression-tested (truncation/mutation fuzz cases for access logs, config, and the audit chain), and dependencies are audited in CI (`cargo audit`).

## Protection boundary

NIMBUSA protects the **host, application, reverse proxy, services, and internal cloud traffic** on a single VPS — HTTP floods, distributed floods, endpoint/connection exhaustion, burst and internal-origin attacks — keeping the app alive throughout with measured downtime.

It **cannot** absorb an upstream-link-saturating volumetric flood; no single VPS can. For that, the cloud/ISP must supply upstream scrubbing — which is exactly what the `[upstream]` escalation hook is for. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the honest boundary, including IPv6 mitigation scope.

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | System design and data flow |
| [DDoS detection](docs/DDOS.md) | Telemetry, baseline, signals, scoring, classification |
| [Mitigation & recovery](docs/RECOVERY.md) | Escalation levels, isolation, recovery state machine, measured metrics |
| [Security](docs/SECURITY.md) | Privilege model, injection surface, firewall safety, state integrity |
| [Threat model](docs/THREAT_MODEL.md) | Threat → detection → mitigation → residual risk |
| [Demo script](docs/DEMO.md) | Step-by-step SIH demonstration (safe, local-only simulator) |
| [Limitations](docs/LIMITATIONS.md) | Honest protection boundary |
| [SIH1649 mapping](docs/SIH1649_MAPPING.md) | Problem-statement requirements → features → tests |

## Build & test

```bash
cd nimbusa-rs
cargo test            # 173 library tests + binary tests (scoring, baseline,
                      # classification, recovery, mitigation policy, audit
                      # chain tamper detection, config, parsers, simulator…)
cargo clippy --all-targets
cargo build --release # the single nimbusa binary
bash ../scripts/e2e-wsl.sh   # end-to-end smoke test (WSL2 or disposable VM)
```

CI (GitHub Actions) runs the full suite on Linux and Windows, clippy with warnings denied, shellcheck, and `cargo audit` on every push.

## Project layout

```
NIMBUSA
├── nimbusa-rs/                 Rust crate (library + binary)
│   └── src/
│       ├── lib.rs              UI-free tested core
│       ├── main.rs             TUI app loop + control-center tabs
│       ├── ui_shield.rs        SHIELD dashboard + active-incident screen
│       ├── cli.rs              scriptable CLI (doctor/setup/ddos/audit/fleet/web/backup…)
│       ├── config.rs           /etc/nimbusa/config.toml (parse + validate + clamp)
│       ├── sha256.rs           in-tree SHA-256 + HMAC (audit/fleet primitive)
│       ├── firewall.rs         permanent ipset/fail2ban (operator-owned layer)
│       ├── system.rs           host/docker/SSH/users/IP intelligence
│       ├── util.rs / paths.rs  exec helpers, validation, state layout + AVNI migration
│       └── shield/             the DDoS pipeline
│           ├── telemetry.rs    /proc counters + connection census (v4/v6)
│           ├── accesslog.rs    incremental Traefik/nginx/Caddy log tail
│           ├── window.rs       bounded rolling windows
│           ├── baseline.rs     attack-aware EWMA baseline + hourly profile
│           ├── detect.rs       9-signal scoring + classification + suspect ranking
│           ├── health.rs       application-health correlation (+ firewall readiness)
│           ├── mitigate.rs     isolated, TTL'd, reversible mitigation (v4 + v6)
│           ├── recovery.rs     recovery state machine
│           ├── incident.rs     incident records + measured metrics
│           ├── inventory.rs    listening-socket service discovery
│           ├── alerts.rs       webhook/Telegram/Discord/Slack alerting
│           ├── audit.rs        tamper-evident hash chain + anchor + migration
│           ├── simulate.rs     safe local-only attack simulator
│           └── engine.rs       single-writer background orchestrator
├── scripts/                    install.sh · e2e-wsl.sh · firewall helper · systemd unit
├── docs/                       architecture · detection · security · demo · threat model …
└── legacy/                     original Python prototype (reference)
```

---

<div align="center">

**NIMBUSA** — observe · learn · detect · explain · mitigate · recover · audit

Built for SIH1649 · Blockchain & Cybersecurity

</div>
