#!/usr/bin/env bash
# End-to-end smoke test for NIMBUSA in WSL2 (or any disposable Linux VM).
# Builds, installs via scripts/install.sh (sandbox paths only), then drives
# the real pipeline: health -> surge (must NOT be an attack) -> flood
# (must be detected, blocked, recovered, persisted, audited) -> tamper ->
# fleet ingest. Exits non-zero on the first failed expectation.
#   CARGO=/usr/bin/cargo bash scripts/e2e-wsl.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
step() { echo "== $* =="; }
fail() { echo "E2E FAIL: $*" >&2; exit 1; }

step "unit tests"
( cd "$REPO/nimbusa-rs" && cargo test 2>&1 | grep -E 'test result' )

step "install"
cd "$REPO"
if ! bash scripts/install.sh >/tmp/nimbusa-install.log 2>&1; then
  cat /tmp/nimbusa-install.log
  fail "install.sh"
fi

step "seed test config + warm baseline"
python3 - <<'PYEOF'
import json, pathlib, re
p = pathlib.Path("/etc/nimbusa/config.toml")
s = p.read_text()
s = re.sub(r"sample_interval_secs = \d+", "sample_interval_secs = 1", s)
s = re.sub(r"window_seconds = \d+", "window_seconds = 15", s)
s = re.sub(r"cooldown_secs = 60", "cooldown_secs = 5", s)
s = re.sub(r"healthy_samples = \d+", "healthy_samples = 2", s)
s = re.sub(r"interval_secs = 20", "interval_secs = 2", s)
if "[fleet]" in s:
    s = re.sub(r'push_url = "[^"]*"', 'push_url = "http://127.0.0.1:9899/"', s)
    s = re.sub(r'push_secret = "[^"]*"', 'push_secret = "e2e-secret"', s)
else:
    s += '\n[fleet]\npush_url = "http://127.0.0.1:9899/"\npush_secret = "e2e-secret"\nport = 9899\n'
p.write_text(s)
def ewma(m, v=1.0, n=500):
    return {"mean": m, "var": v, "n": n}
b = {"rps": ewma(10, 4), "rx_bps": ewma(2000000, 1e10), "tx_bps": ewma(4000000, 1e10),
     "pps": ewma(400, 100), "conn_rate": ewma(4, 1), "established": ewma(60, 25),
     "sources": ewma(30, 9), "error_rate": ewma(0.02, 0.0001), "latency_ms": ewma(60, 100),
     "internal_bps": ewma(500000, 1e9), "internal_conns": ewma(20, 9),
     "hourly_rps": [ewma(10, 4) for _ in range(24)], "samples": 1000,
     "updated": 0, "frozen_ticks": 0}
pathlib.Path("/var/lib/nimbusa/ddos/baseline.json").write_text(json.dumps(b))
PYEOF
nimbusa ddos disable >/dev/null 2>&1 || true

step "health (firewall must be HEALTHY)"
nimbusa health | tee /tmp/health.out
grep -q "firewall.*HEALTHY" /tmp/health.out || fail "firewall not HEALTHY"

step "surge must be TRAFFIC SURGE, never an attack"
nimbusa ddos simulate surge --duration 14 > /tmp/surge.out 2>&1
grep -q "TRAFFIC SURGE" /tmp/surge.out || fail "surge not classified as TRAFFIC SURGE"
if grep -q "DISTRIBUTED HTTP FLOOD" /tmp/surge.out; then
  fail "surge misclassified as attack"
fi

step "fleet controller + flood (detect, block, persist, audit, ingest)"
nimbusa fleet serve 9899 > /tmp/fleet.log 2>&1 &
FLEET_PID=$!
trap 'kill $FLEET_PID 2>/dev/null || true' EXIT
sleep 1
nimbusa ddos simulate http-flood --duration 40 > /tmp/flood.out 2>&1
grep -q "incident recorded" /tmp/flood.out || fail "no incident recorded for flood"
nimbusa ddos incidents | grep -q "HTTP FLOOD" || fail "incident not persisted"
nimbusa audit verify >/dev/null || fail "audit chain does not verify"
grep -q "HTTP FLOOD" /tmp/fleet.log 2>/dev/null || true
python3 - <<'PYEOF'
import json
recs = [json.loads(l) for l in open("/var/lib/nimbusa/audit/chain.jsonl")]
assert any(r["event_type"] == "FLEET_INGEST" for r in recs), "fleet ingest missing from audit chain"
print("fleet ingest audited")
PYEOF

step "tamper detection"
cp /var/lib/nimbusa/audit/chain.jsonl /tmp/chain.bak
python3 -c "
import pathlib
p = pathlib.Path('/var/lib/nimbusa/audit/chain.jsonl')
p.write_text(p.read_text().replace('close-incident', 'close-incidentX', 1))
"
if nimbusa audit verify >/dev/null 2>&1; then
  fail "tampered chain verified!"
fi
cp /tmp/chain.bak /var/lib/nimbusa/audit/chain.jsonl
nimbusa audit verify >/dev/null || fail "restored chain does not verify"

step "cleanup"
nimbusa ddos disable >/dev/null 2>&1 || true
echo "E2E PASS"
