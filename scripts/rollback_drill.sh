#!/usr/bin/env bash
# Disposable-resolver drill: install generation 1, update to generation 2,
# revert to generation 1, querying after every step. Private ports only
# (5371 hosts backend, 5381 RPZ backend, 5390 stub upstream); nothing here
# touches a subscriber configuration or the published repo.
set -uo pipefail

# Usage: scripts/rollback_drill.sh [scratch-dir]
# Needs dnsmasq and dig on the host; the RPZ half also needs docker and the
# mvance/unbound:1.22.0 image. Ports 5371 (hosts), 5381 (RPZ) and 5390 (stub
# upstream) must be free.
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRATCH=${1:-$(mktemp -d -t dnsb-rollback-XXXXXX)}
FIX=$REPO_ROOT/tests/fixtures/rollback
mkdir -p "$SCRATCH"
SERVED=$SCRATCH/served
LOCAL=$SCRATCH/local
REPORT=$SCRATCH/results.txt
OWNER_IP=198.51.100.7
STUB_IP=93.184.216.34
: > "$REPORT"

say() { printf '%s\n' "$*" | tee -a "$REPORT"; }

start_stub() {
  dnsmasq --no-daemon --port=5390 --listen-address=127.0.0.1 --bind-interfaces \
    --no-resolv --address=/#/$STUB_IP > "$SCRATCH/stub.log" 2>&1 &
  STUB_PID=$!
  for _ in $(seq 1 30); do dig +short +time=1 @127.0.0.1 -p 5390 unrelated.rollback.example.com | grep -q "$STUB_IP" && return 0; sleep 0.2; done
  return 1
}

serve_hosts() {  # $1 = generation file
  rm -rf "$SERVED" "$LOCAL"; mkdir -p "$SERVED/services/recommended" "$LOCAL"
  cp "$1" "$SERVED/services/recommended/home_safe.txt"
  # The operator exception is applied locally, exactly as a Pi-hole whitelist
  # edits gravity: the published feed is untouched, the resolver's copy drops
  # the excepted name.
  grep -v " excepted\.rollback\.example\.com$" "$SERVED/services/recommended/home_safe.txt" > "$LOCAL/home_safe.local.txt"
}

serve_rpz() {
  rm -rf "$SERVED"; mkdir -p "$SERVED/rpz/recommended"
  cp "$1" "$SERVED/rpz/recommended/security.rpz"
}

q_hosts() { dig +short +time=2 +tries=1 @127.0.0.1 -p 5371 "$1" A | head -1; }
q_rpz() {
  local out status answer
  out=$(dig +time=2 +tries=1 @127.0.0.1 -p 5381 "$1" A)
  status=$(printf '%s' "$out" | awk '/status:/{print $6}' | tr -d ',')
  answer=$(printf '%s' "$out" | awk '/^;; ANSWER SECTION/{f=1;next} f&&NF{print $5; exit}')
  printf '%s/%s' "${status:-none}" "${answer:-none}"
}

start_dnsmasq() {
  dnsmasq --no-daemon --port=5371 --listen-address=127.0.0.1 --bind-interfaces \
    --no-resolv --server=127.0.0.1#5390 --addn-hosts="$LOCAL/home_safe.local.txt" \
    --log-facility=- > "$SCRATCH/dnsmasq.log" 2>&1 &
  DNSMASQ_PID=$!
  for _ in $(seq 1 30); do dig +short +time=1 @127.0.0.1 -p 5371 unrelated.rollback.example.com | grep -q "$STUB_IP" && return 0; sleep 0.2; done
  return 1
}
stop_dnsmasq() { kill "${DNSMASQ_PID:-0}" 2>/dev/null; wait "${DNSMASQ_PID:-0}" 2>/dev/null; }

start_unbound() {
  docker rm -f dnsb-rb-unbound >/dev/null 2>&1
  docker run -d --name dnsb-rb-unbound --network=host \
    -v "$FIX/unbound.conf":/opt/unbound/etc/unbound/unbound.conf:ro \
    -v "$SERVED/rpz/recommended/security.rpz":/opt/unbound/etc/unbound/rpz.fixture.zone:ro \
    mvance/unbound:1.22.0 >/dev/null
  for _ in $(seq 1 60); do
    dig +time=1 +tries=1 @127.0.0.1 -p 5381 unrelated.rollback.example.com A 2>/dev/null | grep -q "$STUB_IP" && return 0
    sleep 0.3
  done
  docker logs dnsb-rb-unbound 2>&1 | tail -5
  return 1
}
stop_unbound() { docker rm -f dnsb-rb-unbound >/dev/null 2>&1; }

row_hosts() {
  say "  blocked-one=$(q_hosts blocked-one.rollback.example.com) blocked-two=$(q_hosts blocked-two.rollback.example.com) blocked-three=$(q_hosts blocked-three.rollback.example.com) unrelated=$(q_hosts unrelated.rollback.example.com) excepted=$(q_hosts excepted.rollback.example.com)"
}
row_rpz() {
  say "  blocked-one=$(q_rpz blocked-one.rollback.example.com) blocked-two=$(q_rpz blocked-two.rollback.example.com) blocked-three=$(q_rpz blocked-three.rollback.example.com) unrelated=$(q_rpz unrelated.rollback.example.com) excepted=$(q_rpz excepted.rollback.example.com)"
}

start_stub || say "stub upstream failed to start"

say "== hosts backend: dnsmasq $(dnsmasq --version | head -1 | awk '{print $3}') =="
say "generation 1 install"
serve_hosts "$FIX/hosts/v1.txt"
say "  feed sha256       $(sha256sum "$SERVED/services/recommended/home_safe.txt" | cut -d' ' -f1)"
say "  local copy sha256 $(sha256sum "$LOCAL/home_safe.local.txt" | cut -d' ' -f1)"
start_dnsmasq || say "dnsmasq failed to start"
row_hosts
stop_dnsmasq

say "generation 2 update"
serve_hosts "$FIX/hosts/v2.txt"
say "  feed sha256       $(sha256sum "$SERVED/services/recommended/home_safe.txt" | cut -d' ' -f1)"
say "  local copy sha256 $(sha256sum "$LOCAL/home_safe.local.txt" | cut -d' ' -f1)"
start_dnsmasq || say "dnsmasq failed to start"
row_hosts
stop_dnsmasq

say "revert to generation 1"
serve_hosts "$FIX/hosts/v1.txt"
say "  feed sha256       $(sha256sum "$SERVED/services/recommended/home_safe.txt" | cut -d' ' -f1)"
say "  local copy sha256 $(sha256sum "$LOCAL/home_safe.local.txt" | cut -d' ' -f1)"
start_dnsmasq || say "dnsmasq failed to start"
row_hosts
stop_dnsmasq

say ""
say "== RPZ backend: unbound (mvance/unbound:1.22.0), respip module =="
say "generation 1 install"
serve_rpz "$FIX/rpz/v1.zone"
say "  feed sha256 $(sha256sum "$SERVED/rpz/recommended/security.rpz" | cut -d' ' -f1)"
start_unbound || say "unbound failed to start"
row_rpz
stop_unbound

say "generation 2 update"
serve_rpz "$FIX/rpz/v2.zone"
say "  feed sha256 $(sha256sum "$SERVED/rpz/recommended/security.rpz" | cut -d' ' -f1)"
start_unbound || say "unbound failed to start"
row_rpz
stop_unbound

say "revert to generation 1"
serve_rpz "$FIX/rpz/v1.zone"
say "  feed sha256 $(sha256sum "$SERVED/rpz/recommended/security.rpz" | cut -d' ' -f1)"
start_unbound || say "unbound failed to start"
row_rpz
stop_unbound

kill "${STUB_PID:-0}" 2>/dev/null
say ""
say "done"
