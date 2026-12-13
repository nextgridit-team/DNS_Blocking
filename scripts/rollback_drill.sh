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
# Overridable so a busy drill port re-runs on free ones; the ownership guard
# below still refuses to record anything it did not produce.
HOSTS_PORT=${HOSTS_PORT:-5371}
RPZ_PORT=${RPZ_PORT:-5381}
STUB_PORT=${STUB_PORT:-5390}
: > "$REPORT"

say() { printf '%s\n' "$*" | tee -a "$REPORT"; }

# A recorded answer is only worth anything if it came from the resolver this
# script started. Anything already listening on a drill port would answer in its
# place and the record would name the wrong process, so refuse before starting.
claim_port() {  # $1 = port, $2 = what listens there
  if ss -H -ltnu "sport = :$1" 2>/dev/null | grep -q .; then
    say "FATAL: port $1 ($2) already has a listener; refusing to record answers that are not ours"
    ss -H -ltnu "sport = :$1" >> "$REPORT" 2>/dev/null
    exit 2
  fi
}

# Names this generation blocks, read from the file actually being served.
blocked_names_hosts() {
  awk '$1 == "0.0.0.0" && $2 !~ /^excepted\./ { print $2 }' \
    "$SERVED/services/recommended/home_safe.txt"
}
blocked_names_rpz() {
  awk 'NF >= 3 && $2 == "CNAME" && $3 == "." && $1 !~ /^excepted\./ { print $1 }' \
    "$SERVED/rpz/recommended/security.rpz"
}

# Every name the served file blocks must answer the deny this backend produces.
# If one does not, the resolver did not load what we think it loaded and the
# step is not recorded.
expect_denied_hosts() {
  local name answer seen=0
  while read -r name; do
    [ -n "$name" ] || continue
    seen=$((seen + 1))
    answer=$(q_hosts "$name")
    if [ "$answer" != "0.0.0.0" ]; then
      say "  UNPROVEN: $name answered '${answer:-nothing}', expected 0.0.0.0"
      return 1
    fi
  done <<< "$(blocked_names_hosts)"
  [ "$seen" -gt 0 ] || { say "  UNPROVEN: the served hosts file blocks no names"; return 1; }
  return 0
}
expect_denied_rpz() {
  local name answer seen=0
  while read -r name; do
    [ -n "$name" ] || continue
    seen=$((seen + 1))
    answer=$(q_rpz "$name")
    case "$answer" in
      NXDOMAIN/*|NOERROR/0.0.0.0) ;;
      *) say "  UNPROVEN: $name answered '${answer:-nothing}', expected NXDOMAIN or 0.0.0.0"; return 1 ;;
    esac
  done <<< "$(blocked_names_rpz)"
  [ "$seen" -gt 0 ] || { say "  UNPROVEN: the served RPZ zone blocks no names"; return 1; }
  return 0
}

# Start, then prove the backend denies what the served file says it denies.
start_dnsmasq_then_expect() { start_dnsmasq && expect_denied_hosts; }
start_unbound_then_expect() { start_unbound && expect_denied_rpz; }

start_stub() {
  dnsmasq --no-daemon --port="$STUB_PORT" --listen-address=127.0.0.1 --bind-interfaces \
    --no-resolv --address=/#/$STUB_IP > "$SCRATCH/stub.log" 2>&1 &
  STUB_PID=$!
  for _ in $(seq 1 30); do dig +short +time=1 @127.0.0.1 -p "$STUB_PORT" unrelated.rollback.example.com | grep -q "$STUB_IP" && return 0; sleep 0.2; done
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

q_hosts() { dig +short +time=2 +tries=1 @127.0.0.1 -p "$HOSTS_PORT" "$1" A | head -1; }
q_rpz() {
  local out status answer
  out=$(dig +time=2 +tries=1 @127.0.0.1 -p "$RPZ_PORT" "$1" A)
  status=$(printf '%s' "$out" | awk '/status:/{print $6}' | tr -d ',')
  answer=$(printf '%s' "$out" | awk '/^;; ANSWER SECTION/{f=1;next} f&&NF{print $5; exit}')
  printf '%s/%s' "${status:-none}" "${answer:-none}"
}

start_dnsmasq() {
  # `kill 0` signals the whole group, so an unset pid must not expand to 0.
  [ -n "${DNSMASQ_PID:-}" ] && { kill "$DNSMASQ_PID" 2>/dev/null; wait "$DNSMASQ_PID" 2>/dev/null; }
  dnsmasq --no-daemon --port="$HOSTS_PORT" --listen-address=127.0.0.1 --bind-interfaces \
    --no-resolv --server=127.0.0.1#"$STUB_PORT" --addn-hosts="$LOCAL/home_safe.local.txt" \
    --log-facility=- > "$SCRATCH/dnsmasq.log" 2>&1 &
  DNSMASQ_PID=$!
  for _ in $(seq 1 30); do dig +short +time=1 @127.0.0.1 -p "$HOSTS_PORT" unrelated.rollback.example.com | grep -q "$STUB_IP" && return 0; sleep 0.2; done
  tail -5 "$SCRATCH/dnsmasq.log" >> "$REPORT" 2>/dev/null
  return 1
}
stop_dnsmasq() { [ -n "${DNSMASQ_PID:-}" ] && { kill "$DNSMASQ_PID" 2>/dev/null; wait "$DNSMASQ_PID" 2>/dev/null; }; }

start_unbound() {
  docker rm -f dnsb-rb-unbound >/dev/null 2>&1
  # The packaged conf pins the drill ports; render it onto the ones this run
  # claimed so the container cannot answer on a port we did not reserve.
  sed -e "s/^  port: 5381$/  port: $RPZ_PORT/" \
      -e "s/127\.0\.0\.1@5390/127.0.0.1@$STUB_PORT/" \
      "$FIX/unbound.conf" > "$SCRATCH/unbound.conf"
  grep -q "  port: $RPZ_PORT" "$SCRATCH/unbound.conf" || { say "FATAL: could not render the unbound config"; exit 2; }
  docker run -d --name dnsb-rb-unbound --network=host \
    -v "$SCRATCH/unbound.conf":/opt/unbound/etc/unbound/unbound.conf:ro \
    -v "$SERVED/rpz/recommended/security.rpz":/opt/unbound/etc/unbound/rpz.fixture.zone:ro \
    mvance/unbound:1.22.0 >/dev/null
  for _ in $(seq 1 60); do
    dig +time=1 +tries=1 @127.0.0.1 -p "$RPZ_PORT" unrelated.rollback.example.com A 2>/dev/null | grep -q "$STUB_IP" && return 0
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

# Nothing listening on a drill port before we start: an answer we did not
# produce is worse than no answer, because the record cannot name its source.
claim_port "$STUB_PORT" "drill stub upstream"
claim_port "$HOSTS_PORT" "dnsmasq hosts backend"
claim_port "$RPZ_PORT" "unbound RPZ backend"

start_stub || { say "FATAL: stub upstream did not answer"; exit 2; }

# A step is recorded only after the resolver has been observed to deny every
# name the file it was given blocks. `record_or_abort <label> <fn>`.
record_or_abort() {
  if "$1"; then
    return 0
  fi
  say "FATAL: $2 — refusing to record this step; a resolver that did not load the file is not a rollback result"
  stop_dnsmasq
  stop_unbound
  [ -n "${STUB_PID:-}" ] && kill "$STUB_PID" 2>/dev/null
  exit 2
}

say "== hosts backend: dnsmasq $(dnsmasq --version | head -1 | awk '{print $3}') =="
say "generation 1 install"
serve_hosts "$FIX/hosts/v1.txt"
say "  feed sha256       $(sha256sum "$SERVED/services/recommended/home_safe.txt" | cut -d' ' -f1)"
say "  local copy sha256 $(sha256sum "$LOCAL/home_safe.local.txt" | cut -d' ' -f1)"
record_or_abort "start_dnsmasq_then_expect" "generation 1: dnsmasq did not deny the names v1.txt blocks"
row_hosts
stop_dnsmasq

say "generation 2 update"
serve_hosts "$FIX/hosts/v2.txt"
say "  feed sha256       $(sha256sum "$SERVED/services/recommended/home_safe.txt" | cut -d' ' -f1)"
say "  local copy sha256 $(sha256sum "$LOCAL/home_safe.local.txt" | cut -d' ' -f1)"
record_or_abort "start_dnsmasq_then_expect" "generation 2: dnsmasq did not deny the names v2.txt blocks"
row_hosts
stop_dnsmasq

say "revert to generation 1"
serve_hosts "$FIX/hosts/v1.txt"
say "  feed sha256       $(sha256sum "$SERVED/services/recommended/home_safe.txt" | cut -d' ' -f1)"
say "  local copy sha256 $(sha256sum "$LOCAL/home_safe.local.txt" | cut -d' ' -f1)"
record_or_abort "start_dnsmasq_then_expect" "revert: dnsmasq did not deny the names v1.txt blocks"
row_hosts
stop_dnsmasq

say ""
say "== RPZ backend: unbound (mvance/unbound:1.22.0), respip module =="
say "generation 1 install"
serve_rpz "$FIX/rpz/v1.zone"
say "  feed sha256 $(sha256sum "$SERVED/rpz/recommended/security.rpz" | cut -d' ' -f1)"
record_or_abort "start_unbound_then_expect" "generation 1: unbound did not deny the names v1.zone blocks"
row_rpz
stop_unbound

say "generation 2 update"
serve_rpz "$FIX/rpz/v2.zone"
say "  feed sha256 $(sha256sum "$SERVED/rpz/recommended/security.rpz" | cut -d' ' -f1)"
record_or_abort "start_unbound_then_expect" "generation 2: unbound did not deny the names v2.zone blocks"
row_rpz
stop_unbound

say "revert to generation 1"
serve_rpz "$FIX/rpz/v1.zone"
say "  feed sha256 $(sha256sum "$SERVED/rpz/recommended/security.rpz" | cut -d' ' -f1)"
record_or_abort "start_unbound_then_expect" "revert: unbound did not deny the names v1.zone blocks"
row_rpz
stop_unbound

[ -n "${STUB_PID:-}" ] && kill "$STUB_PID" 2>/dev/null
say ""
say "done"
