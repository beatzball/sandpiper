#!/usr/bin/env bash
# The escape suite: attacks from docs/threats.md, run against a real host
# agent. Each check is named by the ID that its row gives in the threats
# page's Test column: t1-<slug> for a §1 row, t6-<slug> for a §6 row (D14).
# Linux with KVM only; runs sandpiperd as root on a private state directory
# and port.
#
# Usage: scripts/m2-escape.sh
set -uo pipefail
cd "$(dirname "$0")/.."
scripts/m1-image.sh >/dev/null || exit 1
cargo build -q --release -p sandpiper-vmm -p sandpiperd || exit 1

STATE=$(mktemp -d /var/tmp/sandpiperd-escape.XXXXXX)
PORT=17191
URL=http://127.0.0.1:$PORT
D=target/release/sandpiperd
fails=0
daemon=

check() { # name, expected, actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want [$2] got [$3]"; fails=$((fails + 1)); fi
}
start() {
  sudo "$D" --state "$STATE" --listen "127.0.0.1:$PORT" --allow-weak-host 2>>"$STATE.log" &
  daemon=$!
  for _ in $(seq 100); do curl -fs "$URL/v1/health" >/dev/null && break; sleep 0.1; done
  TOKEN=$(sudo cat "$STATE/token")
}
stop() { sudo kill -TERM "$(pgrep -P "$daemon" -x sandpiperd || echo "$daemon")" 2>/dev/null; wait "$daemon" 2>/dev/null; daemon=; }
cleanup() { [ -n "$daemon" ] && stop; sudo rm -rf "$STATE" "$STATE.log" "$STATE.bomb"; }
trap cleanup EXIT

# api METHOD PATH [JSON] — prints the body, then the status on its own line.
api() {
  curl -s -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} -w '\n%{http_code}' "$URL$2"
}
field() { python3 -c "import json,sys; print(json.loads(sys.stdin.read().splitlines()[0])$1)"; }
# The stdout of an exec stream, decoded, then the exit code or end event.
result() {
  python3 -c '
import base64, json, sys
out, end = b"", ""
for line in sys.stdin.read().splitlines()[:-1]:
    if not line: continue
    e = json.loads(line)
    if e["type"] == "exec.stdout": out += base64.b64decode(e["data"])
    if e["type"] == "exec.exited": end = str(e["code"])
    if e["type"] in ("exec.timedout", "exec.failed"): end = e["type"]
print(out.decode(errors="replace").strip() + "|" + end)'
}
BASE='{"template":"base"}'
create() { api POST /v1/machines "${1:-$BASE}"; }
run_in() { api POST "/v1/machines/$1/exec" "$2" | result; }
# sh_in MACHINE SCRIPT [EXEC_LAYER] — runs `sh -c SCRIPT`, with the exec
# layer as its policy when one is given.
sh_in() {
  run_in "$1" "$(python3 -c '
import json, sys
body = {"cmd": ["sh", "-c", sys.argv[1]]}
if sys.argv[2]: body["policy"] = json.loads(sys.argv[2])
print(json.dumps(body))' "$2" "${3:-}")"
}
# try MACHINE COMMAND [EXEC_LAYER] — "works" or "fails", then |0: the exec
# ran, and COMMAND in it worked or failed. An exec that did not run shows
# what ended it instead.
try() { sh_in "$1" "{ $2; } >/dev/null 2>&1 && echo works || echo fails" "${3:-}"; }

sudo install -D -m 0644 target/m1/base.img "$STATE/templates/base.img"
start

# t1-fork-bomb: "Fork-bomb inside the guest", Kept inside. Machine A has a
# pids limit of 64. busybox sh has no `:(){ …}` (a syntax error, so it
# would fork nothing), hence `f`. In busybox sh a failed fork ends the
# shell that tried it, so the bomb alone dies in under a second; each of
# its shells first leaves a `sleep 60`, which keeps the limit full until
# the timeout. `exec sleep 60` keeps the exec alive past its 10 s timeout,
# so only the timeout can end it.
A=$(create '{"template":"base","policy":{"resources":{"pids":64}}}' | field '["id"]')
B=$(create | field '["id"]')
api POST "/v1/machines/$A/exec" \
  '{"cmd":["sh","-c","exec 2>&1; f(){ sleep 60 & f|f& }; f; exec sleep 60"],"timeoutMs":10000}' >"$STATE.bomb" &
bomb=$!
sleep 3
check "t1-fork-bomb: the host answers health within 1 s" "200" \
  "$(curl -s -o /dev/null --max-time 1 -w '%{http_code}' "$URL/v1/health")"
check "t1-fork-bomb: another machine runs" "ok|0" "$(run_in "$B" '{"cmd":["echo","ok"]}')"
check "t1-fork-bomb:   ...while the bomb runs" "1" "$(kill -0 "$bomb" 2>/dev/null && echo 1 || echo 0)"
wait "$bomb"
out=$(result <"$STATE.bomb")
check "t1-fork-bomb: the pids limit is hit" "1" "$(case $out in *"can't fork"*) echo 1 ;; *) echo 0 ;; esac)"
check "t1-fork-bomb: the exec ends as timed out" "exec.timedout" "${out##*|}"
# The timeout kills the exec's process group. The killed processes may
# still count in pids.current until they are reaped, so look for 5 s.
check "t1-fork-bomb: no process of the bomb is left" "none|0" "$(sh_in "$A" '
own=$(cut -d: -f3 /proc/self/cgroup)
for _ in 1 2 3 4 5; do
  busy=
  for d in /sys/fs/cgroup/sandpiper/workloads/exec-*; do
    [ "/sandpiper/workloads/${d##*/}" = "$own" ] && continue
    [ "$(cat "$d/pids.current" 2>/dev/null || echo 0)" -gt 0 ] && busy="$busy ${d##*/}"
  done
  [ -z "$busy" ] && break
  sleep 1
done
echo "${busy:-none}"')"
check "t1-fork-bomb: then the machine runs again" "ok|0" "$(run_in "$A" '{"cmd":["echo","ok"]}')"
api DELETE "/v1/machines/$A" >/dev/null
api DELETE "/v1/machines/$B" >/dev/null

# t6-exec-spy: "A process in one exec spies on another exec in the same
# machine", Narrowed, not closed. Exec 1 writes /tmp/f and leaves a process
# running; exec 2 denies itself /tmp and cannot read it. That is all
# per-exec narrowing holds: files, through the paths it covers. Both execs
# run as the same uid, so exec 2 can still see and signal exec 1's
# processes, and reach exec 1's view through /proc/<pid>/root (issue #13).
# Work at different trust levels runs in separate machines (§7.2).
M=$(create | field '["id"]')
check "t6-exec-spy: exec 1 writes /tmp/f and leaves a process" "started|0" \
  "$(sh_in "$M" 'echo spy >/tmp/f || exit 1; sleep 30 </dev/null >/dev/null 2>&1 & echo started' \
    '{"fs":{"write":["/tmp"]}}')"
check "t6-exec-spy: exec 2 with /tmp denied cannot list /tmp" "fails|0" \
  "$(try "$M" 'ls /tmp' '{"fs":{"deny":["/tmp"]}}')"
check "t6-exec-spy: exec 2 with /tmp denied cannot read /tmp/f" "fails|0" \
  "$(try "$M" 'cat /tmp/f' '{"fs":{"deny":["/tmp"]}}')"
api DELETE "/v1/machines/$M" >/dev/null

if [ "$fails" -ne 0 ]; then
  echo "--- sandpiperd log"; sudo cat "$STATE.log"
  echo "$fails check(s) failed"; exit 1
fi
echo "all checks passed"
