#!/usr/bin/env bash
# Policy and in-guest confinement checks (DESIGN.md §7, §7.1, §7.2):
# widening refused at every layer, and the filesystem view, pids limit and
# loopback inside the guest. Linux with KVM only; runs sandpiperd as root on
# a private state directory and port. Ends with scripts/m2-escape.sh, so one
# command runs both.
#
# Usage: scripts/m2-policy-smoke.sh
set -uo pipefail
cd "$(dirname "$0")/.."
scripts/m1-image.sh >/dev/null || exit 1
TEMPLATE=node scripts/m1-image.sh >/dev/null || exit 1
cargo build -q --release -p sandpiper-vmm -p sandpiperd || exit 1

STATE=$(mktemp -d /var/tmp/sandpiperd-policy.XXXXXX) || exit 1
PORT=17201
URL=http://127.0.0.1:$PORT
D=target/release/sandpiperd
fails=0
daemon=

check() { # name, expected, actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want [$2] got [$3]"; fails=$((fails + 1)); fi
}
start() { # [sandpiperd flags...]
  sudo "$D" --state "$STATE" --listen "127.0.0.1:$PORT" --allow-weak-host "$@" 2>>"$STATE.log" &
  daemon=$!
  for _ in $(seq 100); do curl -fs "$URL/v1/health" >/dev/null && break; sleep 0.1; done
  TOKEN=$(sudo cat "$STATE/token")
}
stop() { sudo kill -TERM "$(pgrep -P "$daemon" -x sandpiperd || echo "$daemon")" 2>/dev/null; wait "$daemon" 2>/dev/null; daemon=; }
cleanup() { [ -n "$daemon" ] && stop; sudo rm -rf "$STATE" "$STATE.log" "$STATE.npm" "$STATE.pool.json" "$STATE.wide.json"; }
trap cleanup EXIT

# api METHOD PATH [JSON] — prints the body, then the status on its own line.
api() {
  curl -s -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} -w '\n%{http_code}' "$URL$2"
}
status() { tail -n1; }
field() { python3 -c "import json,sys; print(json.loads(sys.stdin.read().splitlines()[0])$1)"; }
# The text of an error body before its first colon: "machine layer widens fs.write[0]".
reason() { field '["error"]' | cut -d: -f1; }
events() { curl -s --max-time 3 -H "Authorization: Bearer $TOKEN" "$URL/v1/events?machine=$1"; }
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
# The exec.error messages of an exec stream, one a line.
errors() {
  python3 -c '
import json, sys
for line in sys.stdin.read().splitlines()[:-1]:
    if line and json.loads(line)["type"] == "exec.error": print(json.loads(line)["message"])'
}
BASE='{"template":"base"}'
create() { api POST /v1/machines "${1:-$BASE}"; }
run_in() { api POST "/v1/machines/$1/exec" "$2" | result; }
# exec_body CMD [EXEC_LAYER] — an exec request for `sh -c CMD`, with the exec
# layer as its policy when one is given.
exec_body() {
  python3 -c '
import json, sys
body = {"cmd": ["sh", "-c", sys.argv[1]]}
if sys.argv[2]: body["policy"] = json.loads(sys.argv[2])
print(json.dumps(body))' "$1" "${2:-}"
}
# sh_in MACHINE SCRIPT [EXEC_LAYER] — runs `sh -c SCRIPT` in the machine.
sh_in() { run_in "$1" "$(exec_body "$2" "${3:-}")"; }
# try MACHINE COMMAND [EXEC_LAYER] — "works" or "fails", then |0: the exec
# ran, and COMMAND in it worked or failed. An exec that did not run shows
# what ended it instead.
try() { sh_in "$1" "{ $2; } >/dev/null 2>&1 && echo works || echo fails" "${3:-}"; }

sudo install -D -m 0644 target/m1/base.img "$STATE/templates/base.img"
sudo install -D -m 0644 target/m1/node.img "$STATE/templates/node.img"
start

# Widening is refused, naming the layer (§7.1).
out=$(create '{"template":"base","policy":{"fs":{"write":["/etc"]}}}')
check "widening at create is refused" "400" "$(echo "$out" | status)"
check "  ...naming the machine layer and fs.write" "machine layer widens fs.write[0]" "$(echo "$out" | reason)"
W=$(create '{"template":"base","policy":{"fs":{"write":["/work"]}}}' | field '["id"]')
out=$(api POST "/v1/machines/$W/exec" '{"cmd":["true"],"policy":{"fs":{"write":["/tmp"]}}}')
check "widening at exec is refused" "400" "$(echo "$out" | status)"
check "  ...naming the exec layer" "exec layer widens fs.write[0]" "$(echo "$out" | reason)"
check "an exec may not narrow resources.cpus" "400" \
  "$(api POST "/v1/machines/$W/exec" '{"cmd":["true"],"policy":{"resources":{"cpus":1}}}' | status)"

# The template file is a layer between the pool and the machine.
echo '{"resources":{"pids":128}}' | sudo tee "$STATE/templates/base.policy.json" >/dev/null
out=$(create '{"template":"base","policy":{"resources":{"pids":256}}}')
check "template file: a create wider than the template is refused" "400" "$(echo "$out" | status)"
check "  ...naming the machine layer" "machine layer widens resources.pids" "$(echo "$out" | reason)"
sudo rm "$STATE/templates/base.policy.json"

# The filesystem view of each exec (§7).
M=$(create | field '["id"]')
check "a write outside fs.write fails" "Read-only file system|0" \
  "$(sh_in "$M" 'touch /etc/x 2>&1 | grep -o "Read-only file system"')"
check "a write inside fs.write works" "works|0" "$(try "$M" 'touch /work/x')"
# Every mount point other than /proc and /dev, which the view makes fresh.
check "submounts stay read-only" "none|0" "$(sh_in "$M" '
n=0 open=
while read -r _ mp _; do
  case $mp in /proc*|/dev*) continue ;; esac
  n=$((n + 1))
  touch "$mp/.sp-x" 2>/dev/null && open="$open $mp"
done </proc/self/mounts
if [ "$n" -lt 2 ]; then echo "only $n mount point(s)"; else echo "${open:-none}"; fi' \
  '{"fs":{"read":["/"],"write":[]}}')"
check "/dev/shm: an exec writes it" "works|0" "$(try "$M" 'touch /dev/shm/x')"
check "  ...and the next exec does not see it" "fails|0" "$(try "$M" 'ls /dev/shm/x')"
check "minimal /dev" "fd full null random shm stderr stdin stdout tty urandom zero|0" \
  "$(sh_in "$M" 'echo $(ls /dev)')"
check "/etc/sandpiper-template is there to read" "works|0" "$(try "$M" 'cat /etc/sandpiper-template')"
check "deny wins over read" "fails|0" \
  "$(try "$M" 'cat /etc/sandpiper-template' '{"fs":{"read":["/"],"deny":["/etc"]}}')"
check "cannot undo the view: unshare -m" "fails|0" \
  "$(sh_in "$M" 'command -v unshare >/dev/null || { echo missing; exit; }; unshare -m true 2>/dev/null && echo works || echo fails')"
check "cannot undo the view: mount" "fails|0" "$(try "$M" 'mount -t tmpfs x /mnt')"
check "pids: a limit of 32 stops a loop of 64 background sleeps" "1" "$(sh_in "$M" '
exec 2>&1
i=0
while [ $i -lt 64 ]; do sleep 5 </dev/null >/dev/null 2>&1 & i=$((i + 1)); done
echo "started $i"' '{"resources":{"pids":32}}' | grep -q "can't fork" && echo 1 || echo 0)"
api DELETE "/v1/machines/$M" >/dev/null

# The kernel holds pids.max on fork, not on a move into a cgroup, so the
# guest agent holds it for the move (§4.2). Exec 1 leaves 8 tasks running in
# a machine limited to 8: its own shell is gone when the last one starts.
F=$(create '{"template":"base","policy":{"resources":{"pids":8}}}' | field '["id"]')
check "pids: exec 1 leaves the machine full" "|0" "$(sh_in "$F" '
i=0
while [ $i -lt 6 ]; do sleep 10 </dev/null >/dev/null 2>&1 & i=$((i + 1)); done
(while [ -e /proc/$$ ]; do :; done; sleep 10 & exec sleep 10) </dev/null >/dev/null 2>&1 &')"
sleep 1
out=$(api POST "/v1/machines/$F/exec" "$(exec_body 'cat /sys/fs/cgroup/sandpiper/workloads/pids.current')")
check "  ...exec 2 is refused, not run as a ninth task" "|126" "$(echo "$out" | result)"
check "  ...naming the pids limit" "1" "$(echo "$out" | errors | grep -c 'pids limit')"
sleep 10
check "  ...and an exec runs once that work has ended" "ok|0" "$(run_in "$F" '{"cmd":["echo","ok"]}')"
api DELETE "/v1/machines/$F" >/dev/null

# A machine that may write only /work.
check "symlink to a denied path: exec 1 makes it" "works|0" "$(try "$W" 'ln -s /etc/sandpiper-template /work/l')"
check "  ...exec 2 with /etc denied cannot read through it" "fails|0" \
  "$(try "$W" 'cat /work/l' '{"fs":{"deny":["/etc"]}}')"
check "symlink that widens a prefix: exec 1 makes it" "works|0" "$(try "$W" 'ln -s /tmp /work/out')"
out=$(api POST "/v1/machines/$W/exec" "$(exec_body 'touch /work/out/x' '{"fs":{"write":["/work/out"]}}')")
check "  ...exec 2 that may write it is refused" "|126" "$(echo "$out" | result)"
check "  ...naming /work/out and /tmp" '"/work/out" resolves to "/tmp"' \
  "$(echo "$out" | errors | grep -o '"/work/out" resolves to "/tmp"')"
check "  ...and the machine cannot write /tmp" "fails|0" "$(try "$W" 'touch /tmp/x')"
# With -p, so that only the deny can stop it.
check "a deny path that does not exist stays denied" "fails|0" \
  "$(try "$W" 'mkdir -p /work/secret/x' '{"fs":{"write":["/work"],"deny":["/work/secret"]}}')"
# The cover of a deny and the directories above it are pinned, so a rename
# cannot move the file out from under it. An exec-level deny makes
# the same cover as a machine-level one, and lets exec A write the file.
check "deny holds after a rename: exec A writes the file" "works|0" \
  "$(try "$W" 'mkdir -p /work/repo && echo TOP >/work/repo/.env')"
check "  ...exec 1 with it denied cannot rename its directory" "fails|0" \
  "$(try "$W" 'mv /work/repo /work/moved' '{"fs":{"deny":["/work/repo/.env"]}}')"
check "  ...and exec 2 cannot read it by either name" "done|0" \
  "$(sh_in "$W" 'cat /work/repo/.env 2>/dev/null; cat /work/moved/.env 2>/dev/null; echo done' \
    '{"fs":{"deny":["/work/repo/.env"]}}')"
evs=$(events "$W")
check "events: machine.created holds the policy" '["/work"]' "$(echo "$evs" | python3 -c '
import json, sys
e = next(e for e in map(json.loads, sys.stdin) if e["type"] == "machine.created")
print(json.dumps(e["policy"]["fs"]["write"]))')"
check "events: exec.started holds fs, pids and noNet" "fs pids noNet" "$(echo "$evs" | python3 -c '
import json, sys
e = next(e for e in map(json.loads, sys.stdin) if e["type"] == "exec.started")
print(" ".join(k for k in ("fs", "pids", "noNet") if k in e))')"
api DELETE "/v1/machines/$W" >/dev/null

# The wall check runs its probe in a view of its own, so a narrow fs.read
# does not stop the machine starting.
out=$(create '{"template":"base","policy":{"fs":{"read":["/usr","/lib","/bin"]}}}')
check "wall probe keeps its own view: a machine with a narrow fs.read starts" "201 running" \
  "$(echo "$out" | status) $(echo "$out" | field '["state"]')"
R=$(echo "$out" | field '["id"]')
check "a read outside fs.read fails" "fails|0" "$(try "$R" 'cat /etc/sandpiper-template')"
check "a read inside fs.read works" "works|0" "$(try "$R" 'ls /usr')"
api DELETE "/v1/machines/$R" >/dev/null

N=$(create '{"template":"node"}' | field '["id"]')
check "loopback works" "ok|0" "$(run_in "$N" "$(python3 -c 'import json,sys; print(json.dumps({"cmd": sys.argv[1:]}))' node -e \
  "const n=require('net');n.createServer(s=>s.end('ok')).listen(8080,'127.0.0.1',()=>n.connect(8080,'127.0.0.1').on('data',d=>{console.log(String(d));process.exit(0)}))")")"
api DELETE "/v1/machines/$N" >/dev/null

if command -v npm >/dev/null; then
  check "client: the TypeScript integration test passes" "0" \
    "$(cd clients/ts && SANDPIPER_URL=$URL SANDPIPER_TOKEN=$TOKEN npm run test:integration >"$STATE.npm" 2>&1; echo $?)"
else
  echo "skip client: npm not found"
fi
stop

# The pool file is the top layer; one that widens the host's flags stops
# the host agent at start.
cat >"$STATE.pool.json" <<'EOF'
{
  "fs": { "read": ["/"], "write": ["/work"], "deny": [] },
  "net": { "egress": "none", "allow": [], "expose": false },
  "secrets": [],
  "resources": { "cpus": 1, "memoryMb": 512, "diskMb": 4096, "pids": 1024 },
  "time": { "idleMs": 900000, "maxMs": 14400000, "execMaxMs": 3600000 }
}
EOF
start --pool-policy "$STATE.pool.json"
out=$(create '{"template":"base","policy":{"fs":{"write":["/tmp"]}}}')
check "pool file: a create wider than the pool is refused" "400" "$(echo "$out" | status)"
check "  ...naming the machine layer" "machine layer widens fs.write[0]" "$(echo "$out" | reason)"
stop
sed 's/"pids": 1024/"pids": 2048/' "$STATE.pool.json" >"$STATE.wide.json"
out=$(timeout 30 sudo "$D" --state "$STATE" --listen "127.0.0.1:$PORT" --allow-weak-host \
  --pool-policy "$STATE.wide.json" 2>&1)
rc=$?
check "pool file wider than the host: the host agent exits non-zero" "1" \
  "$([ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && echo 1 || echo 0)"
check "  ...and says why" "1" "$(echo "$out" | grep -c 'widens the host ceiling')"

if [ "$fails" -ne 0 ]; then
  echo "--- sandpiperd log"; sudo cat "$STATE.log"
  [ -f "$STATE.npm" ] && { echo "--- client test"; cat "$STATE.npm"; }
  echo "$fails check(s) failed"
else
  echo "all policy checks passed"
fi
echo "--- scripts/m2-escape.sh"
scripts/m2-escape.sh || exit 1
[ "$fails" -eq 0 ] || exit 1
