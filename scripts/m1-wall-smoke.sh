#!/usr/bin/env bash
# Wall check, firewall table and template checks for the host agent. Linux
# with KVM only. Also builds test binaries (in target/wall-tests) that open
# a wall on purpose, and shows the wall check fails those machines.
#
# Usage: scripts/m1-wall-smoke.sh
set -uo pipefail
cd "$(dirname "$0")/.."
scripts/m1-image.sh >/dev/null || exit 1
TEMPLATE=node scripts/m1-image.sh >/dev/null || exit 1
cargo build -q --release -p sandpiper-vmm -p sandpiperd -p sandpiper-proxy || exit 1
cargo build -q --release --target-dir target/wall-tests \
  -p sandpiper-vmm -p sandpiperd -p sandpiper-proxy --features sandpiper-vmm/wall-tests,sandpiperd/wall-tests || exit 1

STATE=$(mktemp -d /var/tmp/sandpiperd-walls.XXXXXX) || exit 1
PORT=17181
URL=http://127.0.0.1:$PORT
fails=0
daemon=
FLAGS=() # more flags for sandpiperd

check() { # name, expected, actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want [$2] got [$3]"; fails=$((fails + 1)); fi
}
start() { # [env...] BIN_DIR
  sudo env "$@" "$BIN/sandpiperd" --state "$STATE" --listen "127.0.0.1:$PORT" --allow-weak-host --vmm "$BIN/sandpiper-vmm" "${FLAGS[@]}" 2>>"$STATE.log" &
  daemon=$!
  # An allowlist machine starts only once the public address is known.
  for _ in $(seq 600); do
    curl -fs "$URL/v1/health" | grep -qv '"publicAddress":"unknown"' && break
    [ -d "/proc/$daemon" ] || { echo "FAIL sandpiperd did not start"; sudo cat "$STATE.log"; exit 1; }
    sleep 0.1
  done
  TOKEN=$(sudo cat "$STATE/token")
}
stop() { sudo kill -TERM "$(pgrep -P "$daemon" -x sandpiperd || echo "$daemon")" 2>/dev/null; wait "$daemon" 2>/dev/null; daemon=; }
cleanup() { [ -n "$daemon" ] && stop; sudo nft delete table inet sandpiper 2>/dev/null; sudo rm -rf "$STATE" "$STATE.log" "$STATE.pool.json" "$STATE.boot"; }
trap cleanup EXIT

api() {
  curl -s -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} -w '\n%{http_code}' "$URL$2"
}
status() { tail -n1; }
field() { python3 -c "import json,sys; print(json.loads(sys.stdin.read().splitlines()[0])$1)"; }
# The walls a machine's check passed, in one line.
walls() {
  events "$1" | python3 -c '
import json, sys
for l in sys.stdin:
    e = json.loads(l)
    if e["type"] == "machine.checked": print(" ".join(e["walls"]))'
}
events() { curl -s --max-time 3 -H "Authorization: Bearer $TOKEN" "$URL/v1/events?machine=$1"; }

sudo install -D -m 0644 target/m1/base.img "$STATE/templates/base.img"
sudo install -D -m 0644 target/m1/node.img "$STATE/templates/node.img"

BIN=target/release
# This dev VM is not hardened (nested, shared CPU), so the checks pass
# --allow-weak-host. Show that the check is there.
if grep -qs '^Vulnerable' /sys/devices/system/cpu/vulnerabilities/*; then
  check "a weak host is refused without --allow-weak-host" "1" \
    "$(sudo "$BIN/sandpiperd" --state "$STATE" --listen 127.0.0.1:$PORT 2>&1 | grep -c 'not hardened')"
fi
start
check "health is ok" "True" "$(curl -s "$URL/v1/health" | field '["ok"]')"
check "firewall table installed" "1" "$(sudo nft list table inet sandpiper >/dev/null 2>&1 && echo 1 || echo 0)"
M=$(api POST /v1/machines '{"template":"base"}' | field '["id"]')
check "every machine is wall-checked" \
  "netns netns-devices cgroup uid guest:vsock guest:net-devices guest:pids-cgroup canary:host-loopback canary:host-lan canary:vmm-netns" "$(walls "$M")"
api DELETE "/v1/machines/$M" >/dev/null

N=$(api POST /v1/machines '{"template":"node"}' | field '["id"]')
check "node template runs node" "2" "$(api POST "/v1/machines/$N/exec" '{"cmd":["node","-e","console.log(1+1)"]}' |
  python3 -c '
import base64, json, sys
print("".join(base64.b64decode(json.loads(l)["data"]).decode() for l in sys.stdin if l.strip() and l.startswith("{") and json.loads(l)["type"] == "exec.stdout").strip())')"
api DELETE "/v1/machines/$N" >/dev/null

# A template with a boot program: it runs as guest root, once, and not before
# the first exec, so not before or during the wall check.
exec_out() { # machine, shell script
  api POST "/v1/machines/$1/exec" "{\"cmd\":[\"sh\",\"-c\",\"$2\"]}" | python3 -c '
import base64, json, sys
print("".join(base64.b64decode(json.loads(l)["data"]).decode() for l in sys.stdin if l.startswith("{") and json.loads(l)["type"] in ("exec.stdout", "exec.stderr")).strip())'
}
boot_template() { # name, mode
  sudo cp "$STATE/templates/base.img" "$STATE/templates/$1.img"
  sudo debugfs -w -f - "$STATE/templates/$1.img" >/dev/null 2>&1 <<EOF
cd /sandpiper
write $STATE.boot boot
set_inode_field boot mode $2
set_inode_field boot uid 0
set_inode_field boot gid 0
EOF
}
printf '#!/bin/sh\necho "$(id -u) $(cut -d. -f1 /proc/uptime)" >>/etc/boot.log\n' >"$STATE.boot"
boot_template boot 0100755
boot_template boot-broken 0100644
M=$(api POST /v1/machines '{"template":"boot"}' | field '["id"]')
sleep 4
check "a boot program runs once, as guest root, and only from the first exec on" "0 1 late" \
  "$(exec_out "$M" 'sleep 1; true' >/dev/null
    exec_out "$M" 'read -r u t </etc/boot.log; n=$(wc -l </etc/boot.log); [ $t -ge 4 ] && w=late || w=early; echo $u $n $w')"
check "  ...and the workload is still not root" "1000" "$(exec_out "$M" 'id -u')"
api DELETE "/v1/machines/$M" >/dev/null
M=$(api POST /v1/machines '{"template":"boot-broken"}' | field '["id"]')
check "no command runs when the boot program cannot start" "1" \
  "$(api POST "/v1/machines/$M/exec" '{"cmd":["true"]}' | grep -c "cannot start the template's boot program")"
api DELETE "/v1/machines/$M" >/dev/null

sudo nft add rule inet sandpiper input counter accept
for _ in $(seq 30); do [ "$(curl -s "$URL/v1/health" | field '["ok"]')" = False ] && break; sleep 1; done
check "a changed firewall table is noticed" "False" "$(curl -s "$URL/v1/health" | field '["ok"]')"
check "  ...and no machine starts" "503" "$(api POST /v1/machines '{"template":"base"}' | status)"
stop

# With a pool that allows a name, a machine gets its network from the pool.
cat >"$STATE.pool.json" <<'JSON'
{
  "fs": { "read": ["/"], "write": ["/work", "/tmp"], "deny": [] },
  "net": { "egress": "allowlist", "allow": [{ "host": "example.com" }], "expose": false },
  "secrets": [],
  "resources": { "cpus": 1, "memoryMb": 512, "diskMb": 4096, "pids": 1024 },
  "time": { "idleMs": 900000, "maxMs": 14400000, "execMaxMs": 3600000 }
}
JSON
ALLOWLIST=(--pool-policy "$STATE.pool.json")
FLAGS=("${ALLOWLIST[@]}")
start
M=$(api POST /v1/machines '{"template":"base"}' | field '["id"]')
check "an allowlist machine's way to the proxy is checked too" \
  "netns netns-devices netns-rules cgroup uid guest:vsock guest:net-devices guest:pids-cgroup canary:host-loopback canary:host-lan canary:vmm-netns proxy:name proxy:refused proxy:udp proxy:direct" "$(walls "$M")"
sleep 1.5 # the packet counts are read every second
check "  ...and the check leaves no network event" "0" "$(events "$M" | grep -c '"type":"net\.')"
api DELETE "/v1/machines/$M" >/dev/null
M=$(api POST /v1/machines '{"template":"base","policy":{"net":{"egress":"none"}}}' | field '["id"]')
check "a machine without a network beside it has none of these walls" \
  "netns netns-devices cgroup uid guest:vsock guest:net-devices guest:pids-cgroup canary:host-loopback canary:host-lan canary:vmm-netns" "$(walls "$M")"
api DELETE "/v1/machines/$M" >/dev/null
stop

# Test builds with a wall open on purpose: first machines without a network,
# then allowlist machines.
BIN=target/wall-tests/release
for wall in tsi net allowlist-tsi redirect rules; do
  case $wall in
    tsi | net) FLAGS=() ;;
    *) FLAGS=("${ALLOWLIST[@]}") ;;
  esac
  start SANDPIPER_BREAK_WALL="${wall#allowlist-}"
  out=$(api POST /v1/machines '{"template":"base"}')
  check "a test build says so" "wall-tests" "$(curl -s "$URL/v1/health" | field '["build"]')"
  check "a machine with $wall open is refused" "500" "$(echo "$out" | status)"
  case $wall in
    tsi | redirect) want="a probe from inside reached the vmm-netns canary" ;;
    net) want="net-devices is open inside the guest" ;;
    # The redirect takes the guest's connection to the canary, so with TSI the
    # canary stays silent. A direct connection to the proxy's port shows TSI:
    # the VMM makes it from inside the namespace, where no rule stops it. The
    # UDP packet is not counted either.
    allowlist-tsi) want="direct 100.64.0.1:3129 is open inside the guest" ;;
    rules) want="the machine's firewall rules are not the ones the host installed" ;;
  esac
  check "  ...by the wall check" "wall check failed: $want" "$(echo "$out" | field '["error"]' | sed 's/^machine failed to start: //')"
  stop
done

if [ "$fails" -ne 0 ]; then
  echo "--- sandpiperd log"; sudo cat "$STATE.log"
  echo "$fails check(s) failed"; exit 1
fi
echo "all checks passed"
