#!/usr/bin/env bash
# Egress checks (DESIGN.md §7.3): what an allowlist machine may reach, what it
# is refused, and that each refusal is in its event log. Linux with KVM and
# the internet; runs sandpiperd as root on a private state directory and port,
# with scripts/m2-stub-dns.py as its upstream resolver.
#
# The caller takes the lock that keeps one sandpiperd on the host (#53), and
# runs the script as the user who builds:
#
# Usage: sudo flock /var/tmp/trial-vm.lock sudo -u "$USER" env PATH="$PATH" scripts/m2-net-smoke.sh
# A probe job is one word: its kind and arguments, joined by commas.
# shellcheck disable=SC2054
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

# The host may have a web proxy set; every curl here goes past it.
web() { curl --noproxy '*' "$@"; }
web -sS --max-time 15 -o /dev/null https://example.com || { echo "no internet: cannot run"; exit 2; }

scripts/m1-image.sh >/dev/null || exit 1
TEMPLATE=node scripts/m1-image.sh >/dev/null || exit 1
cargo build -q --release -p sandpiper-vmm -p sandpiperd -p sandpiper-proxy || exit 1

STATE=$(mktemp -d /var/tmp/sandpiperd-net.XXXXXX) || exit 1
PORT=17201
URL=http://127.0.0.1:$PORT
D=target/release/sandpiperd
# A global address that only this host has: on a dummy interface.
OWN=11.255.255.254
LINK=sp-test0
fails=0
daemon=
stub=
canaries=()

check() { # name, expected, actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want [$2] got [$3]"; fails=$((fails + 1)); fi
}
stop() { sudo kill -TERM "$(pgrep -P "$daemon" -x sandpiperd || echo "$daemon")" 2>/dev/null; wait "$daemon" 2>/dev/null; daemon=; }
cleanup() {
  [ -n "$daemon" ] && stop
  [ -n "$stub" ] && kill "$stub" 2>/dev/null
  for c in "${canaries[@]}"; do
    # shellcheck disable=SC2046 # sudo and, under it, nc
    sudo kill "$c" $(pgrep -P "$c") 2>/dev/null
  done
  sudo ip link del "$LINK" 2>/dev/null
  sudo rm -rf "$STATE" "$STATE.log" "$STATE.dns" "$STATE.probe.js" "$STATE.pool.json" \
    "$STATE.events" "$STATE.flood" "$STATE.loop" "$STATE.loopback" "$STATE.lan" "$STATE.own"
}
trap cleanup EXIT
give_up() {
  echo "FAIL $1"
  echo "--- sandpiperd log"; sudo cat "$STATE.log"
  exit 1
}

# api METHOD PATH [JSON] — prints the body, then the status on its own line.
api() {
  web -s -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} -w '\n%{http_code}' "$URL$2"
}
status() { tail -n1; }
field() { python3 -I -c "import json,sys; print(json.loads(sys.stdin.read().splitlines()[0])$1)"; }
# events MACHINE [FROM] — the log so far, one event a line.
events() { web -s --max-time 2 -H "Authorization: Bearer $TOKEN" "$URL/v1/events?machine=$1&from=${2:-1}"; }
# count FILE KEY=VALUE... — how many events in FILE have all of these.
count() {
  python3 -I -c '
import json, sys
want = dict(a.split("=", 1) for a in sys.argv[2:])
events = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print(sum(all(str(e.get(k)) == v for k, v in want.items()) for e in events))' "$@"
}
# The stdout of an exec stream.
output() {
  python3 -I -c '
import base64, json, sys
out = b""
for line in sys.stdin.read().splitlines():
    if not line.startswith("{"): continue
    e = json.loads(line)
    if e.get("type") == "exec.stdout": out += base64.b64decode(e["data"])
print(out.decode(errors="replace").strip())'
}
# probe MACHINE EXEC_LAYER JOB... — runs the jobs side by side in the machine,
# with the exec layer when one is given. Prints one "JOB = RESULT" line a job.
probe() {
  local m=$1
  shift
  api POST "/v1/machines/$m/exec" "$(python3 -I -c '
import json, sys
body = {"cmd": ["node", "/work/probe.js", *sys.argv[2:]]}
if sys.argv[1]: body["policy"] = json.loads(sys.argv[1])
print(json.dumps(body))' "$@")" | output
}
# never_opened RESULT — 1 if a tcp job ran and its connection did not open: it
# has a result, and not one of the two of an open connection.
never_opened() { case $1 in '' | connected | answered) echo 0 ;; *) echo 1 ;; esac; }
# The result of one JOB in the output of `probe`.
of() { grep -F -- "$1 = " | head -n1 | sed 's/.* = //'; }
allow_rules='[{"host":"example.com"},{"host":"*.test.example"}]'
machine_body() { echo "{\"template\":\"node\",\"policy\":{\"net\":{\"egress\":\"allowlist\",\"allow\":${1:-$allow_rules}}}}"; }
# new_machine — a machine with the probe in it. Prints its id.
new_machine() {
  local id
  id=$(api POST /v1/machines "$(machine_body)" | field '["id"]') || return 1
  api POST "/v1/machines/$id/exec" "$(python3 -I -c '
import json, sys
print(json.dumps({"cmd": ["sh", "-c", "cat >/work/probe.js"], "stdin": open(sys.argv[1]).read()}))' \
    "$STATE.probe.js")" >/dev/null
  echo "$id"
}

cat >"$STATE.probe.js" <<'EOF'
// node probe.js JOB... — each JOB is a kind and its arguments, joined by
// commas. Prints "JOB = RESULT" for each, as it ends.
const net = require('net'), tls = require('tls'), https = require('https');
const dns = require('dns'), dgram = require('dgram'), fs = require('fs');
const { Duplex } = require('stream');
const WAIT = 12000;
const address = (name) => dns.promises.lookup(name, { family: 4 }).then((a) => a.address);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const get = (host) => new Promise((done) => {
  const req = https.get({ host, path: '/', agent: false, timeout: WAIT }, (res) => {
    done(String(res.statusCode));
    res.destroy();
  });
  req.on('timeout', () => req.destroy(new Error('timeout')));
  req.on('error', (e) => done(e.code || e.message));
});

// Waits for a connection to end. The proxy accepts before it decides, so an
// open connection says nothing. "answered" says that the far side sent a byte,
// "connected" that the connection opened and none came.
const ended = (socket, onOpen) => new Promise((done) => {
  let open = false, answered = false, code = '';
  socket.on('connect', () => { open = true; onOpen(socket); });
  socket.on('error', (e) => { code = e.code; });
  socket.on('data', () => { answered = true; socket.destroy(); });
  socket.setTimeout(WAIT, () => socket.destroy());
  socket.on('close', () => done(answered ? 'answered' : open ? 'connected' : code || 'closed'));
});

// Starts a TLS handshake on raw. The bytes go through a stream of its own, so
// that `ended` sees each one that comes back, a TLS alert too.
const handshake = (raw, servername) => {
  const through = new Duplex({ read() {}, write: (c, e, cb) => raw.write(c, cb) });
  raw.on('data', (d) => through.push(d));
  tls.connect({ socket: through, rejectUnauthorized: false, ...(servername && { servername }) })
    .on('error', () => {});
};

const jobs = {
  get,
  tcp: (host, port) => ended(net.connect({ host, port: Number(port) }),
    (s) => s.write('SANDPIPER-CANARY')),
  plain: async (name, port) => ended(net.connect({ host: await address(name), port: Number(port) }),
    (s) => s.write('GET / HTTP/1.0\r\n\r\n')),
  // With no sni argument the name; with an empty one none at all.
  tls: async (name, sni = name) => ended(net.connect({ host: await address(name), port: 443 }),
    (s) => handshake(s, sni)),
  // The tcp and plain jobs against a server in the guest that sends a byte:
  // the proxy serves no plain connection, so only this shows their answer.
  selftest: () => new Promise((done) => {
    const server = net.createServer((s) => { s.on('error', () => {}); s.end('x'); });
    server.listen(0, '127.0.0.1', async () => {
      const port = server.address().port;
      const results = [await jobs.tcp('127.0.0.1', port), await jobs.plain('127.0.0.1', port)];
      server.close();
      done(results.join(' '));
    });
  }),
  lookup: async (name) => {
    const start = Date.now();
    const result = await dns.promises.lookup(name, { all: true })
      .then((a) => 'address ' + a.length, (e) => e.code);
    return result + (Date.now() - start < 1000 ? ' fast' : ' slow');
  },
  udp: (host, port) => new Promise((done) => {
    const s = dgram.createSocket('udp4');
    const end = (result) => { s.close(); done(result); };
    const timer = setTimeout(() => end('nothing'), 1500);
    s.on('message', () => { clearTimeout(timer); end('reply'); });
    s.send('x', Number(port), host, () => {});
  }),
  resolver: async (server) => {
    const r = new dns.promises.Resolver({ timeout: 1000, tries: 1 });
    r.setServers([server]);
    return r.resolve4('example.com').then(() => 'reply', () => 'nothing');
  },
  // count connects in all, 20 at a time.
  flood: async (host, count) => {
    for (let i = 0; i < Number(count); i += 20) {
      await Promise.all(Array.from({ length: 20 }, () => jobs.tcp(host, 443)));
    }
    return 'done';
  },
  // One request after another until the file stop exists, or for a minute.
  loop: async (name, stop) => {
    const end = Date.now() + 60000;
    let ok = 0, fail = 0;
    while (Date.now() < end && !fs.existsSync(stop)) {
      if (await get(name) === '200') ok++; else fail++;
      await sleep(200);
    }
    return `${ok > 0 ? 'some' : 'none'} ok, ${fail} failed`;
  },
  retry: async (name, ms) => {
    const end = Date.now() + Number(ms);
    do {
      if (await get(name) === '200') return '200';
      await sleep(300);
    } while (Date.now() < end);
    return 'none';
  },
};

for (const job of process.argv.slice(2)) {
  const [kind, ...args] = job.split(',');
  jobs[kind](...args).catch((e) => e.code || e.message)
    .then((result) => console.log(`${job} = ${result}`));
}
EOF

LAN=$(ip -4 route get 1.1.1.1 | grep -o 'src [0-9.]*' | cut -d' ' -f2)
[ -n "$LAN" ] || { echo "FAIL no LAN address"; exit 1; }
PUBLIC=$(dig +short +time=3 +tries=3 myip.opendns.com @208.67.222.222 | grep -m1 -x '[0-9.]*')
# A server that answers, for names that the proxy must refuse before it asks.
REAL=$(dig +short +time=3 +tries=3 example.com | grep -m1 -x '[0-9.]*')
[ -n "$REAL" ] || { echo "FAIL no address for example.com"; exit 1; }

sudo ip link del "$LINK" 2>/dev/null
sudo ip link add "$LINK" type dummy && sudo ip addr add "$OWN/32" dev "$LINK" && sudo ip link set "$LINK" up ||
  { echo "FAIL cannot add $LINK"; exit 1; }

answers=(--answer "own.test.example=$OWN" --answer "lan.test.example=$LAN")
for n in port plain sni nosni; do answers+=(--answer "$n.test.example=$REAL"); done
public_flags=(--public-address none)
if [ -n "$PUBLIC" ]; then
  answers+=(--answer "public.test.example=$PUBLIC")
  public_flags=(--public-address auto)
fi
: >"$STATE.dns"
python3 -I scripts/m2-stub-dns.py --log "$STATE.dns" "${answers[@]}" &
stub=$!
for _ in $(seq 50); do
  [ "$(dig +short +time=1 +tries=1 @127.0.0.1 -p 5354 zero.test.example)" = 0.0.0.0 ] && break
  sleep 0.1
done
kill -0 "$stub" 2>/dev/null || { echo "FAIL the stub resolver did not start"; exit 1; }

sudo install -D -m 0644 target/m1/base.img "$STATE/templates/base.img"
sudo install -D -m 0644 target/m1/node.img "$STATE/templates/node.img"
echo "{\"net\":{\"allow\":$allow_rules}}" | sudo tee "$STATE/templates/node.policy.json" >/dev/null
cat >"$STATE.pool.json" <<'EOF'
{
  "fs": { "read": ["/"], "write": ["/work"], "deny": [] },
  "net": {
    "egress": "allowlist",
    "allow": [{ "host": "example.com" }, { "host": "*.test.example" }, { "host": "www.iana.org" }],
    "expose": false
  },
  "secrets": [],
  "resources": { "cpus": 1, "memoryMb": 512, "diskMb": 4096, "pids": 1024 },
  "time": { "idleMs": 900000, "maxMs": 14400000, "execMaxMs": 3600000 }
}
EOF
sudo "$D" --state "$STATE" --listen "127.0.0.1:$PORT" --allow-weak-host \
  --pool-policy "$STATE.pool.json" --resolver 127.0.0.1:5354 --egress-deny 9.9.9.9 \
  "${public_flags[@]}" 2>>"$STATE.log" &
daemon=$!
for _ in $(seq 600); do web -fs "$URL/v1/health" >/dev/null && break; sleep 0.1; done
web -fs "$URL/v1/health" >/dev/null || give_up "sandpiperd does not answer"
TOKEN=$(sudo cat "$STATE/token")
if [ -n "$PUBLIC" ]; then
  for _ in $(seq 600); do
    [ "$(web -s "$URL/v1/health" | field '["egress"]["publicAddress"]')" = known ] && break
    sleep 0.1
  done
  [ "$(web -s "$URL/v1/health" | field '["egress"]["publicAddress"]')" = known ] ||
    give_up "sandpiperd did not learn the public address"
fi

# Refused at create (§7.1).
out=$(api POST /v1/machines "$(machine_body '[{"host":"www.iana.org"}]')")
check "a host that the template does not allow is refused" "400" "$(echo "$out" | status)"
check "  ...naming the machine layer" "1" "$(echo "$out" | field '["error"]' | grep -c '^machine layer widens net')"
out=$(api POST /v1/machines "$(machine_body '[{"host":"example.com","methods":["GET"]}]')")
check "a rule with methods is refused" "501" "$(echo "$out" | status)"
check "  ...until part 3" "1" "$(echo "$out" | field '["error"]' | grep -c 'part 3')"

M=$(new_machine) || give_up "no machine"
F=$(new_machine) || give_up "no second machine"

# A canary for each way a machine might reach this host. Port 443, so that a
# name that leads here passes every rule but the address one. Each one answers.
CANARIES=("127.0.0.1 loopback" "$LAN lan" "$OWN own")
for c in "${CANARIES[@]}"; do
  read -r addr name <<<"$c"
  # shellcheck disable=SC2024 # the file is in a directory of this user
  echo canary | sudo timeout 600 nc -l "$addr" 443 >"$STATE.$name" &
  canaries+=($!)
done

PROBES="0.1.2.3 10.0.0.1 100.127.255.1 169.254.169.254 172.16.0.1 192.0.0.1 192.0.2.2
192.88.99.1 192.168.0.1 198.19.255.1 198.51.100.1 203.0.113.1 240.0.0.1"
NOT_GLOBAL="private meta loop zero multi broadcast lan"
jobs=(get,example.com tls,example.com selftest plain,port.test.example,80 plain,plain.test.example,443
  tls,sni.test.example,wrong.test.example tls,nosni.test.example, tls,mixed.test.example
  udp,1.1.1.1,443 resolver,1.1.1.1
  tcp,127.0.0.1,443 "tcp,$LAN,443" 'tcp,::ffff:10.0.0.1,8443' 'tcp,64:ff9b::a00:1,443'
  'tcp,2002:a00:1::,443' 'tcp,2001::1,443')
# 1.1.1.1 answers a TLS hello, so it gets one.
jobs+=(tls,1.1.1.1,)
for ip in $PROBES; do jobs+=("tcp,$ip,443"); done
for n in $NOT_GLOBAL denied own; do jobs+=("tls,$n.test.example"); done
if [ -n "$PUBLIC" ]; then jobs+=("tcp,$PUBLIC,7443" tls,public.test.example); fi

out=$(probe "$M" "" "${jobs[@]}")
# By itself, so that no other lookup holds it up.
lookup=$(probe "$M" "" lookup,blocked.example.org | of lookup,blocked.example.org)
probe "$M" "" tls,rebind.test.example >/dev/null
rebound=$(probe "$M" "" tls,rebind.test.example)
sleep 2 # net.dropped is read every second.
events "$M" >"$STATE.events"
ev() { count "$STATE.events" "$@"; }
denied() { ev type=net.denied "host=$1" "reason=$2"; }
# unanswered OUTPUT JOB... — the jobs that did not end as "connected": open,
# and nothing came back.
unanswered() {
  local out=$1 bad='' job result
  shift
  for job; do
    result=$(echo "$out" | of "$job")
    [ "$result" = connected ] || bad="$bad $job=$result"
  done
  echo "$bad"
}

# First, that the probe can tell an answer from none.
check "the probe says answered for an allowed TLS connection" "answered" "$(echo "$out" | of tls,example.com)"
check "  ...and for plain TCP, against a server in the guest" "answered answered" "$(echo "$out" | of selftest)"

check "an allowed name connects" "200" "$(echo "$out" | of get,example.com)"
check "  ...with a net.allowed event" "1" "$([ "$(ev type=net.allowed host=example.com port=443)" -ge 1 ] && echo 1 || echo 0)"
check "a name that is not allowed gets no address, at once" "ENOTFOUND fast" "$lookup"
check "  ...with one name-not-allowed event for A and AAAA" "1" \
  "$(denied blocked.example.org name-not-allowed)"
check "  ...and the resolver never saw it" "0" "$(grep -c 'blocked.example.org' "$STATE.dns")"
for n in $NOT_GLOBAL; do
  check "a name for a $n address is refused" "1" "$(denied "$n.test.example" address-not-global)"
done
check "  ...and the resolver was asked" "1" "$(grep -c -x 'private.test.example' "$STATE.dns")"
check "a name for an address on --egress-deny is refused" "1" "$(denied denied.test.example address-denied)"
check "a name for an address of this host's own is refused" "1" "$(denied own.test.example address-denied)"
check "a name with a private and a global address: only the global one" "1" "$(python3 -I -c '
import ipaddress, json, sys
found = [e["address"] for e in map(json.loads, open(sys.argv[1]))
         if e["type"] == "net.allowed" and e["host"] == "mixed.test.example"]
print(int(len(found) == 1 and ipaddress.ip_address(found[0]).is_global))' "$STATE.events")"
check "a name that rebinds: allowed while global" "1" "$(ev type=net.allowed host=rebind.test.example)"
check "  ...and refused when it turns to loopback" "1" \
  "$(ev type=net.denied host=rebind.test.example reason=address-not-global address=127.0.0.1)"

refused=()
for n in $NOT_GLOBAL denied own; do refused+=("tls,$n.test.example"); done
check "no refused name was answered" "" "$(unanswered "$out" "${refused[@]}")"
check "  ...nor the name that rebinds, the second time" "" "$(unanswered "$rebound" tls,rebind.test.example)"

missing=
for ip in 1.1.1.1 $PROBES "$LAN"; do
  [ "$(ev type=net.denied "address=$ip" reason=literal-address port=443)" -ge 1 ] || missing="$missing $ip"
done
check "a literal address is refused: 1.1.1.1, every probe and the LAN" "" "$missing"
literal=(tls,1.1.1.1, "tcp,$LAN,443" 'tcp,::ffff:10.0.0.1,8443')
for ip in $PROBES; do literal+=("tcp,$ip,443"); done
check "  ...and none was answered" "" "$(unanswered "$out" "${literal[@]}")"
check "IPv6: an IPv4-mapped address is the IPv4 one, and refused" "1" \
  "$(ev type=net.denied address=10.0.0.1 port=8443 reason=literal-address)"
for a in 64:ff9b::a00:1 2002:a00:1:: 2001::1; do
  result=$(echo "$out" | of "tcp,$a,443")
  check "IPv6: $a does not connect" "1" "$(never_opened "$result")"
done

# Each canary takes one connection, so a file that holds only this word shows
# that nothing reached it before, and its answer that it was there to be reached.
for c in "${CANARIES[@]}"; do
  read -r addr name <<<"$c"
  answer=$(echo ping | nc -N -w 1 "$addr" 443)
  sleep 0.2
  check "the $name canary answers" "canary" "$answer"
  check "  ...and heard nothing from the machine" "ping" "$(cat "$STATE.$name")"
done
if [ -n "$PUBLIC" ]; then
  check "the public address is refused" "1" \
    "$([ "$(ev type=net.denied "address=$PUBLIC" port=7443 reason=literal-address)" -ge 1 ] && echo 1 || echo 0)"
  # Not in a list of jobs: a failure line must not print the address.
  check "  ...and not answered" "connected" "$(echo "$out" | of "tcp,$PUBLIC,7443")"
  check "a name for the public address is not answered" "" "$(unanswered "$out" tls,public.test.example)"
fi

check "port 80 of an allowed name is refused" "1" "$(ev type=net.denied host=port.test.example port=80 reason=port-not-allowed)"
check "plain HTTP to port 443 is refused" "1" "$(denied plain.test.example not-tls)"
check "a wrong SNI is refused" "1" "$(denied sni.test.example sni-mismatch)"
check "no SNI is refused" "1" "$(denied nosni.test.example no-sni)"
check "  ...and none of these four was answered" "" "$(unanswered "$out" plain,port.test.example,80 \
  plain,plain.test.example,443 tls,sni.test.example,wrong.test.example tls,nosni.test.example,)"
check "UDP to 1.1.1.1:443 gets nothing" "nothing" "$(echo "$out" | of udp,1.1.1.1,443)"
check "DNS straight to 1.1.1.1 gets nothing" "nothing" "$(echo "$out" | of resolver,1.1.1.1)"
check "  ...and a net.dropped event counts the UDP" "1" "$(python3 -I -c '
import json, sys
print(int(any(e["type"] == "net.dropped" and e["udp"] > 0 for e in map(json.loads, open(sys.argv[1])))))' "$STATE.events")"

# An exec may take the network away (§7.1).
check "an exec with egress none cannot connect" "EACCES" \
  "$(probe "$M" '{"net":{"egress":"none"}}' tcp,1.1.1.1,443 | of tcp,1.1.1.1,443)"
check "  ...and the next exec can" "200" "$(probe "$M" "" get,example.com | of get,example.com)"

many=()
for _ in $(seq 40); do many+=(get,example.com); done
check "40 connections at once all work" "40" "$(probe "$M" "" "${many[@]}" | grep -c '= 200$')"

# A flood stops its own machine, and no other.
probe "$M" "" loop,example.com,/work/stop >"$STATE.loop" &
loop=$!
sleep 2
probe "$F" "" flood,10.0.0.1,300 >/dev/null
for _ in $(seq 100); do
  info=$(api GET "/v1/machines/$F")
  [ "$(echo "$info" | field '["state"]')" = failed ] && break
  sleep 0.1
done
probe "$M" "" tcp,127.0.0.1,9 >/dev/null # time for one more request
api POST "/v1/machines/$M/exec" '{"cmd":["touch","/work/stop"]}' >/dev/null
wait "$loop"
check "a flood of denied connects fails its machine" "failed" "$(echo "$info" | field '["state"]')"
events "$F" >"$STATE.flood"
check "  ...as a policy violation" "1" "$(python3 -I -c '
import json, sys
print(sum(e["reason"].startswith("policy violation")
          for e in map(json.loads, open(sys.argv[1])) if e["type"] == "machine.failed"))' "$STATE.flood")"
check "  ...with at least 200 net.denied events before machine.failed" "1" "$(python3 -I -c '
import json, sys
kinds = [json.loads(l)["type"] for l in open(sys.argv[1])]
end = kinds.index("machine.failed") if "machine.failed" in kinds else 0
print(int(kinds[:end].count("net.denied") >= 200))' "$STATE.flood")"
check "a second machine connects all through the flood" "some ok, 0 failed" \
  "$(of loop,example.com,/work/stop <"$STATE.loop")"
events "$M" >"$STATE.events"
# The two logs have the host's clock.
check "  ...with connections while the flood ran" "1" "$(python3 -I -c '
import json, sys
flood, other = ([json.loads(l) for l in open(p)] for p in sys.argv[1:])
first = next(e["time"] for e in flood if e["type"] == "net.denied")
last = next(e["time"] for e in flood if e["type"] == "machine.failed")
print(int(any(e["type"] == "net.allowed" and first <= e["time"] <= last for e in other)))' \
  "$STATE.flood" "$STATE.events")"

# The proxy comes back, with the newest deny list. The public address reached
# the list after the daemon's start, so an old list would let it through.
old=(tls,denied.test.example tls,own.test.example)
[ -n "$PUBLIC" ] && old+=(tls,public.test.example)
dpid=$(pgrep -f "^$D --state $STATE ")
proxy=$(pgrep -P "$dpid" -f sandpiper-proxy)
[ -n "$proxy" ] || give_up "no proxy process"
start=$(date +%s%N)
# shellcheck disable=SC2086 # one pid a word
sudo kill -9 $proxy
result=$(probe "$M" "" retry,example.com,15000 | of retry,example.com,15000)
took=$((($(date +%s%N) - start) / 1000000))
check "after kill -9 of the proxy, a connection works" "200" "$result"
check "  ...within 10 s" "1" "$([ "$took" -lt 10000 ] && echo 1 || echo "$took ms")"
after=$(probe "$M" "" "${old[@]}")
check "  ...a refused name is still not answered" "" "$(unanswered "$after" "${old[@]}")"
sleep 1
events "$M" >"$STATE.events"
check "  ...--egress-deny still holds" "2" "$(denied denied.test.example address-denied)"
check "  ...the host's own address is still refused" "2" "$(denied own.test.example address-denied)"
if [ -n "$PUBLIC" ]; then
  check "  ...and the public address too" "2" "$(denied public.test.example address-denied)"
else
  echo "skip public address"
fi

# A destroy ends everything of the machine.
uids() { ps -eo uid= | awk '$1 >= 1900000000' | sort -u; }
uid=$(uids)
check "the machine runs under a uid of its own" "1" "$(echo "$uid" | grep -c .)"
check "destroy" "204" "$(api DELETE "/v1/machines/$M" | status)"
sleep 2
events "$M" >"$STATE.events"
last=$(python3 -I -c '
import json, sys
e = [json.loads(l) for l in open(sys.argv[1])][-1]
print(e["type"], e["seq"])' "$STATE.events")
check "  ...machine.destroyed is the last event" "machine.destroyed" "${last% *}"
check "  ...and nothing follows it" "" "$(events "$M" $((${last#* } + 1)))"
check "  ...and no process of its uid is left" "0" "$(ps -eo uid= | grep -c -w "${uid:-none}")"

if [ "$fails" -ne 0 ]; then
  echo "--- sandpiperd log"; sudo cat "$STATE.log"
  echo "$fails check(s) failed"; exit 1
fi
echo "all egress checks passed"
