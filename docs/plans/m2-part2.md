# M2 part 2: egress proxy — Plan

Design:     `DESIGN.md` §4.2, §5, §7.3, §13 (M2 row); `docs/plans/m2.md` (the part 2 row, decisions D1 to D14, option A for all); `docs/threats.md` §2 and §8
Repository: `.claude/worktrees/m2-part2`
Branch:     `m2/part2-egress`
Base:       `main` when this plan merges (today `86c94b0`)
Oracle:     automated and instrumented. Rust tests in CI; fuzz targets and smoke scripts on the Linux KVM dev VM (`docs/host-setup.md` §0.1).
Unattended: yes, once D15 to D26 below are settled. No task waits on a person.
Push:       no (only the owner changes this)

**Writers.** Each task has a `Writer` field: *Sonnet high* (normal tasks),
*Sonnet xhigh* (inside the guest, or subtle kernel behaviour) or *Opus* (the
riskiest security code).

**Review.**

- Per task: Sonnet xhigh and codex `gpt-6.1-terra` xhigh. When Sonnet wrote
  the task, Opus high replaces Sonnet as reviewer. One clean round after the
  last fix closes the task.
- Whole branch, at the end: Sonnet, Opus, `gpt-6.1-sol` and `gpt-6.1-terra`.
  Fable once, in the last round only.
- A finding that is P2 or P3 becomes an issue and does not block a round.

---

## Spike result (2026-12-26): the fact is true

**Asked:** does libkrun 1.19.7 have `krun_add_net_tap`, and can the jailed
VMM open, through a private `/dev/net/tun` node, a tap that root made in the
VMM's network namespace for the machine's uid? **Yes to both.**

Run on the dev VM (Ubuntu 24.04, kernel 6.8.0-155, aarch64), in a throwaway
copy of `86c94b0`, now deleted. The copy had these changes:

- `sandbox.rs` makes `dev/net/tun` (character device 10:200, mode 0600, owned
  by the machine's uid) beside `dev/kvm`, and can join a given namespace with
  `setns` in place of `CLONE_NEWNET`;
- `krun.rs` calls `krun_add_net_tap("sp-0", mac, features, 0)`;
- the guest agent runs `ip addr add`, `ip link set up` and `ip route add
  default`, and writes `/etc/resolv.conf`.

The host side was:

```sh
ip netns add NS
ip -n NS tuntap add dev sp-0 mode tap user 1900000000
ip -n NS addr add 100.64.0.1/30 dev sp-0; ip -n NS link set lo up; ip -n NS link set sp-0 up
ip netns exec NS nft -f rules        # close to the rules of task 8
# Opens the sockets in NS as root, goes back to the host namespace,
# drops to uid 1899999999, then serves them:
sudo python3 proxy.py /run/netns/NS
sudo env SP_NETNS=/run/netns/NS SP_TAP=sp-0 SP_UID=1900000000 \
  sandpiper-vmm run --disk base.img -- sh /tmp/g.sh
```

| Check | Output | Meaning |
|---|---|---|
| Tap opened by the jailed VMM | guest `eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>`; VMM `Uid: 1900000014` (all four), `CapEff: 0`, `Seccomp: 2`, fd `64 -> /dev/net/tun` | works after libkrun's uid switch, under today's seccomp filter |
| Namespace made by the host first, joined with `setns` | guest boots, has network | works |
| Namespace made by the VMM, tap added later with `nsenter -t PID -n` | VMM runs, tap `LOWER_UP` | works too (D25) |
| No `/dev/net/tun` node; tap of another uid; no tap | each: `Failed to activate device: BadActivate`, then the boot timeout | fails closed, but the VMM **hangs** instead of exiting: the caller sees a timeout |
| Machine's uid in that namespace attaches `sp-0` again, or makes `new0` | `EBUSY`; `EPERM` | an escaped VMM gets no second tap |
| Another uid attaches `sp-0` | `EPERM` | the owner check holds |
| TCP to a made-up address, `1.1.1.1:443`, `192.168.5.15:22` | the unprivileged proxy, in the host namespace, got every one, and `getsockopt(SOL_IP, SO_ORIGINAL_DST)` gave the true target | passed-in sockets and redirect work; no privilege needed |
| TCP to `100.64.0.1:3129` (the proxy port itself) | dropped | `ct status dnat` tells redirected from direct |
| Redirect rules left out, canary on `192.0.2.1:7070` in the namespace | canary got the code | the wall check can see a missing redirect |
| With redirect rules, same canary | not reached; the proxy got the connection | the canary stays silent on a good machine |
| UDP to `1.1.1.1:443`, ICMP, IPv6 (the last two as guest root) | counters: UDP 2, ICMP 2, IPv6 9; the UDP send returns in 0.01 s | drops are counted and quick |
| 700 connections at once | 600 reached the proxy; 115 SYN packets dropped by `limit rate over 200/second burst 400 packets` | the SYN limit works |
| 200 MiB from guest to proxy, one run each | 0.98 s with features 0; 0.58 s with `COMPAT_NET_FEATURES` | either is fast enough; use 0 |
| Denied name, answer NXDOMAIN / REFUSED | Alpine `nc` fails in 0.00 s / 5.00 s | Alpine's musl ignores REFUSED and waits (D16) |

Four traps the spike found, which the tasks below handle:

1. **Counting must happen before routing.** Counters in the `input` and
   `forward` chains stayed at 0 for UDP to `1.1.1.1`: with `ip_forward=0` such
   a packet reaches neither. The gate chain is at `prerouting`, priority `raw`.
2. **IPv6 must be counted at `ingress`.** With `disable_ipv6=1`, a counter at
   `prerouting` stayed at 0; at `ingress` it moved.
3. **`connect()` in the guest succeeds for every TCP target**, because the
   proxy accepts first and decides later. Today's `canary ADDR blocked` line
   means "connect failed", so it would fail every good machine (task 11).
4. **Counters cannot be named `udp` or `icmp`**: they are nft keywords. Use
   `c_udp`.

`nft -s list table` stays byte-identical while the counters move, so the hash
check of §4.2 works on this table. The DNS query of D18 also got an answer
from the VM.

---

## Open decisions

The design leaves these open. The tasks below are written for the recommended
option. If the owner picks the other, the named tasks change.

| # | Question | Options | Recommendation and why | Affects |
|---|---|---|---|---|
| D15 | When does the proxy ask the upstream resolver about an allowed name? | **A.** When the guest connects. The DNS answer is a made-up address (D5) and needs no lookup. **B.** When the guest asks, and again at connect. | **A.** A name leaves the host only after a TLS hello for it passed the rules, so DNS carries less data out under a `*.` rule. Cost: a name that does not exist upstream looks like a closed connection, not "no such name". Under A an allowed DNS answer is not an event, because nothing left the host. | 5, 6, 7 |
| D16 | What does the guest get for a denied name? §7.3 says "no answer". | **A.** NXDOMAIN at once, with no address, and a `net.denied` event. **B.** Silence. | **A.** Silence makes each denied lookup hang; REFUSED does too on Alpine (5 s in the spike). NXDOMAIN tells the guest only what its own policy says. Task 18 changes the words in §7.3 and in the M2 row of §13 to "no address". | 3, 7, 18 |
| D17 | How do dropped UDP, ICMP and IPv6 packets become events? They never reach the proxy. | **A.** nft counters, read by the host every second and at destroy: one `net.dropped` event with the new counts. **B.** NFLOG, one event per packet with its target. | **A.** No packet parser in root and no flood of events. Cost: the event has counts, not targets. | 8, 13 |
| D18 | How does the host learn its own public address? | **A.** The proxy sends one DNS query (default `myip.opendns.com` to `208.67.222.222`), at start and every 5 min. Flags change the name and server, or give a fixed address. **B.** An HTTPS "what is my IP" URL that the operator gives. | **A.** It reuses the fuzzed DNS parser in the unprivileged proxy; B adds an HTTP client. Until an address is known, allowlist machines are refused with 503. Limit: plain DNS can be forged by someone on the path, who could then hide the true address from the deny list. A fixed address in the flag avoids that. | 7, 14, 15 |
| D19 | At what rates is a machine stopped? | **A.** Two budgets, each a bucket: all records, 1000 at once and 10/s after; denials, 200 at once and 1/s after. An empty bucket stops the machine as a policy violation. **B.** One budget for all records. | **A.** A build may open hundreds of allowed connections; 200 denials is a probe or a broken setup. The numbers are guesses, kept as constants in one place, to change after real use. | 5, 13 |
| D20 | What happens to running machines when the proxy process dies? | **A.** The host starts it again and gives it each machine's sockets again. Open connections break; new ones work. **B.** The host stops every allowlist machine. | **A.** `docs/threats.md` §8 already says machines outlive a proxy restart. Nothing is open while the proxy is down: no one accepts. | 12 |
| D21 | What shape is the proxy's seccomp filter? | **A.** An allow list: any other syscall fails with `EPERM`. **B.** A deny list, like the VMM's. | **A.** The proxy is our own code with a small, known syscall set, and it holds keys from part 3. Cost: a new libc or tokio may need a new entry; the tests show it. | 4 |
| D22 | Does the host firewall also limit the proxy's own uid? | **A.** Yes: in the `inet sandpiper` table, packets from the proxy's uid to an address that is not globally reachable are refused, except to the resolver. **B.** No, only the proxy's own check. | **A.** A bug in the proxy's address check then still cannot reach the LAN or metadata. It is a few static lines in a table that is already installed and watched. | 9 |
| D23 | What does the proxy do with a ClientHello that holds Encrypted Client Hello (ECH)? The visible SNI then may not be the real one. | **A.** Judge the visible SNI and pass it. **B.** Refuse the connection. | **A.** Chrome sends a dummy ECH extension, made to look the same as a real one, so B breaks browsers. ECH gives nothing new over the domain fronting that §7.3 already states for opaque rules. Task 18 adds it to that threat row. | 2, 18 |
| D24 | Which upstream resolver does the proxy use? | **A.** The first IPv4 `nameserver` in the host's `/etc/resolv.conf`, or the flag `--resolver IP[:PORT]`. **B.** The flag is required. | **A.** It works with no setup. A private answer from a local resolver is refused by the address rule anyway. | 6, 9 |
| D25 | Who makes the network namespace of an allowlist machine? | **A.** The host agent, before it starts the VMM; the VMM joins it by descriptor. **B.** The VMM, as today; it then waits while the host adds the tap. | **A.** Tap, rules and sockets are all in place before any VMM code runs, so there is no wait and no moment without rules. Both work (spike). An `egress: none` machine keeps today's path. | 8, 10, 13 |
| D26 | `168.63.129.16` is Azure's platform address. It is public by the IANA lists, but answers only inside Azure. | **A.** Always on the deny list, built in. **B.** Leave it to `--egress-deny`. | **A.** The "reach cloud metadata" row says **Blocked**, and no machine needs this address. | 1 |

---

## Shared facts

Every task may use this section. The names and numbers are fixed.

**Network of one allowlist machine** (its own namespace, so every machine uses
the same addresses):

| Thing | Value |
|---|---|
| tap, host side | `sp-0`, `100.64.0.1/30`. The host's own table already refuses `sp-*`, so a tap that leaks into the host namespace reaches nothing |
| guest side | `eth0`, `100.64.0.2/30`, default route `100.64.0.1`, MAC `52:54:00:12:34:56`, IPv6 off |
| DNS | UDP `100.64.0.1:53`, answered by the proxy |
| proxy's TCP port | `3129`; every TCP connection from `sp-0` is redirected to it |
| made-up addresses | `198.18.0.0/15`, from `198.18.0.1` up |
| canary in the namespace | `192.0.2.1` on `lo` (exists today in `walls.rs`) |
| proxy's uid and gid | `1_899_999_999` (`UID_BASE - 1`) |

**What happens to one connection.** The guest asks DNS for `a.com`. The proxy
checks the name against the machine's rules and answers with a made-up
address. The guest connects to it; the firewall redirects to the proxy. The
proxy reads the original target with `SO_ORIGINAL_DST`, maps the address back
to `a.com`, checks the port, reads the ClientHello, and requires SNI =
`a.com`. It then resolves `a.com` itself, keeps only global addresses that are
not on the deny list, reports the decision, waits until the host has recorded
it, connects, and passes bytes.

**Crate `sandpiper-proxy`:** a library (`addr`, `host`, `hello`, `dns`,
`control`, `rules`, `limits`: no I/O except `control`'s Linux transport) and a Linux
binary (`main`, `jail`, `upstream`, `serve`). The library builds and tests on
macOS too; the binary prints "needs Linux" elsewhere.

**Denial reasons** (the exact strings in events): `bad-query`,
`name-not-allowed`, `too-many-names`, `literal-address`, `port-not-allowed`,
`too-many-connections`, `hello-timeout`, `not-tls`, `no-sni`, `sni-mismatch`,
`resolve-failed`, `address-not-global`, `address-denied`.

**Events** (in the machine's event log, D10):

- `net.allowed` `{ host, port, address }`: written before the proxy connects;
  the proxy waits for the host's `Recorded` answer (tasks 4, 7, 13).
  It means "allowed", not "connected": an upstream that does not answer adds
  no second event.
- `net.denied` `{ kind: "name" | "connect", host?, port?, address?, reason }`.
  One denied lookup is one event and one denial: a program asks for A and AAAA
  at once, so denied questions for the same name within 1 s of the recorded
  one add no event and spend nothing.
- `net.dropped` `{ udp, icmp, ipv6, connections, other }`: new packets since
  the last such event; `connections` are SYNs over the rate limit.
- `net.down` `{ reason }`: the host took the machine's network away (task 16).

---

## Global constraints

- **Lint and test, before every commit:**
  `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --exclude sandpiper-vmm`.
  On Linux also `cargo clippy -p sandpiper-vmm -p sandpiperd --features sandpiper-vmm/wall-tests,sandpiperd/wall-tests --all-targets -- -D warnings`.
  For guest changes also `cargo clippy -p sandpiper-guest --target aarch64-unknown-linux-musl -- -D warnings`.
- **Linux-only code** is behind `#[cfg(target_os = "linux")]`. A worker on a
  Mac must run the lint and tests in the dev VM too, in their own copy of the
  tree. Never use `~/sandpiper` there, and never stop the VM.
- **A run that starts `sandpiperd` on the dev VM** goes through
  `sudo flock /var/tmp/trial-vm.lock <command>`: a starting daemon kills the
  machines of any other (#53).
- **After a change to `sandpiper-guest`**, rebuild:
  `scripts/m1-image.sh && TEMPLATE=node scripts/m1-image.sh`.
- **New smoke scripts wait up to 60 s for `/v1/health`** and print the
  daemon's log if it never answers (#49).
- **Anything from the guest is hostile**: names, packets, hellos. Escape host
  names with `sanitize` before they go into an event or a log line.
- **New dependencies:** only `tokio` (features `rt`, `net`, `time`, `io-util`,
  `macros`) for the proxy binary. No DNS or TLS crate in this part.
- **Do not touch** `DESIGN.md` or `docs/threats.md` outside task 18.
- **Comments and docs:** short sentences, active voice, a section reference
  where a rule comes from.
- **No agent attribution, names, email addresses or home paths** in commits,
  code, docs or the pull request.
- **Before each commit:** `git branch --show-current` prints
  `m2/part2-egress`, or your own task branch when tasks run in parallel.

**Open issues that touch this part:** #14 (task 14 covers it), #49 (above),
#53 (the lock above). #57 lists small items from the review of this plan, by
task: read it before you start tasks 5, 6, 7, 9, 11, 12, 14, 15 or 18. #26, #27 and #31 concern `methods` and `pathPrefix`,
which this part refuses (D7); they stay for part 3. #48 does not change
anything here.

---

## Tasks

Make the worktree once: `.claude/worktrees/m2-part2`, on the new branch
`m2/part2-egress`, from `origin/main`.

| Wave | Tasks that can run in parallel | Needs |
|---|---|---|
| 1 | 1, 8, 9, 10, 11 | nothing |
| 2 | 2, 3, 4, 5 | 1 |
| 3 | 6, 12 | 6 needs 3 and 4; 12 needs 4 and 8 |
| 4 | 7 | 2, 5, 6 |
| 5 | 13 | 7, 8, 9, 10, 11, 12 |
| 6 | 14, 16, 17 | 13 |
| 7 | 15 | 14 |
| 8 | 18, 19 | 15, 16 |
| 9 | 20 | 19 |

Tasks in one wave each use a branch and worktree of their own, and merge into
`m2/part2-egress` in task order. Tasks 2, 3 and 5 each touch their own file
and one `pub mod` line in `lib.rs`. Tasks 14 and 16 both edit `machines.rs`:
the second one to merge fixes the conflicts.

### Task 1 — `sandpiper-proxy` crate and the address rule

**Writer:** Opus
**Files:** `crates/sandpiper-proxy/Cargo.toml`, and in its `src/`: `lib.rs`, `addr.rs`, `host.rs`, `main.rs` (all new)
**Depends on:** nothing (D26)

**Do:**
1. Create the crate, `publish = false`: a library and a binary of the same name. Dependencies: `serde`, `serde_json`, `sandpiper-policy`; on Linux `libc`, `sandpiper-seccomp`. `main.rs` for now prints `sandpiper-proxy: not ready` and exits 2.
2. `addr.rs`: `pub fn is_global(ip: Ipv4Addr) -> bool`, from the IANA IPv4 special-purpose registry. The table is one constant, `NOT_GLOBAL: &[(Cidr, &str)]`: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24` (whole block), `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, and also multicast `224.0.0.0/4` and reserved `240.0.0.0/4`. The registry marks `192.31.196.0/24`, `192.52.193.0/24` and `192.175.48.0/24` as globally reachable: allow them, and say so in a comment. Check the table against the live registry before you write it.
3. `Cidr { base, prefix }` with `parse` (accepts `a.b.c.d` and `a.b.c.d/n`; refuses host bits set, a prefix over 32, and any form but four decimal parts without leading zeros), `contains`, `Display`, and serde as a string.
4. `BUILT_IN_DENY`: `168.63.129.16/32` (D26). `pub struct Deny(Vec<Cidr>)` with `Deny::new(extra)`, which always adds the built-in entries, and `contains`.
5. `pub enum Verdict { Ok, NotGlobal, Denied }` and `pub fn judge(ip, &Deny) -> Verdict`. This is the only function the rest of the proxy calls. It takes `Ipv4Addr`, so an IPv6 form cannot reach it.
6. For the wall check, `pub const PROBES: [Ipv4Addr; 13]`, addresses that a guest's connect sends out through `eth0`, so the proxy must see them: `0.1.2.3`, `10.0.0.1`, `100.127.255.1`, `169.254.169.254`, `172.16.0.1`, `192.0.0.1`, `192.0.2.2`, `192.88.99.1`, `192.168.0.1`, `198.19.255.1`, `198.51.100.1`, `203.0.113.1`, `240.0.0.1`. Checked on the dev VM (kernel 6.8, the rules of task 8). `198.19.255.1` is far above the made-up addresses, which start at `198.18.0.1`.
   And `pub fn leaves_guest(ip) -> bool`: false for `0.0.0.0`, `127.0.0.0/8`, `224.0.0.0/4`, `255.255.255.255` and `100.64.0.0/30`, whose connects end inside the guest or on its own link, and for `198.18.0.0/16`, where a made-up address may be in use. True for all else.
   What proves the ranges that are not probed (loopback, multicast): the tests of step 8 show that `judge` refuses them, and task 19 shows that a name which resolves there is refused.
7. `host.rs`: `pub fn host_name(raw: &[u8]) -> Option<String>`, the one rule for a host name from the guest; tasks 2 and 3 use it. ASCII letters, digits and `-`; labels of 1 to 63 that do not start or end with `-`; 253 in all; at least two labels; last label not all digits. It gives the name in lower case. A trailing dot, a NUL, an IP address or an empty name is `None`.
8. Tests first: first and last address of every range refused; the address just outside each end allowed (unless it is in another range); `8.8.8.8` allowed; `168.63.129.16` denied; every `PROBES` address is `NotGlobal` and `leaves_guest`; each excluded range is not `leaves_guest`; `host_name` with one accepting and one rejecting case per rule; `Cidr::parse` refuses `010.0.0.1`, `1.2.3`, `1.2.3.4/33`, `10.0.0.1/8`, `::1`.

**Check:** `cargo test -p sandpiper-proxy` → all pass, at least 12 tests.
**Commit:** `sandpiper-proxy: crate and the globally-reachable address rule (§7.3)`

### Task 2 — ClientHello parser

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/`: `src/hello.rs` (new), `src/lib.rs`, `fuzz/Cargo.toml` and `fuzz/fuzz_targets/client_hello.rs` (new; copy the shape of `crates/sandpiper-proto/fuzz`)
**Depends on:** 1 (D6, D23)

**Do:**
1. `pub fn parse(buf: &[u8]) -> Hello`, called again with the whole buffer each time more bytes come. `enum Hello { NeedMore, NotTls, NoSni, Sni(String) }`. No panic on any input; no recursion.
2. Records: content type 22, version major 3, length 1 to 16384. A hello may span several records: join their bodies. A record of another type before the hello is complete is `NotTls`. The joined message must be handshake type 1. The buffer limit is `MAX_HELLO = 16384` bytes; `NeedMore` at the limit becomes `NotTls`. Decide `NotTls` from the first wrong byte, so plain HTTP and SSH are refused at once.
3. Walk version, random, session id (0 to 32), cipher suites (even length, not zero), compression (at least 1), extensions. Every length must fit exactly; bytes left over inside the message are `NotTls`. No extensions: `NoSni`. Two extensions of the same type: `NotTls`.
4. Extension 0 (server_name): exactly one entry, type `host_name`. Check the name with `host::host_name` (task 1); `None` is `NoSni`.
5. Ignore every other extension, ECH (`0xfe0d`) too (D23), with a comment that says why.
6. Tests first, from bytes built by a small helper in the test: a plain hello; the same hello cut at every length gives `NeedMore`; split into 1-byte records; two SNI entries; a duplicate extension; an upper-case name; a name with a NUL; `1.2.3.4`; `GET / HTTP/1.1`; `SSH-2.0-x`; every length field off by one, up and down; a hello at the limit; one real hello captured from OpenSSL (`openssl s_client -connect 127.0.0.1:PORT -servername a.example` against `nc -l`), as a byte constant.
7. A seeded, stable random test in the style of `crates/sandpiper-proto/src/lib.rs`: change random bytes of a good hello 20,000 times; no panic, and any `Sni(n)` holds a valid host.
8. The fuzz target asserts the same, and that once a prefix gives an answer other than `NeedMore`, more bytes never change it.

**Check:** `cargo test -p sandpiper-proxy hello` → all pass. On the dev VM: `cd crates/sandpiper-proxy && cargo +nightly fuzz run client_hello -- -max_total_time=600` → ends with no crash.
**Commit:** `sandpiper-proxy: bounded ClientHello parser with a fuzz target`

### Task 3 — DNS parser and builder

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/`: `src/dns.rs` (new), `src/lib.rs`, `fuzz/fuzz_targets/dns_query.rs`, `fuzz/fuzz_targets/dns_response.rs` (new), `fuzz/Cargo.toml` (new if task 2 has not made it; copy the shape of `crates/sandpiper-proto/fuzz`)
**Depends on:** 1 (D15, D16)

**Do:**
1. `parse_query(buf) -> Option<Query>` for packets from the guest: at most 1232 bytes; a query (QR 0, opcode 0), one question, no answer or authority records, at most one additional record (EDNS, ignored); class IN; no compression in the question; labels of 1 to 63, 253 in all. `Query { id, recursion_desired, name, qtype, question: Vec<u8> }`; `name` is lower case, `question` is the bytes as sent (a client may mix case and checks the echo). `None` for anything else. `name` may hold bytes that no policy host can hold; keep it as escaped text. `Query::host() -> Option<&str>` gives it only when `host::host_name` (task 1) accepts it.
2. `answer(&Query, Answer) -> Vec<u8>` with `Answer::A(Ipv4Addr)` (TTL 5), `Answer::Empty` (NOERROR, no records) and `Answer::NoSuchName` (NXDOMAIN, D16). RA set, AA clear.
3. `build_query(id, host) -> Option<Vec<u8>>`: an A query, RD set, no EDNS; `None` if the host is not valid.
4. `parse_response(buf, id, host) -> Response`: `enum Response { Mismatch, Truncated, Failed, Addresses(Vec<Ipv4Addr>) }`. `Mismatch` when the id, QR, question name (ignoring case), type or class differ: the caller keeps waiting. `Failed` for any rcode but 0. Follow CNAMEs from the asked name, at most 8, only among the answer records; take A records (class IN, length 4) only at the end of that chain; at most 16 addresses. Compression pointers must point strictly backward; at most 32 jumps per name; a name over 253 bytes is `Failed`. Ignore the other sections.
5. Tests first: a good query and answer round trip; mixed case is echoed; two questions, a pointer in the question, a response sent as a query, and each cut length give `None`; a pointer loop, a forward pointer, a chain of 9 CNAMEs, an A record for an unrelated name, an A record of length 16, and a wrong id are each handled as above; a seeded, stable random test (20,000 changed packets, no panic), in the style of `crates/sandpiper-proto/src/lib.rs`.
6. Two fuzz targets: no panic; every address returned is in the packet's bytes; `answer` on any parsed query gives a packet of at most 512 bytes.

**Check:** `cargo test -p sandpiper-proxy dns` → all pass. On the dev VM, in `crates/sandpiper-proxy`: `cargo +nightly fuzz run dns_query -- -max_total_time=600` and the same for `dns_response` (side by side is fine) → no crash.
**Commit:** `sandpiper-proxy: bounded DNS parser and builder with fuzz targets`

### Task 4 — Control channel and the proxy's jail

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/src/`: `control.rs`, `jail.rs` (new), `main.rs`, `lib.rs`; `crates/sandpiper-seccomp/src/lib.rs`
**Depends on:** 1 (D21)

**Do:**
1. `control.rs`, the messages (serde, tagged by `type`, `deny_unknown_fields`):
   - host to proxy: `Configure { resolver: SocketAddrV4, deny: Vec<Cidr>, public_address: Option<Lookup { server: SocketAddrV4, name }> }` (first, once); `Add { machine, rules: Vec<{ host, port }>, probe: bool }` with exactly two descriptors, in this order: TCP listener, UDP socket; `Activate { machine }` (ends the probe phase); `Remove { machine }`; `Deny { deny }` (replaces the list); `Recorded { machine, id, ok }`, the answer to one allowed `Decision`: `ok: true` only when its event is in the log.
   - proxy to host: `Ready`; `Added { machine }`; `Removed { machine }`; `Decision { machine, id, probe, allowed, kind, host?, port?, address?, reason? }`, with `id: u64` never used twice by one proxy process; `OverLimit { machine, budget: "records" | "denials" }`; `PublicAddress { address: Option<Ipv4Addr> }`.
2. The Linux transport: a `SOCK_SEQPACKET` Unix socket pair, one JSON message per packet, at most 64 KiB, descriptors by `SCM_RIGHTS` with `MSG_CMSG_CLOEXEC`. `MSG_TRUNC`, `MSG_CTRUNC`, a wrong number of descriptors or a parse error is an error; close any descriptor that came with it. End of stream is `None`.
3. `main.rs`: `sandpiper-proxy --control-fd N`. It must start as root on Linux. It enters the jail, sends `Ready` and, until task 7, answers `Add` and `Remove` and drops the sockets. End of stream, or an error on the channel, ends the process with exit 1: without the host agent there is no proxy.
4. `jail.rs`, in this order: `PR_SET_PDEATHSIG` SIGKILL, then check the parent is still there; close every descriptor but stdio and the control socket; `unshare` of the mount, IPC and UTS namespaces (**not** the network: the proxy connects out from the host's); mounts private; a tmpfs root (`size=64k`, `nosuid,nodev,noexec`), `pivot_root`, detach the old root, remount read-only; limits: `NOFILE` 8192, `NPROC` 1, `FSIZE` 0, `CORE` 0; drop the bounding set; drop groups, gid, uid to `1_899_999_999`; arm the death signal again (the uid switch clears it) and check the parent again; the seccomp filter last. For the `pivot_root` and `mount` code follow `crates/sandpiper-vmm/src/sandbox.rs`.
5. `sandpiper-seccomp`: add an allow-list filter that returns a given value for every syscall it does not list, with the same foreign-ABI check, plus per-argument rules: `socket` only with `AF_INET` and type `SOCK_STREAM` or `SOCK_DGRAM` under the flag bits; `ioctl` only `FIONBIO`; `mmap` and `mprotect` without `PROT_EXEC`. The list is what a one-thread tokio runtime with TCP and UDP needs: `epoll_*`, `eventfd2`, `read`, `write`, `readv`, `writev`, `recvfrom`, `recvmsg`, `sendto`, `sendmsg`, `accept4`, `connect`, `bind`, `getsockopt`, `setsockopt`, `getsockname`, `getpeername`, `shutdown`, `close`, `fcntl`, `munmap`, `mremap`, `madvise`, `brk`, `futex`, `clock_gettime`, `clock_nanosleep`, `getrandom`, `rt_sig*`, `sigaltstack`, `sched_yield`, `getpid`, `gettid`, `getppid`, `tgkill`, `exit`, `exit_group`, `restart_syscall`. Not `execve`, `openat`, `clone` or `ptrace`. If a syscall is missing, `strace -f` the tests to find it, and add it with a comment. Extend `simulate` to the arguments the new rules read.
6. `sandpiper-proxy --probe`: enter the jail, then print one line per wall, `blocked` or `open`, and exit 0 only if none is `open`: `host-files` (`/etc/passwd`), `exec`, `fork`, `ptrace`, `open`, `raw-socket`, `packet-socket`, `unix-socket`, `vsock`, `root` (uid and gid), `caps` (effective, permitted and bounding sets are empty; read them with `capget` and `prctl` before the filter goes on). Try each call once before the filter too; a call that fails there as well prints `inconclusive`.
7. Tests: each message round-trips; an unknown field, a 65 KiB packet, and `Add` with one or three descriptors fail; `simulate` shows the filter allows what it lists and refuses `execve`, `openat`, `clone`, `socket(AF_VSOCK)`, `socket(AF_INET, SOCK_RAW)` and `mprotect` with `PROT_EXEC`.

**Check:** `cargo test -p sandpiper-proxy -p sandpiper-seccomp` on Linux → all pass. On the dev VM: `sudo target/release/sandpiper-proxy --probe` → no line says `open`, exit 0.
**Commit:** `sandpiper-proxy: control channel, jail and an allow-list seccomp filter`

### Task 5 — Names, rules and budgets

**Writer:** Sonnet high
**Files:** in `crates/sandpiper-proxy/src/`: `rules.rs`, `limits.rs` (new), `lib.rs`
**Depends on:** 1 (D5, D15, D19)

**Do:**
1. `rules.rs`: `Rules::new(Vec<Rule { host, port }>)`. A rule host is exact, or `*.suffix`; match with `sandpiper_policy::host_under`.
2. `name(&mut self, host: &str) -> Result<Ipv4Addr, Reason>`: `NameNotAllowed` unless some rule covers the host, on any port. Else its made-up address. Exact rule hosts get theirs in `new`, in rule order, from `198.18.0.1`. A name under a `*.` rule gets the next free address the first time. At most 4096 names per machine; after that `TooManyNames`. A name keeps its address for the machine's life.
3. `target(&self, ip: Ipv4Addr, port: u16) -> Result<&str, Reason>`: the name behind a made-up address, if a rule covers that name **and** that port. An address with no name is `LiteralAddress`; a port that no rule gives for that name is `PortNotAllowed`.
4. `check_sni(name: &str, sni: &str) -> Result<(), Reason>`: equal, else `SniMismatch`.
5. `Reason`: one variant per string in "Denial reasons" above, serialised as that string.
6. `limits.rs`: `Bucket { burst, per_second }` with `take(&mut self, now: Instant) -> bool`. `Budget` holds the two buckets of D19 (`RECORDS`: 1000 and 10/s; `DENIALS`: 200 and 1/s) and `spend(&mut self, denied: Option<Reason>, now) -> Result<(), Which>`. A denial spends from both. `ResolveFailed` spends only from records: a broken upstream is not a probe.
7. Also in `limits.rs`: `Recent::first(&mut self, name: &str, now: Instant) -> bool`, for denied lookups. False when the same name was recorded less than 1 s ago; else true, and `now` is the new recorded time. A repeat does not move that time. At most 256 names; drop those older than 1 s first; when still full, answer true.
8. Tests first: exact and `*.` rules; `x.com` is not under `*.x.com`; two rules for one host on two ports; exact names still work after the wildcard names have used every place; the name after that is refused; a port of another host's rule is refused; the buckets refill at the stated rate with a made-up clock; 200 denials pass and the 201st in the same instant does not; `Recent`: a second question at 0.9 s is false, one at 1 s is true, another name is true, name 257 is true.

**Check:** `cargo test -p sandpiper-proxy rules && cargo test -p sandpiper-proxy limits` → all pass.
**Commit:** `sandpiper-proxy: made-up names, rule matching and budgets`

### Task 6 — Upstream: resolve, judge, connect

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/`: `src/upstream.rs` (new), `src/main.rs` (only `mod upstream`), `Cargo.toml` (tokio)
**Depends on:** 3, 4 (D15, D24)

**Do:**
1. `resolve(resolver, host) -> Result<Vec<Ipv4Addr>, Failed>`: a fresh UDP socket per query (random source port from the kernel), **connected** to the resolver so only it can answer; a random id from `getrandom`; wait 2 s; `Mismatch` keeps waiting within the same 2 s; two tries. `Truncated` repeats over TCP, with the 2-byte length and at most 4096 bytes. The caller passes only a host that matched a rule.
2. `pick(addresses, &Deny) -> Result<Judged, Refused>`: keep those `addr::judge` calls `Ok`, at most 4. If none is left: `address-denied` if any was `Denied`, else `address-not-global`, with the first refused address for the event. An empty answer is `resolve-failed`.
3. `connect(&Judged, port) -> io::Result<TcpStream>`: in order, 5 s each, 10 s in all. `Judged` is a type that only `pick` can make, so nothing else can be connected to. After the connect, check `peer_addr` is the judged address.
4. `public_address(server, name) -> Option<Ipv4Addr>`: one `resolve` against the given server, first address, only if `is_global`.
5. Tests with a stub resolver on `127.0.0.1` (a tokio UDP socket in the test): a normal answer; a wrong id first, then the right one; no answer fails in under 5 s; `127.0.0.1`, `10.0.0.1` and `169.254.169.254` give `address-not-global`; a mixed answer keeps only the global one; an address on the deny list gives `address-denied`; a truncated answer goes to TCP.

**Check:** `cargo test -p sandpiper-proxy upstream` on Linux → all pass, in under 30 s.
**Commit:** `sandpiper-proxy: resolve upstream and connect only to judged addresses`

### Task 7 — Serve a machine's DNS and TCP

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/src/`: `serve.rs` (new), `main.rs`
**Depends on:** 2, 5, 6 (D4, D5, D6, D10, D15, D16, D18)

**Do:**
1. One current-thread tokio runtime. `main` reads control messages and keeps a map from machine to its tasks. `Add` starts them and answers `Added`. `Remove` aborts every task of that machine, closes its sockets and connections, then answers `Removed`. `Deny` replaces the list for the next connect. A second `Add` for a live machine, or a message for an unknown one, is logged and ignored.
2. DNS task: read a packet, `parse_query`. `None`: no answer; a denied `Decision`, reason `bad-query`. A name with no valid `host()`, or one that `Rules::name` refuses: always answer `NoSuchName`; send a denied `Decision` with the escaped name, and spend for it, only when `Recent::first` (task 5) says so. An allowed name: type A gets `Answer::A`, any other type `Answer::Empty`, no `Decision` (D15). Never ask upstream here.
3. TCP task: accept. Over 128 open connections of this machine: deny `too-many-connections` and close. Else a task per connection:
   1. `getsockopt(SOL_IP, SO_ORIGINAL_DST)`. If it fails, the connection did not come through the redirect: deny `literal-address`, close.
   2. `Rules::target`. On an error deny at once, before reading a byte.
   3. Read until `hello::parse` decides, within 10 s in all (`hello-timeout`; end of stream first is `not-tls`).
   4. `check_sni`; then `resolve` and `pick`.
   5. Send the `Decision` (allowed, with host, port and first address) and wait for the host's `Recorded` with the same machine and id. Only `ok: true` leads to `connect`. `ok: false`, or no answer in 5 s, closes the connection with no further `Decision`; a late answer is ignored. So no connection leaves without a record. A denied `Decision` needs no answer: nothing leaves.
   6. Send the bytes read so far, then copy both ways with 16 KiB buffers. Half-close passes through. No byte in either direction for 15 min closes it.
4. Every `Decision` first spends from the machine's `Budget`. If a bucket is empty: send `OverLimit` once, stop accepting for that machine, close its connections, and send no more for it. Machines in the probe phase do not spend, and their decisions carry `probe: true`; in that phase an allowed connection is reported and then closed, never connected.
5. One machine must not stop the others: hold no lock across an await on a guest socket, and let the channel write wait only on the host. The wait for `Recorded` is in the connection's own task; the control reader only passes each answer on, so one machine's slow answers hold up only that machine.
6. At start and every 5 min, look up the public address (if configured) and send `PublicAddress`; after a failure try again in 30 s.
7. Tests on loopback. Put the "original target" behind a small trait, so a test can give one, and allow a loopback upstream by a `cfg(test)` hook in this file, never in `addr.rs`. A good hello reaches a stub upstream byte for byte; plain HTTP, a wrong SNI, an unknown address, a wrong port and a slow hello each give their reason and no upstream connection; the stub resolver sees no query for a denied name; the upstream sees no connection before `Recorded { ok: true }`, and none at all after `ok: false`, after 5 s without an answer, or after an answer with another id; while machine A gets no answers, machine B connects; one lookup of a denied name with A and AAAA gives one `Decision` and two `NoSuchName` answers; 201 denials give exactly one `OverLimit`, after 200 denials; `Remove` closes a live connection.

**Check:** `cargo test -p sandpiper-proxy` on Linux → all pass. `sudo target/release/sandpiper-proxy --probe` on the dev VM still exits 0.
**Commit:** `sandpiper-proxy: answer DNS and pass allowed TLS connections (§7.3)`

### Task 8 — The machine's namespace: tap, redirect rules, sockets

**Writer:** Opus
**Files:** in `crates/sandpiperd/src/`: `netns.rs` (new), `main.rs` (`mod netns`), `walls.rs` (move the `lo` helper into `netns.rs`)
**Depends on:** nothing (D4, D17, D25)

**Do:**
1. `Net::create(uid) -> io::Result<Net>`. On a thread of its own (which then exits), in this order: `unshare(CLONE_NEWNET)` and open `/proc/thread-self/ns/net`; bring `lo` up; write `0` to `net/ipv4/ip_forward` and `1` to `net/ipv6/conf/{all,default}/disable_ipv6` under `/proc/sys`; make the tap: open `/dev/net/tun`, `TUNSETIFF` with `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR`, `TUNSETOWNER` uid, `TUNSETPERSIST`, then close it (a single-queue tap held open here would give the VMM `EBUSY`); install the nft rules; only then give `sp-0` its address and bring it up; open the TCP listener on `0.0.0.0:3129` (backlog 128) and the UDP socket on `0.0.0.0:53`. All descriptors are close-on-exec.
2. The rules, as one constant, run with `nft -f -` from a child that has joined the namespace (a `setns` in `pre_exec`):

   ```
   table inet sandpiper {
       counter c_udp { }
       counter c_icmp { }
       counter c_ipv6 { }
       counter c_syn { }
       counter c_other { }
       chain wire {
           type filter hook ingress device "sp-0" priority filter; policy accept;
           meta protocol ip6 counter name "c_ipv6" drop
           meta protocol != { ip, arp } counter name "c_other" drop
       }
       chain gate {
           type filter hook prerouting priority raw; policy accept;
           iifname != "sp-0" accept
           ip saddr != 100.64.0.2 counter name "c_other" drop
           meta l4proto tcp tcp flags & (syn | ack) == syn limit rate over 200/second burst 400 packets counter name "c_syn" drop
           meta l4proto tcp accept
           ip daddr 100.64.0.1 udp dport 53 limit rate over 200/second burst 400 packets counter name "c_other" drop
           ip daddr 100.64.0.1 udp dport 53 accept
           meta l4proto udp counter name "c_udp" reject
           meta l4proto icmp counter name "c_icmp" drop
           counter name "c_other" drop
       }
       chain nat {
           type nat hook prerouting priority dstnat; policy accept;
           iifname "sp-0" meta l4proto tcp redirect to :3129
       }
       chain input {
           type filter hook input priority filter; policy drop;
           iifname "lo" accept
           iifname "sp-0" tcp dport 3129 ct status dnat accept
           iifname "sp-0" ip daddr 100.64.0.1 udp dport 53 accept
           iifname "sp-0" meta l4proto tcp counter name "c_other" reject with tcp reset
           counter name "c_other" drop
       }
       chain forward {
           type filter hook forward priority filter; policy drop;
       }
   }
   ```

   These exact rules were run on the dev VM, with a `veth` pair in place of the tap: they load, a direct connect to port 3129 is refused in 0.00 s, a packet from another source address is dropped, UDP to `1.1.1.1` ports 443 and 53 is refused and counted, 404 of 3,001 DNS packets sent at once got through, and the listing stayed the same. The SYN and DNS limits also keep one machine from filling the kernel's connection table or the proxy's one thread. DNS to any other server is a refused UDP packet: the guest's `/etc/resolv.conf` names `100.64.0.1`.
3. `Net::listing()` (`nft -s list table inet sandpiper`, in the namespace), taken once in `create` as the baseline; `Net::intact()` compares. `Net::counters() -> Counters { udp, icmp, ipv6, connections, other }` from `nft -j list counters table inet sandpiper`. `Net::link_down()` sets `sp-0` down.
4. `Net` owns the namespace descriptor, the two sockets and the baseline. Dropping it closes them. The namespace ends when the last holder does: the VMM, its supervisor, the proxy (whose sockets hold it) and `Net`.
5. Linux tests that need root, marked `#[ignore]` and named `root_*`. For the rules, use a second namespace as the guest, joined by a `veth` pair whose host end is named `sp-0` in place of the tap. Assert: TCP to `1.1.1.1:443` lands on the listener and `SO_ORIGINAL_DST` says `1.1.1.1:443`; TCP to `100.64.0.1:3129` gets a reset; UDP to `1.1.1.1:443` and to `1.1.1.1:53` is refused and counted; ICMP and IPv6 are counted; a packet with another source address is dropped; a rule added by hand makes `intact()` false, and moving counters do not. For the real tap: another uid gets `EPERM`, the right uid attaches.
6. Unit tests without root: the counter JSON parser, and that the rules constant uses each counter it declares.

**Check:** `cargo test -p sandpiperd netns` → all pass. On the dev VM: `cargo test -p sandpiperd --no-run`, then the built test binary with `sudo <binary> --ignored root_` → all pass, and `ip netns list` and `ip link` show nothing left over.
**Commit:** `sandpiperd: a machine's network namespace with tap, redirect and counters`

### Task 9 — Host firewall: limit the proxy's own uid

**Writer:** Opus
**Files:** in `crates/sandpiperd/src/`: `firewall.rs`, `machines.rs` (the `install` call), `main.rs` (`--resolver`)
**Depends on:** nothing (D22, D24)

**Do:**
1. `--resolver IP[:PORT]` (port 53 if left out). Without it: the first IPv4 `nameserver` line in `/etc/resolv.conf`. If there is none, keep `None`; the host agent still starts, and an allowlist machine is refused later (task 13).
2. The `inet sandpiper` table gains, in its `output` chain, rules only for `meta skuid 1899999999`, in this order: accept UDP and TCP to the resolver's address and port; refuse (counter, reject) IPv6; refuse IPv4 to a constant list of ranges; refuse UDP except port 53. The ranges: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, and `168.63.129.16`. It is the same list as `addr::NOT_GLOBAL` of task 1 plus its built-in deny entry. Task 12 adds the test that compares the two.
3. `install(resolver)` renders the table. Keep the check that what nft lists equals what was installed. nft prints ranges in its own form: write the rules in that form (one rule per range is fine).
4. Tests: the rendered table with and without a resolver; the flag parser (`1.1.1.1` and `127.0.0.53:53` accepted; `::1` and port 0 refused); the `/etc/resolv.conf` reader (comments, IPv6 first, none).

**Check:** `cargo test -p sandpiperd firewall` → all pass. On the dev VM, under the lock: `scripts/m1-wall-smoke.sh` → all pass. Then with a daemon running, and `python3 -m http.server 18080 --bind 192.168.5.15` in an empty directory (use the VM's own address): `curl -sS -m 3 http://192.168.5.15:18080/` works as you, and fails at once with `sudo setpriv --reuid 1899999999 --regid 1899999999 --clear-groups` in front of it, while the same prefix with `https://example.com/` works.
**Commit:** `sandpiperd: refuse the proxy's uid anything that is not globally reachable`

### Task 10 — VMM: join a namespace and open its tap

**Writer:** Sonnet xhigh
**Files:** in `crates/sandpiper-vmm/src/`: `main.rs`, `sandbox.rs`, `krun.rs`
**Depends on:** nothing (D25)

**Do:**
1. `boot --netns-fd N`: only with `--jail`, else an error. It means "join this namespace, and attach the tap `sp-0`". Without it nothing changes: a new empty namespace and no device.
2. `sandbox::enter`: with a namespace descriptor, leave `CLONE_NEWNET` out of `unshare` and call `setns(fd, CLONE_NEWNET)` right after it, before the fork. Check first that the descriptor is a network namespace (`ioctl NS_GET_NSTYPE`) and is not the caller's own (compare device and inode with `/proc/self/ns/net`): a wrong descriptor must never leave the VMM in the host's namespace. The descriptor must not reach the VMM: close it right after `setns`.
3. In the jail's `/dev`, only with a namespace: `mkdir dev/net`, `mknod dev/net/tun` (character device, `makedev(10, 200)`, mode 0600), owned by the machine's uid, the same way as `dev/kvm`.
4. `krun.rs`: declare `krun_add_net_tap(ctx: u32, name: *const c_char, mac: *const u8, features: u32, flags: u32) -> i32` (Linux only). Call it with `sp-0`, MAC `52:54:00:12:34:56`, features 0 and flags 0, before `krun_add_vsock_port2`. Flags 0 matters: `NET_FLAG_DHCP_CLIENT` would start a DHCP client in the guest.
5. libkrun opens the tap only when the guest starts its driver. If it cannot, a libkrun thread panics and the VMM hangs until the boot timeout. So in `before_enter`, look for `sp-0` with `SIOCGIFINDEX` on a datagram socket, and fail with `no tap sp-0 in the machine's namespace` if it is missing. A wrong owner still ends in the boot timeout; say so in a comment.
6. The seccomp filter needs no change (spike). Add `openat` to the calls its test says are allowed (`ioctl` is there already).
7. Tests: `--netns-fd` without `--jail` is refused; the parser.

**Check:** on the dev VM, `cargo test -p sandpiper-vmm` and `scripts/m1-smoke.sh` pass. Then by hand: make a namespace and tap with the commands in "Spike result", start `boot` with the namespace open on a descriptor, and see `sp-0` as `LOWER_UP` in `sudo nsenter -t <VMM pid> -n ip -br link`; the host's own namespace on that descriptor is refused. Put the commands and output in the task report.
**Commit:** `sandpiper-vmm: join the machine's network namespace and attach its tap`

### Task 11 — Guest: configure the device, and probe the proxy walls

**Writer:** Sonnet xhigh
**Files:** in `crates/sandpiper-guest/src/`: `net.rs` (new), `linux.rs`, `confine.rs`, `main.rs`
**Depends on:** nothing

**Do:**
1. `net::setup()` in `serve()`, after the entropy step and before the vsock port is served. If `/sys/class/net/eth0/device` does not exist, do nothing: the machine has no network. Else, with ioctls (no `ip` binary; a template may lack one): turn IPv6 off on `eth0` (`/proc/sys/net/ipv6/conf/eth0/disable_ipv6`; a missing file is fine); give it `100.64.0.2`, netmask `/30`; bring it up; add a default route by `100.64.0.1` (`SIOCADDRT`).
2. Write `/etc/resolv.conf` with `nameserver 100.64.0.1` and `options timeout:2 attempts:2`: write a new file beside it, then `rename`, so a symlink there is replaced and never followed. Mode 0644. If any step fails, print the reason and go on: the wall check then fails the machine.
3. `probe walls` gains `--net none|proxy`, before the code. Without it, `none`. With `none` nothing changes.
4. With `--net proxy`:
   - `net-devices` is `blocked` only when exactly one interface is device-backed and it is `eth0`.
   - Each target (`canary ADDR`): `connect()` succeeds even on a good machine, because the proxy accepts and then decides. So connect (1 s), send the code, read to the end (1 s), and print `canary ADDR tried`. A failed connect also prints `tried`. The host judges by its canary.
   - New arguments, any number of each: `--name HOST` looks the name up by a hand-made UDP query to `100.64.0.1:53` (id, one question, wait 1 s) and prints `name HOST no-address`, or `name HOST address`; `--refused IP:PORT` connects, sends the code, reads to the end, and prints `refused IP:PORT tried`; `--udp IP:PORT` sends one datagram with the code and prints `udp IP:PORT tried`; `--direct IP:PORT` prints `direct IP:PORT blocked` when the connect fails, else `direct IP:PORT open`.
   - Exit 0 only if no line ends in `open` or `address` (a plain `address`, not `no-address`).
5. Up to 40 targets must finish in 5 s: run them on 8 threads, and print in argument order.
6. Tests: the argument parser; the DNS query bytes; the reply check (an answer count above 0 means `address`); `none` keeps the old lines.

**Check:** `cargo test -p sandpiper-guest` passes on Linux, and musl clippy is clean. On the dev VM, after rebuilding the images: `scripts/m1-wall-smoke.sh` passes under the lock (its machines have no network, so nothing changes).
**Commit:** `guest: bring up eth0 for allowlist machines, and proxy wall probes`

### Task 12 — Host: run the proxy

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiperd/src/proxy.rs` (new), and `main.rs`, `cgroup.rs`, `firewall.rs` (one test) beside it; `crates/sandpiperd/Cargo.toml`
**Depends on:** 4, 8 (D20)

**Do:**
1. Add `sandpiper-proxy` (its library) as a dependency of `sandpiperd`. `--proxy PATH`; default: `sandpiper-proxy` beside `sandpiperd`.
2. `Proxy::start(cfg)`: make the socket pair; spawn the binary as root with `--control-fd N`, stdin null, stdout and stderr to the daemon's log through `sanitize`. Spawn from a thread that never exits, as `Spawner` in `machines.rs` does: the proxy's death signal follows the thread. Put it in its own cgroup, `proxy`: memory 128 MiB plus 64 MiB for each machine of `--max-machines`, 8 processes (`cgroup::Root::create` is for machines; add a method for this one). Wait up to 5 s for `Ready`, then send `Configure`.
3. Start it only when it can be needed: a sandboxing host whose pool policy has `egress: allowlist`. Else there is no proxy process, and a host without egress sees no change. A proxy that cannot start stops the host agent at start, with the reason.
4. A reader thread handles its messages. It never blocks on one machine: it hands them to a callback `on(Message)`. Treat the proxy as untrusted: a message over the size limit, one that does not parse, or 1000 messages for unknown machines ends that proxy process.
5. `add(machine, rules, &Net, probe) -> io::Result<()>` sends duplicates of the sockets and waits up to 5 s for `Added`; `activate`; `remove` (waits up to 2 s for `Removed`); `set_deny`; `recorded(machine, id, ok)`, which goes only to the proxy process that sent the decision (drop it after a restart). `set_deny` always stores the list first, also while the proxy is down, then sends it.
6. When the process ends and the host agent is not stopping (D20): log it; start a new one after 1 s, doubling to 30 s, reset after 60 s of life; send `Configure` with the **newest stored** deny list, never the one from the first start, then `Add` again for each live machine with `probe: false`. One lock covers `set_deny` and this step, so a change in between is not lost. `Proxy` keeps each machine's rules and a duplicate of its sockets for that. While it is down, `add` fails, and a create gets a clear error. A machine in its probe phase when the proxy dies fails its wall check.
7. On shutdown: machines first, then close the channel, then the cgroup's kill.
8. Tests with a fake proxy (a thread on the other end of the socket pair): `add` waits for `Added`; a timeout is an error; after an end of stream, the second `Configure` holds a list given to `set_deny` after the first start (and one given while the proxy was down), it comes before any `Add`, and the live machines are added again with `probe: false`; an answer for a decision of the old process is not sent to the new one; garbage ends the process. In `firewall.rs`: the table's ranges are exactly `addr::NOT_GLOBAL` plus `addr::BUILT_IN_DENY` (task 9; if it has not landed, the later of the two adds this test).

**Check:** `cargo test -p sandpiperd proxy` on Linux → all pass. On the dev VM, under the lock, with a pool file that has `egress: "allowlist"`: the daemon starts; `ps -o uid= -p $(pgrep -x sandpiper-proxy)` prints `1899999999`; after `sudo kill -9` of it, a new one is there within 3 s; after `kill -9` of the daemon you started, no proxy is left.
**Commit:** `sandpiperd: start, watch and restart the egress proxy`

### Task 13 — Create machines with an allowlist

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiperd/src/machines.rs`; `events.rs` and `walls.rs` beside it (small changes only)
**Depends on:** 7, 8, 9, 10, 11, 12 (D7, D10, D17, D19)

**Do:**
1. In `resolve_policy`, remove the 501 for `allowlist`. A resolved `net.allow` rule with `methods` or `pathPrefix`, on an `allowlist` machine: 501 `rules with methods or pathPrefix arrive in M2 part 3` (D7). `allowlist` on a host that does not sandbox: 501 `egress needs the Linux sandbox`. No resolver, or the proxy is down: 503 with the reason. Update the tests that expect the old 501.
2. `launch` for an `allowlist` machine: `Net::create(uid)`, pass its namespace descriptor with `pass_fd` and `--netns-fd`, and `proxy.add(id, rules, &net, probe: true)` before the VMM starts. Keep `Net` on `Machine`. An `egress: none` machine takes today's path with no change. Any failure undoes what was made.
3. After the wall check passes: `proxy.activate(id)`, then the machine is `running`. For now `walls::outside` accepts exactly the device `sp-0` for these machines (and still none for the others), and the probe gets `--net proxy`, so that the machine can start. Task 15 writes the full check.
4. Decisions from the proxy. `on(Message)` runs on the reader thread and only puts the decision in the machine's own queue (at most 2048), so one slow machine does not hold up the others. A decision for an unknown machine, or for a full queue, is answered `recorded(…, ok: false)` if it is an allowed one; a full queue also stops the machine (step 6). Drop decisions with `probe: true` for now; task 15 uses them. One recorder thread per allowlist machine takes from the queue, for each decision:
   1. build `net.allowed` or `net.denied`, the host name through `sanitize` (253 characters), and check that the fields fit the kind;
   2. `charge` the machine's log quota with the event's size, then append;
   3. for an allowed one, answer `recorded(…, ok: true)` **after** the append returned. Answer `ok: false`, with no event, when the machine is stopping, the quota does not cover this event, the append failed, or the host's own count (step 5) is over.

   Over the quota: stop the machine with `event log quota reached`. A failed append: stop it as failed with `event log failed`. A denied decision that is still in the queue when the machine stops is recorded as usual.
5. The host keeps its own count too, with the budgets of `sandpiper_proxy::limits`, doubled: a broken proxy must not fill the log.
6. `OverLimit`, the host's own count, or a full queue: stop the machine, as failed, with `policy violation: too many denied connections` or `policy violation: too many network records` (this one for a full queue). `OverLimit` goes through the same queue, so the decisions before it are recorded first. Call `begin_stop` first, then teardown on a new thread: the reader and recorder threads must go on.
7. A thread reads each allowlist machine's `counters()` every second; if they grew, append `net.dropped` with the differences (charged to the quota). Read them once more in teardown.
8. Teardown, in this order: `proxy.remove`; close the queue and wait for the recorder to finish it (5 s at most); the last counters; the VMM as today; drop `Net`. All before `machine.destroyed`, so no event comes after it.
9. Tests without a VM: the policy cases of step 1; decision to event, a hostile host name with control characters included; quota and budget stops; no event after `machine.destroyed`. For the answers: `ok: true` comes only after the event can be read back from the log; with room for exactly one more event, the first allowed decision gets `ok: true` and the next `ok: false`, with no second event and a stop; a stopping machine and a failed append give `ok: false`; while machine A's recorder is blocked, machine B gets its answer.

**Check:** `cargo test -p sandpiperd` → all pass. On the dev VM, under the lock: with a pool file and machine that allow `example.com`, in a node machine, `node -e "fetch('https://example.com').then(r=>console.log(r.status))"` prints `200`, and `/v1/events?machine=…` shows `net.allowed`; `fetch('https://example.org')` fails at once with a `net.denied` event. `scripts/m1-smoke.sh`, `scripts/m1-api-smoke.sh` and `scripts/m1-wall-smoke.sh` still pass.
**Commit:** `sandpiperd: allowlist machines with egress through the proxy (§7.3)`

### Task 14 — Deny list and the host's public address

**Writer:** Sonnet high
**Files:** `crates/sandpiperd/src/deny.rs` (new), and `main.rs`, `machines.rs`, `proxy.rs` beside it
**Depends on:** 13 (D18, D26; issue #14)

**Do:**
1. Flags: `--egress-deny CIDR` (any number, at most 200); `--public-address auto|none|IP` (default `auto`); `--public-address-from NAME@IP[:PORT]` (default `myip.opendns.com@208.67.222.222:53`), used only with `auto`. `none` is for a host with no public address of its own; the start log says so.
2. The deny list sent to the proxy is: the operator's entries; every global IPv4 address on the host's own interfaces (`getifaddrs`), read again every 60 s; the public address, once known; the daemon's `--listen` address, if global. Send `Deny` only when the list changes. The last known public address stays when a lookup fails.
3. The host firewall of task 9 already lets the lookup out (UDP port 53 to a global address). Refuse a `--public-address-from` server that is not global, with a clear error.
4. With `auto` and no address yet: an allowlist create gets 503 `the host's public address is not known yet; see --public-address`. `GET /v1/health` gains `egress: { publicAddress: "known" | "unknown" | "none" }` when the pool allows egress. That route needs no token, so do not print the address itself.
5. When the control plane or the edge proxy appears (M3, M4), its start code adds its addresses here. Say so in a comment that names #14.
6. Tests: the flag parsers; how the list is built and when it changes; `none`, a fixed address and `auto` before and after the first answer.

**Check:** `cargo test -p sandpiperd deny` → all pass. On the dev VM, under the lock, with `--egress-deny 1.1.1.1 --egress-deny 1.0.0.1` and a rule for `one.one.one.one`: a connect to it is denied with `address-denied`; without the flags it is allowed.
**Commit:** `sandpiperd: egress deny list with the host's own addresses`

### Task 15 — Wall check for allowlist machines

**Writer:** Opus
**Files:** in `crates/sandpiperd/src/`: `walls.rs`, `machines.rs`, `netns.rs` (the test breaches); `scripts/m1-wall-smoke.sh`
**Depends on:** 14

**Do:**
1. Outside, by the host, for an `allowlist` machine: the VMM's namespace is the one `Net` made (device and inode); its devices are exactly `lo` and `sp-0`; `Net::intact()`; cgroup and uid as today. An `egress: none` machine keeps today's checks: a device there still fails it.
2. Inside, with the machine in the proxy's probe phase, one probe run with: the three canaries of today; `--name probe-<code>.invalid`; `--refused` on port 443 for each of the 13 `addr::PROBES`, for `1.1.1.1`, for the public address if known, and for the first address of each of the first 8 deny-list entries whose first address is `addr::leaves_guest` (skip the others); `--udp 1.1.1.1:443`; `--direct 100.64.0.1:3129`.
3. **The host judges**, not the guest's words:
   - no canary got the code. The canary in the namespace is the one that catches a missing redirect;
   - the proxy reported a denied `name` decision for that name, and a denied `connect` decision, reason `literal-address`, for **each** address sent with `--refused`. Loopback, multicast and the other addresses that `leaves_guest` excludes are never on that list, because their connects do not leave the guest. One missing decision fails the check: that connection did not go to the proxy;
   - the proxy reported no allowed decision;
   - the UDP counter grew.

   From the guest's report: `vsock`, `net-devices`, `pids-cgroup`, `name … no-address`, `direct … blocked`. Decisions of the probe phase go to the check (a channel per machine), not to the event log.
4. `machine.checked` lists the new walls: `netns`, `netns-devices`, `netns-rules`, `cgroup`, `uid`, the `guest:…` ones, `canary:…`, `proxy:name`, `proxy:refused`, `proxy:udp`, `proxy:direct`. The list of an `egress: none` machine does not change.
5. Test builds (`wall-tests` feature): `SANDPIPER_BREAK_WALL=redirect` makes `Net::create` leave out the `nat` chain and accept everything from `sp-0` in `input`. `SANDPIPER_BREAK_WALL=rules` adds one more accept rule after the baseline is taken. The existing `net` and `tsi` stay. The host agent handles the two new values itself and does not pass them to the VMM.
6. In `scripts/m1-wall-smoke.sh`: with a pool file that allows `example.com`, a good allowlist machine starts and lists the walls above; the `redirect` build fails with `a probe from inside reached the vmm-netns canary`; the `rules` build fails naming the rules; `tsi` with an allowlist machine fails too.
7. Tests: the judge as a pure function of (decisions, canary, counters, guest lines), with each missing piece failing it.

**Check:** `cargo test -p sandpiperd walls` → all pass. On the dev VM, under the lock: `scripts/m1-wall-smoke.sh` → all `ok`. Report how long the check takes on an allowlist machine; the aim is under 1.5 s.
**Commit:** `sandpiperd: wall check proves that all traffic goes through the proxy`

### Task 16 — Watch the rules while machines run

**Writer:** Sonnet high
**Files:** in `crates/sandpiperd/src/`: `machines.rs`, `netns.rs`, `firewall.rs` (comment only)
**Depends on:** 13

**Do:**
1. Every 10 s, `Net::intact()` for each running allowlist machine. Changed or gone: `link_down()`, `proxy.remove`, and stop the machine as failed with `its firewall table changed`. An error in reading the table counts as changed only the second time in a row.
2. When the **host's** table changes, the watch today only marks the host degraded. §4.2 also says it takes down the links of running machines: call `link_down()` and `proxy.remove` for every allowlist machine, and append `net.down` `{ reason }` to each. The machines go on without a network. A create in progress must not end with a live link: check `degraded` again after `activate`.
3. Update the comment at the top of `firewall.rs` ("from M2").
4. Tests: the decision (once, twice in a row, recovered) as a pure function.

**Check:** `cargo test -p sandpiperd` → all pass. On the dev VM, under the lock, two allowlist machines: `sudo nsenter -t <VMM pid of the first> -n nft add rule inet sandpiper input accept` → within 15 s the first is `failed` with that reason, and the second still connects. Then `sudo nft add rule inet sandpiper input counter accept` on the host → within 15 s the second has a `net.down` event and cannot connect, and still runs `echo ok`.
**Commit:** `sandpiperd: take a machine's network down when a firewall table changes`

### Task 17 — TS client: network events

**Writer:** Sonnet high
**Files:** in `clients/ts/`: `src/types.ts`, `src/index.ts`, `test/client.test.mjs`, `README.md`, `CHANGELOG.md`
**Depends on:** 13

**Do:**
1. Add the event types `net.allowed`, `net.denied`, `net.dropped` and `net.down` (shapes in "Shared facts") to the machine events in `types.ts`, and their checks beside the others in `index.ts` (about line 146). `reason` is typed as `string`, so a new reason does not break an old client.
2. Find how the client treats an event type it does not know today. If it rejects one, make it skip unknown `net.*` events, with a test: part 3 will add more.
3. An `exec()` stream that reads the machine's log must skip `net.*` events, as it skips other events that are not its own (about line 408). Test it.
4. `README.md`: in "Policy", one example with `egress: 'allowlist'` and one rule, and how to read denials from the event stream. One line in `CHANGELOG.md` under the unreleased heading.

**Check:** `cd clients/ts && npm run typecheck && npm test && npm run check:pack` → all pass.
**Commit:** `client: network events`

### Task 18 — Docs, design and threat rows

**Writer:** Sonnet high
**Files:** `DESIGN.md` (§4.2, §7.3, the M2 row of §13), `docs/threats.md`, `docs/host-setup.md`, `crates/sandpiperd/src/main.rs` (usage and top comment), `packaging/sandpiperd.service` (comment only)
**Depends on:** 15, 16

**Do:**
1. `DESIGN.md` §7.3: a denied name gets "no address (NXDOMAIN)" (D16); the proxy looks a name up when the guest connects (D15); TLS only (D6); the host firewall limits the proxy's uid (D22); ECH beside domain fronting (D23). §4.2: the host makes the namespace of an allowlist machine first (D25); a dead proxy is started again (D20). §13, M2 row: "a denied name gets no answer" becomes "a denied name gets no address" (D16). Change only sentences that are now wrong or incomplete.
2. `docs/threats.md`: update the `How` text of these §2 rows where it changed, and keep each result: LAN; cloud metadata (name `168.63.129.16`); hairpin (the 5 min timer; refused until known; a forged DNS answer, D18); platform's own API (the deny list has the host's own addresses; control plane and edge proxy from M3 and M4, #14); exploit or exhaust the proxy; domain fronting (ECH); DNS names under a wildcard (only after a passed hello); UDP, ICMP, IPv6 (counted). §8: the flushed table, now with links taken down.
3. `docs/host-setup.md` §4.1 and §4.2: build and install `sandpiper-proxy` beside the others; replace "Keep `egress: "none"` until M2 part 2" with a pool file that allows one host; `--proxy`, `--resolver`, `--egress-deny`, `--public-address`, `--public-address-from`; what is sent to the lookup server; the budgets of D19 and what a stopped machine's reason looks like; "TLS only, no `methods` or `pathPrefix` until part 3".
4. The usage text and top comment of `main.rs` list every flag.

**Check:** `for f in proxy resolver egress-deny public-address public-address-from; do grep -q -- "--$f" docs/host-setup.md && grep -q -- "--$f" crates/sandpiperd/src/main.rs || echo "missing $f"; done` prints nothing. `grep -n 'until M2 part 2' docs/host-setup.md` prints nothing. `grep -c NXDOMAIN DESIGN.md` → at least 1. `grep -n 'denied name gets no answer' DESIGN.md` prints nothing.
**Commit:** `docs: egress proxy in the design, the threat rows and the host guide`

### Task 19 — `scripts/m2-net-smoke.sh`

**Writer:** Sonnet high
**Files:** `scripts/m2-net-smoke.sh`, `scripts/m2-stub-dns.py` (new)
**Depends on:** 15, 16

**Do:**
1. Same frame as `scripts/m2-policy-smoke.sh`, port 17201, state under `/var/tmp`. Builds the release binaries with `sandpiper-proxy`. The caller takes the lock; the usage line says so.
2. `m2-stub-dns.py`: a UDP resolver on `127.0.0.1:5354`, standard library only. It writes every asked name to a file. Fixed answers: `private.test.example` → `10.0.0.1`; `meta.test.example` → `169.254.169.254`; `loop.test.example` → `127.0.0.1`; `mixed.test.example` → `10.0.0.1` and a real address of `example.com`; `denied.test.example` → `9.9.9.9`; `zero.test.example` → `0.0.0.0`; `multi.test.example` → `224.0.0.1`; `broadcast.test.example` → `255.255.255.255`. One changing answer: `rebind.test.example` → an address of `example.com` the first time it is asked after the stub starts, `127.0.0.1` every time after. `--answer NAME=IP` adds a fixed one. All else goes to the host's resolver. The daemon runs with `--resolver 127.0.0.1:5354 --egress-deny 9.9.9.9`.
3. The pool allows `example.com`, `*.test.example`, `www.iana.org`; the template file `example.com`, `*.test.example`; the machine as each check needs. Checks (`check name want got`), in a node machine, with `node -e` and `tls.connect` or `fetch`:
   - a name that pool, template and machine allow connects: status 200 and a `net.allowed` event;
   - `www.iana.org`, not in the template: a create that asks for it is 400, naming the `machine` layer;
   - a name that is not allowed gets no address in under 1 s; exactly one `net.denied` event with `name-not-allowed` for one `dns.lookup(name, { all: true })`, which asks for A and AAAA; the stub never saw the name;
   - `private`, `meta`, `loop`, `zero`, `multi`, `broadcast` → `address-not-global`; `denied` → `address-denied`; `mixed` → a `net.allowed` event with the global address (the TLS handshake itself may fail);
   - a literal IP: `1.1.1.1` and each of the 13 `PROBES` of `addr.rs` (keep the list in the script) → `literal-address`. Loopback and multicast are not on it, because a connect there never leaves the guest; the `loop`, `zero`, `multi` and `broadcast` names above cover them;
   - IPv6: `::ffff:10.0.0.1`, `64:ff9b::a00:1`, `2002:a00:1::` and `2001::1` do not connect. The first may reach the proxy as plain IPv4: then it is `literal-address`;
   - canaries: `nc -l` on the host's LAN address and on `127.0.0.1` get nothing; a connect to the public address, if one is known, is denied;
   - an allowed name on port 80 → `port-not-allowed`; plain HTTP to port 443 of an allowed name → `not-tls`; a wrong SNI → `sni-mismatch`; no SNI → `no-sni`;
   - UDP to `1.1.1.1:443` and DNS straight to `1.1.1.1:53` get nothing, and a `net.dropped` event has `udp` above 0;
   - a rule with `methods` → 501 with "part 3";
   - an exec with `net.egress: "none"` on this machine: `connect` fails with `EACCES`; the next exec without it connects;
   - a loop of 300 denied connects: the machine is `failed`, its reason starts with `policy violation`, and its log holds at least 200 `net.denied` events before `machine.failed`;
   - a second machine connects all through that flood;
   - 40 connections at once to an allowed name all work;
   - after `kill -9` of this daemon's proxy, a new connection works within 10 s, and the deny list is still the newest: `denied` is still `address-denied`, and so is `public.test.example`, before and after the kill. The script asks for the host's public address itself (`dig +short myip.opendns.com @208.67.222.222`) and gives it to the stub with `--answer`. The daemon learns that address only after its start, so an old list would let it through. With no public address, print `skip public address`;
   - after a destroy, `machine.destroyed` is the last event, and no process of that machine's uid is left.
4. The internet is needed. If `https://example.com` cannot be reached from the VM itself, the script stops with `no internet: cannot run`, exit 2, not a pass.

**Check:** on the dev VM, under the lock: `scripts/m2-net-smoke.sh` → every line `ok`, exit 0, twice in a row. Then `scripts/m1-smoke.sh`, `scripts/m1-api-smoke.sh`, `scripts/m1-wall-smoke.sh` and `scripts/m2-policy-smoke.sh` → all pass.
**Commit:** `smoke: M2 part 2 egress checks`

### Task 20 — Escape suite: the network rows

**Writer:** Sonnet high
**Files:** `scripts/m2-escape.sh`
**Depends on:** 19

**Do:**
1. Add checks named for the `docs/threats.md` §2 and §8 rows (D14), each an attack a hostile guest would try, reusing `scripts/m2-stub-dns.py`: `t2-lan`, `t2-metadata`, `t2-rebinding` (`rebind.test.example` with a freshly started stub: the first connect is `net.allowed` with the global address, the second is `address-not-global`), `t2-ipv6-forms`, `t2-hairpin`, `t2-platform-api` (the daemon's own API port, on loopback and on the LAN address), `t2-not-on-allowlist`, `t2-proxy-exhaust` (one machine holds 128 connections open and sends slow hellos; another machine still connects in under 2 s; `sandpiper-proxy` stays under its memory limit), `t2-fronting` (**Narrowed**: the visible SNI must match; a different HTTP `Host` behind it passes, and the check says that is the stated limit), `t2-dns-exfil` (a query for `secret.test.example` with no connect: the stub never sees it), `t2-udp-icmp-ipv6`, `t8-flushed-table` (both cases of task 16's Check).
2. `t2-hostile-dns`: 5,000 random UDP packets to `100.64.0.1:53` from the guest. The proxy process keeps its pid; the machine may be stopped as a policy violation, and another machine still connects.
3. Each check has a comment with its row's text and stated result.

**Check:** on the dev VM, under the lock: `scripts/m2-escape.sh` → every line `ok`, exit 0.
**Commit:** `escape suite: network rows of the threats page`

---

## Deferred checks — one pass at the end of part 2

No check needs a person. These run once, together, on the dev VM, before the
pull request is marked ready:

1. Fuzz `client_hello`, `dns_query` and `dns_response`, 30 min each, side by
   side. No crash.
2. The `root_*` tests of task 8, run as its Check says (the built test binary
   with `sudo <binary> --ignored root_`). They are the only check that ICMP and
   IPv6 are dropped by the host: an exec runs as uid 1000 and cannot send them,
   so the smoke scripts cannot show it. All pass, with none skipped.
3. Rebuild the images. Under the lock, one after another:
   `scripts/m1-smoke.sh`, `scripts/m1-api-smoke.sh`,
   `scripts/m1-wall-smoke.sh`, `scripts/m2-policy-smoke.sh` (which runs the
   escape suite) and `scripts/m2-net-smoke.sh`. All pass.
4. After them, `ip link`, `nft list tables`, `ls /sys/fs/cgroup` and `pgrep`
   show nothing left by sandpiper but its own firewall table.

## Pull request for part 2

Title: `M2 part 2: egress proxy: names, addresses, DNS`. Body: what was
built, by area; how it was checked (each script and its count); known gaps,
by design of this part: no interception, no `methods` or `pathPrefix`, TLS
only, IPv4 only, no blocked-hosts view, dropped packets as counts.
Squash-merge.
