# M2 part 3: interception, CA, presets, blocked view — Plan

Design:     `DESIGN.md` §4.2, §4.4, §7, §7.1, §7.3, §8.3, §13 (M2 row); `docs/plans/m2.md` (the part 3 row, D6 to D10); `docs/plans/m2-part2.md` (D15 to D26, "Shared facts"); `docs/threats.md` §2, §3 and §8
Repository: `.claude/worktrees/m2-part3`
Branch:     `m2/part3-intercept`
Base:       `main` when this plan and the pull request "fixes before part 3" have merged
Oracle:     automated and instrumented. Rust tests in CI; fuzz targets and smoke scripts on the Linux KVM dev VM (`docs/host-setup.md` §0.1).
Unattended: yes, once D27 to D33 below are settled. No task waits on a person.
Push:       no (only the owner changes this)

**Writers.** Each task has a `Writer` field: *Sonnet high* (normal tasks),
*Sonnet xhigh* (inside the guest, or many states) or *Opus* (the riskiest
security code, and every security smoke or escape script). If only codex
helpers may start when this part runs, `gpt-6.2-sol` at high writes every
task, and the controller reads each *Opus* task's diff itself.

**Review.**

- Per task: two reviewers of other models than the writer. One clean round
  after the last fix closes the task.
- Whole branch, at the end: four reviewers, until one clean round. Then one
  last reader, alone. In part 2 two of four reviewers approved the one fault
  that mattered (a limit of one task against a limit of another), so every
  round file of the whole branch names the table "Limits" below.
- A finding that is P2 or P3 becomes an issue and does not block a round.

---

## Spike result (2026-12-29)

Run on the dev VM (aarch64, kernel 6.8), in throwaway copies, now deleted:
rustls 0.23.49 with ring 0.17.14, rcgen 0.13.2; the clients of an Alpine
3.24.3 chroot (the project's image, with packages added) and of Ubuntu 24.04.

**The question of `m2.md`: true.** rustls serves leaf certificates of a
name-constrained P-256 CA that was made at run time, and the clients honour
the constraints. Each cell is what the client did:

| The CA permits `a.test` and `example.test`; the leaf is for | curl, wget, git, node `https` and `fetch`, npm, Python `urllib`, `requests` (Alpine, OpenSSL 3.5) | curl, Python (Ubuntu, OpenSSL 3.0) | git (Ubuntu, GnuTLS) |
|---|---|---|---|
| `a.test`; `x.example.test` | accepted | accepted | accepted |
| `other.test`; `notexample.test`; `a.test` and `other.test` together | refused | refused | refused |
| `x.a.test` | **accepted** | **accepted** | **accepted** |
| the IP address `127.0.0.1` | **accepted** | **accepted** | refused |
| the same, and the CA also excludes `0.0.0.0/0` and `::/0` | refused | refused | refused |
| no SAN, only the common name `other.test` | refused | refused | refused |

What it means for this plan:

1. **A constraint on DNS names leaves every IP address open.** The CA must
   also exclude all IPv4 and IPv6 addresses. `DESIGN.md` §8.3 does not say so.
2. **A constraint for an exact host covers the names under it too.** One that begins
   with a dot covers *only* the names under it: `.x.test` lets `a.x.test` and
   `b.a.x.test` pass and refuses `x.test` and `notx.test`, in OpenSSL 3.0 and 3.5, curl,
   node and git with GnuTLS. So `*.x.com` becomes `.x.com`. **An excluded name wins over a
   permitted one, but one name is not enough:** with `x.test` permitted and `c.x.test` excluded,
   the clients refuse a leaf for `c.x.test`, yet all of them accept a leaf for `*.x.test` *as*
   `c.x.test`. With **`.x.test`** excluded they accept only `x.test` itself, and refuse `a.x.test`,
   `c.x.test`, `*.x.test` and `c*.x.test`. So for an exact intercepted host everything under it is excluded. That
   cannot be done when another intercepted rule covers a name under it; then no opaque host may lie there (D29).
   A leaked key is good for no name that the machine reaches through an opaque rule. The proxy itself signs only
   names that a rule covers. A certificate knows no ports, so one name must not be intercepted on
   one port and opaque on another (D29). RFC 5280 lets a client ignore the constraints of a CA that it
   trusts directly. Every client in the table honours them; for others the plan claims nothing.
3. **The three variables of §4.4 are not enough:** git found no issuer with
   them. The CA appended to the image's own bundle worked for every client
   tested. Most variables *replace* the public roots, so the file they name
   must hold both the public roots and the CA. `NODE_EXTRA_CA_CERTS` adds.
4. **The leaf needs** a subject that is not empty, a DNS SAN, an authority key
   identifier and `serverAuth`; the CA needs `keyCertSign`. Python 3.14
   refuses it otherwise.
5. **A leaf dated three minutes ahead of the guest's clock is refused.**
   Certificates are dated back.
6. **Cost:** CA 0.04 ms, leaf 0.06 ms, a full handshake of both sides about
   1 ms on one thread.
7. **Memory:** TLS state of both legs, with a blocked write on each, about 49 KiB
   for each connection, with rustls' send buffer cut to 16 KiB (its default is
   64 KiB). With the 58 MiB that a full opaque machine uses, that is 64.1 MiB
   before any HTTP state: **more than today's 64 MiB for each machine** (D27).
8. The proxy's syscall filter lets rustls and ring start and work. No file is
   read after the jail closes, so upstream roots must be read before (D31).
9. **A client that offers `h2` and `http/1.1` gets `http/1.1`** (curl, git).
   Node's `fetch` offered nothing that was selected, and worked. A client with
   `h2` only gets a TLS alert (D8).
10. **git:** a clone is `GET /r.git/info/refs?service=git-upload-pack` and
    `POST /r.git/git-upload-pack`. A push begins with the same path and
    `service=git-receive-pack`, then `POST /r.git/git-receive-pack`. So a prefix
    rule cannot allow a clone of any repository and refuse a push (D28).

Not tested: a real public site beside an intercepted one, Go, cargo, an x86_64
host, the whole proxy under load. Tasks 11, 15 and 16 cover all but Go and x86_64.

---

## Open decisions

The tasks are written for the recommended option. If the owner picks the
other, the named tasks change.

| # | Question | Options | Recommendation and why | Affects |
|---|---|---|---|---|
| D27 | Interception needs more memory than the 64 MiB that each machine has in the proxy. Where does it come from? | **A.** 96 MiB for each machine. The proxy's ceiling on a host with 16 machines goes from 1152 to 1664 MiB. **B.** Keep 64 MiB, and allow 80 connections for each machine instead of 128 (about 51 MiB by the table below). | **A.** It is a ceiling, not memory that is taken: a normal machine uses a few MiB. With B a large parallel install meets the limit, and each refused connection counts towards the stop of the machine. Cost of A: on a small host, set `--max-machines` lower. | 11, 16 |
| D28 | How does a preset say "git clone from any repository, but no push"? A rule has only a path *prefix*. | **A.** Presets are part of the platform. Inside, they may use patterns with `*` for one segment (`/*/*/git-upload-pack`), as the deny list of §8.9 does. Users name a preset; they cannot write a pattern. **B.** Add patterns to `NetRule`, for everyone. | **A.** §7.1 keeps the rule language small, so that "is A narrower than B?" stays simple. A user who needs one repository writes two normal rules: `GET` on `/org/repo.git/info/refs` and `POST` on `/org/repo.git/git-upload-pack`. | 3, 9 |
| D29 | What if an opaque rule and an intercepted rule touch the same names? (`*.x.com`, and `GET` only on `api.x.com`; or one name, intercepted on 443 and opaque on 8443) | **A.** The layer is refused, and the error names both rules. This also holds for the same name on two ports, and for an opaque host under an exact intercepted one when a second intercepted rule covers names there too (`x.com` and `a.x.com` intercepted, `b.x.com` opaque). **B.** Refused only when both cover the same name on the same port. One name on two ports, and any opaque host under an exact intercepted one, are allowed. The machine's CA is then good for names that the machine also uses opaquely, so a taken-over proxy or a stolen key could read that traffic. | **A.** With "any rule allows", the opaque rule would let everything through and the `GET` limit would do nothing, without a word. Both options refuse that. With B, "opaque" would no longer mean that nobody can read it. Cost of A: such a machine must intercept all of these names, or none. The common case works: `github.com` intercepted, `api.github.com` opaque. | 1, 4, 9, 14, 16 |
| D30 | D10 says that every decision is in the event log. An intercepted connection can carry thousands of requests, each with a decision. Is each one logged? | **A.** This changes D10 for intercepted rules: one `net.allowed` for each connection, with the first request's method and path, and one event for each refused request. **Later allowed requests on the same connection are not logged.** **B.** One event for each request, as D10 says, with a larger budget and log for such machines. | **A.** `npm install` sends thousands of requests on a few connections; with B its machine would pass the budget of D19 and be stopped, or fill its log. Cost of A: the log shows which hosts a machine used, but not every file that it read or every request that it sent. M3 logs each request that uses a secret. | 8, 10, 12, 13 |
| D31 | Which certificate authorities does the proxy trust for the real servers? | **A.** The host's own bundle, read at each start of the proxy (`/etc/ssl/certs/ca-certificates.crt`, or `--upstream-ca FILE`). **B.** Mozilla's list, built into the binary. | **A.** The host's updates remove a bad authority without a new release of sandpiper, and a site can add its own. Cost: a host with an extra authority, such as a company's inspecting proxy, trusts it here too. | 6, 7 |
| D32 | #79: 64 `net.allow` rules are too few for a CI runner (140 names). | **A.** 256 rules in one list, and at most 32 KiB of rules in all. **B.** Keep 64, and let the operator define named lists in the pool file. | **A.** One number and one check. B is a new thing to name, to narrow and to explain. The 32 KiB keep a machine's rules inside one 64 KiB message. | 1 |
| D33 | Do presets for model APIs ship now, before secret grants (M3)? | **A.** Yes. Until M3 the caller must put a real key into the machine, and the guide says so. **B.** Only registries and source hosts now; model APIs with M3. | **A.** Callers with their own keys do this today with opaque rules, and the preset is narrower than that. If you do not want to invite keys into machines at all, take B. It moves a part of the M2 milestone (`m2.md`, §7.3) to M3. | 9, 14 |

**Settled here, no owner needed** (each follows from D1 to D26 or the spike):

- The proxy holds its own strict HTTP/1.1 head parser, and writes each request
  again from what it parsed. It never passes on the guest's raw head.
- One upstream connection for each guest connection. No sharing, no pool.
- A request that is refused after the TLS handshake gets a `403` that names the
  reason, and the connection ends. It tells the guest only what its own policy
  says, like NXDOMAIN (D16). A refusal before that has no HTTP answer.
- Presets are never inherited in silence. In the pool and the template they are a
  ceiling; a machine has only those that it names itself (§7.3).
- The proxy never gives a certificate to the host: a taken-over proxy could give a
  CA without constraints, and then read opaque traffic too. **The host writes the CA's
  certificate**; the proxy gives only the public key and the signature.
- `methods: []` is refused (#27). A trailing `/` of a `pathPrefix` is dropped (#26).
  An intercepted parent rule covers only an intercepted child rule (#31).
- A refused request is a **new event type**, `net.refused`: the published client
  skips types that it does not know, but throws on a new `kind` of `net.denied` (#65).
- `pathPrefix` looks at the path only, never at the query. So a `GET` rule on
  a repository also lets a push ask what is there; the push itself is a `POST`
  and is refused. In presets a pattern may fix the query (task 9).
- Interception does not know what a server does inside. A server that takes the
  method or the host from another field, or gives its own meaning to a path, can do
  more than the rule says. The known fields are refused (below); the rest is a stated limit.

---

## Shared facts

Every task may use this section. The names and numbers are fixed. All of
part 2's shared facts still hold.

**Words.** A rule is *intercepted* when it has `methods` or `pathPrefix`, or
comes from a preset. Else it is *opaque*. A name is intercepted when an
intercepted rule covers it; D29 makes sure that no opaque rule does too, on any port. The
check is made on what the machine has in the end: inherited rules and its presets.
**Interception is on** only when the machine's own `egress` is `allowlist` *and* it has an
intercepted rule. A child with `egress: none` still inherits its parent's rules, but it has no
link to the proxy: no `Add`, no CA, `interception: "none"`.

**What happens to one intercepted connection:**

1. As in part 2: made-up address to name, port, ClientHello with
   `hello::parse`, SNI equals the name. The bytes read so far go to rustls,
   and the server name that rustls reads must be the same name.
2. TLS with the guest: the machine's CA signs a leaf for exactly that name.
   ALPN `http/1.1` only.
3. The first request head: parse, authority, method, path. Nothing has gone
   upstream yet, no lookup either.
4. Resolve, judge, report `Decision { allowed }` with method and path, wait for
   `Recorded`, judge the addresses again (#67), connect.
5. TLS to the server with the same SNI, checked against the roots of D31, ALPN
   `http/1.1`. If the check fails: `502` to the guest and `net.refused` with
   `upstream-tls`.
6. The request goes out, written again. The answer comes back; 1xx answers pass
   through, and only a final one ends the exchange. Then the next request of the
   same connection from step 3, without a new lookup. There is no next one if
   either side said `close`, or if the answer ends with the connection.
7. **Once a final answer's head has gone to the guest, no local answer is possible.** A
   fault after that (a bad chunk, an early end) ends both connections without a clean
   end of the body, so that the guest sees a broken answer. A fault in a request's body
   ends the upstream connection in the middle: the server cannot take it as complete, and
   gets no other request on it.

**Request rules** (task 2 parses, task 3 decides). Refused with the reason in
brackets:

- not HTTP/1.1, a head over 16 KiB, more than 100 fields, a bare CR or LF, a
  folded line, a space before `:`, a NUL, a name that is not a token; both
  `Content-Length` and `Transfer-Encoding`; a repeated `Content-Length`; a
  `Transfer-Encoding` that is not exactly `chunked`; a chunk extension or a
  trailer over 1 KiB (`bad-request`);
- no `Host`, two of them, or one that is not the SNI (case does not count; a dot at
  the end does). On port 443 the port may be left out or be `443`; on another port it must
  be there. An absolute target must be `https` with the same authority (`authority-mismatch`).
  The proxy writes exactly one `Host`: the name, and the port if it is not 443;
- `CONNECT`, or `Upgrade` (`upgrade`). Fields that `Connection` names are taken out, but
  `Host`, `Content-Length` and `Transfer-Encoding` there are a `bad-request`;
- `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-Forwarded-Host`, `X-Forwarded-Server`, `Forwarded` (`override-field`);
- a path with a `.` or `..` segment, a backslash, a `;` or a control character, each
  plain or percent-encoded; a broken `%`; a path that still has a `%` and two hex digits
  after it was decoded once (`bad-path`);
- no rule covers host, port, method and path (`request-not-allowed`).

**What goes out** may be a little longer than what came in, because the proxy adds `Content-Length` and
`Connection`: at most 102 fields and 16 KiB + 256 bytes.

**Encoded slashes.** npm asks for `/@scope%2fname`, so `%2F` cannot be refused.
A server may read it as a slash or not. So a path is judged in **both
readings**, as sent and fully decoded, and both must be covered. `//` is
judged the same way: with and without the empty segments. That makes four readings,
and one and the same rule must cover them all. What goes upstream is the path as sent.

**Refusals.** `net.refused` `{ host, port, method?, path?, complete?, detail?, reason }`.
`method` is cut at 16 bytes and `path` at 256, both escaped; `complete: true` says that the
path is neither cut nor escaped. `detail: "query"` says that some preset of the platform, **selected by
this machine or not**, covers all but the query: then the record cannot say more, because it has no query.

| Refused at | What the guest sees | Reasons |
|---|---|---|
| before TLS | a closed connection | as in part 2, and `stale-name` (below) |
| TLS | a TLS alert or a closed connection, never HTTP | `no-ca`, `no-http1` (a client with `h2` only), `tls-failed` (the guest ended the handshake, or left before its first request, as a client that pins does) |
| request | `403`, then the connection ends | those of "Request rules", and `head-timeout` |
| server | `502`, or a broken answer once it has begun | `upstream-tls`, `bad-response` |

**What a refusal costs is one function in the library, `Reason::cost()`, and the proxy and the host both use it:**
a record and a denial (D19), with these exceptions. The server's faults (`upstream-tls`, `bad-response`) spend a
record only, like `resolve-failed`. Two reasons come from a restart of the proxy, not from the
guest, and must not stop a machine whose opaque traffic works. They spend nothing and are never allowed through:
- **`no-ca`**: the key is lost. At most one event a minute.
- **`stale-name`**: for 10 s after a restart (twice the 5 s that a DNS answer lives), a connection to a
  made-up address that the new process has not given out, or whose SNI is another name than the new
  one behind that address. In those 10 s the proxy reads the ClientHello **before** it judges the
  port, because the address may now stand for a name with other ports. If the SNI is the name that the address
  has now, the usual refusals hold, at full cost. One event at the end of the 10 s. After that all is
  as before: `literal-address`, `port-not-allowed`, `sni-mismatch`.

Both events are for the **machine**, not for a host: `{ reason, count }`, without `host` and `port`, because
many names may be behind one count. The count is "at least": a proxy that ends loses what it had not yet reported.

**The host does not believe a free refusal.** It takes `no-ca` only for a machine that it marked `lost`
itself, and `stale-name` once for each machine that it added with `replay`, at each start of the proxy. For `no-ca` it keeps a small bucket for each machine and
each start of the proxy: two at once, and one more every 50 s, so that a late message does not matter. Any other
one is dropped before every queue and counts as a stray message, and 1000 of those end the proxy.
`net.allowed` gains `method?` and `path?`.

**The CA.** P-256, one for each machine with interception on. Critical name constraints: each
intercepted host permitted once (for `*.x.com`: `.x.com`); excluded are `0.0.0.0/0`, `::/0`, and `.a.test` for
each exact intercepted host `a.test`, but only if no intercepted rule or preset covers any name under it: not
`b.a.test`, not `*.a.test`, and not a wildcard above it such as `*.test` (spike, point 2); path
length 0; dated back 24 h, and valid until the machine's `maxMs` and one more day. The host
chooses all of that. In `Add` it sends rules, presets and dates, from which both sides take the same hosts; the proxy makes the key, signs, and answers
with the public key (65 bytes) and the signature. **Both sides build the same bytes with one small DER
writer in the library.** The host puts the certificate together, checks the signature over
its own bytes, and gives it to the guest agent before the wall check. So the root process parses no
certificate, and a taken-over proxy cannot widen the constraints. The key never leaves the proxy's memory.
After a restart of the proxy, a machine that was there before gets `ca: "lost"`
in its `Add`: no new CA is made, and its intercepted connections are refused with `no-ca` (§8.3).

**In the guest.** The guest agent appends the CA to the image's bundle
(`/etc/ssl/certs/ca-certificates.crt`, or `/etc/pki/tls/certs/ca-bundle.crt`),
writes it alone to `/sandpiper/ca.pem`, and sets on every exec, below the
caller's own `env`: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`,
`CURL_CA_BUNDLE`, `PIP_CERT`, `CARGO_HTTP_CAINFO` (the bundle) and
`NODE_EXTRA_CA_CERTS` (the file with the CA alone).

**Messages** (`control.rs`): `Rule` gains `methods?` and `pathPrefix?` (task 1; the rest is task 6); `Add` gains `presets` (names; the
proxy has the same table, so nothing is expanded), `replay` (true after a restart) and `ca`: `"none"`, `"lost"` or `{ notBefore, notAfter }`;
`Added` gains `ca?: { publicKey, signature }`; `Activate` gets an answer, `Activated` (#66, #76);
`ToHost::Decision` gains `method?`, `path?`, `complete?`, `detail?`, `count?`, and `Kind::Request`. The host cuts
`method` and `path` itself to a fresh short copy before any queue, as it does with `host`.

---

## Limits

Task 11 owns this table: it turns it into one test that computes both totals
from the constants in the code, and it replaces each *estimate* by a
measurement. **A task that adds or changes a limit adds its line here in the
same commit.**

**In the proxy, for each machine, all at their maximum:**

| What | Limit | Costs at the limit | Source |
|---|---|---|---|
| connections, opaque or intercepted | 128 | — | `serve.rs` |
| … kernel buffers and copy buffers | guest 16 / 16 KiB, upstream 128 / 48 KiB given (Linux doubles them); 2 × 16 KiB copy | 58 MiB | measured, part 2 |
| … TLS state, both legs, send buffer 16 KiB each | 1 pair each | 128 × 49 KiB = 6.1 MiB | spike |
| … HTTP heads, as read and as written | request 2 × 16 KiB, answer 2 × 16 KiB, and 256 bytes more for each one that is written; parsed parts point into them | 128 × 64.5 KiB = 8.1 MiB | estimate |
| … the server's certificates, which rustls keeps while the connection lives | 16 KiB for a whole chain; a longer one is `upstream-tls`. No session cache | 128 × 16 KiB = 2 MiB | estimate |
| leaf certificates | 64, the oldest goes | under 1 MiB | estimate |
| made-up names | 4096 | 2.5 MiB | estimate |
| rules and presets | 256 rules, 32 KiB in all; 16 presets | under 0.5 MiB | estimate |
| **sum, bodies and heads** | | **about 78 MiB** of 96 (D27) | |
| **sum, while connecting (#73)** | 2 upstream sockets, both may get bytes; nothing is sent yet, no copy buffers | guest 32 KiB and 2 × 256 KiB received: 68 MiB, **in place of the 58**; TLS with the guest 3 MiB, request heads 4 MiB, the last three lines 4 MiB: **about 79 MiB** | estimate |
| **sum, TLS with the server** | rustls holds up to 64 KiB of the server's certificates before our check of 16 KiB can refuse them | one upstream socket, received 256 KiB, and the guest's 32: 36 MiB; TLS 6, certificates 8, request heads 4, the last three lines 4: about 58 MiB | estimate |

The 58 MiB hold 52 MiB of socket buffers, 4 MiB of copy buffers, and 2 MiB of the rest. A
connection is in one of the three sums at a time. With D27 B: 80 / 128 × 75 + 4 = about 51 MiB.

**In the proxy, for the host, with `--max-machines` N:**

| What | Limit | At N = 16 |
|---|---|---|
| memory (`cgroup.rs`) | 128 MiB + N × 96 MiB | 1664 MiB |
| descriptors (`jail.rs`: 8192 today, #75) | 512 + N × 512; a full machine needs at most 3 × 128 + 2 = 386 | 8704, of which 6176 can be in use |
| messages that wait for the host | 65,536 and 32 MiB, whichever comes first; then the proxy ends. The bytes are what is allocated: the message itself and its strings | in the shared 128 MiB |
| new handshakes, one machine | 20 a second, with a burst of 50; more of them wait. This is a rate: open handshakes are limited only by the 128 connections | a machine can hold 128 after about 4 s |
| new handshakes, all machines | 320 a second, with a burst of 100, given out in turn; more of them wait | 32 % of the one thread, for any N |
| the kernel's memory for all TCP (`tcp_mem`) | not ours; about 6 full machines on an 8 GiB host | known, #74 |

**In the host agent, for each machine:**

| What | Limit | Costs at the limit |
|---|---|---|
| one control message | 64 KiB each. `Add`: 32 KiB of rules, with ports filled in, and names of presets. `Added`: under 1 KiB | — |
| the CA for the guest | certificate of at most 64 KiB, in one guest frame of 1 MiB | — |
| what waits for the proxy, for the event log and for the wall check | the slots set by "fixes before part 3": 22 MiB for 16 machines | for 16 machines about 16 MiB more (estimate): 11 for the text of method and path (272 bytes in each of 2048 + 512 waiting decisions), 3 for the larger message in each slot, 2 for the larger rules of 32 waiting `Add`s. Task 10 computes it from `size_of` |
| event log | 64 MiB, then the machine is stopped (D10) | a record of a network decision is about 1 KiB (estimate). The proxy lets through 1000 records at once and 10 a second, of them 200 denials at once and 1 a second; the host accepts twice that from a faulty proxy. `machine.created` is written once and is larger: up to three lists of 32 KiB beside the policy. A server that always answers badly (`bad-response`) spends records only |

---

## Global constraints

- All of part 2's global constraints hold: lint and test before every commit,
  the VM lock, the image rebuild after a guest change, `sanitize` on all text
  from a guest, plain comments, no agent attribution, names, email addresses or
  home paths.
- **A check must fail when its wall is removed.** The report of each task shows
  it: the wall taken out, the check red, the wall put back. A check that reads
  only the event log does not prove that nothing left the host: it also needs a
  server that saw nothing. A script that deletes stops when `mktemp` fails.
- **New dependencies:** for `sandpiper-proxy` only: `rustls` with one crypto
  provider and without its default features, `tokio-rustls`, `rustls-pki-types`, and for
  the leaves `rcgen` if the DER writer of the CA does not do them too. No HTTP crate. Task 4 states the licences and the full list
  of new crates; more than 30 is a question for the owner. No new dependency
  in the guest agent.
- **The provider** is the one measured, ring, if rustls still supports it when
  task 4 starts; the spike's build warned that its ring provider is deprecated.
  If it is gone, use aws-lc-rs and run the spike's jail, memory and time checks again.
- **Do not touch** `DESIGN.md` or `docs/threats.md` outside task 14.
- **Before each commit:** `git branch --show-current` prints
  `m2/part3-intercept`, or your own task branch.

**Issues.** Read each one before you start the task that takes it.

| Issue | This part |
|---|---|
| #26, #27, #31 | all: task 1 |
| #79 | all: task 1 (D32) |
| #57 | the notes for tasks 6 and 7 of part 2 (a second address is not named in the event): task 7. The others are done, or stay |
| #62 | the first two items come before this part. "No test runs the channel under the filter" and "`--probe` does not see a missing root": task 6. The others stay |
| #66 | the first two items come before this part. The race of `activate`: task 6. The last one stays |
| #67 | the first item (judge again before the connect): task 7. The others stay |
| #85 | stays, but for the size of the writer's queue: task 11 looks at it for a large `--max-machines` |
| #69 | the first item comes before this part. The others stay |
| #73 | all: task 7 |
| #74 | stays open. D27 pays for interception, not for larger buffers. Task 11 measures again and adds the numbers |
| #75 | both limits (creates in progress, descriptors): task 11. The others stay |
| #76 | the first item comes before this part. The second is the same work as #66: task 6 |
| #65 | only the new denials in the client: task 13 |

---

## Tasks

Make the worktree once: `.claude/worktrees/m2-part3`, on the new branch
`m2/part3-intercept`, from `origin/main`.

| Wave | Tasks side by side (at most 3 writers) | Needs |
|---|---|---|
| 1 | 1, 2, 4 | nothing |
| 2 | 3, 5, 6 | 3 needs 1 and 2; 5 needs 4; 6 needs 1 and 4 |
| 3 | 7, 9 | 7 needs 6; 9 needs 1, 3 and 6 |
| 4 | 8 | 2, 3, 4, 6, 7, 9 |
| 5 | 10 | 5, 8, 9 |
| 6 | 11, 12 | 10 |
| 7 | 13, 15 | 13 needs 12; 15 needs 5, 11 and 12 |
| 8 | 16 | 15 |
| 9 | 14 | 13, 16: the docs say only what a check has shown |

Shared files: tasks 2, 3 and 4 each add one line to `lib.rs` and one entry to
`fuzz/Cargo.toml`; 11 and 12 both edit `machines.rs`, each in its own function.
The second one to merge fixes the conflicts.

Tasks in one wave use a branch and worktree of their own, and merge into
`m2/part3-intercept` in task order. The 501 for `methods` and `pathPrefix`
stays until task 10, and task 9 extends it to a selected preset, so no half-built wall can be used before.

### Task 1 — Policy: rules that the proxy can trust

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiper-policy/src/`: `lib.rs`, `parse.rs`, `narrow.rs`; `crates/sandpiper-proxy/src/control.rs` (`Rule` only), and each place that builds a `Rule`
**Depends on:** nothing (D29, D32; #26, #27, #31, #79)

**Do:**
1. `path_prefix`: drop trailing slashes (`/v1/` is `/v1`; `/` stays). Refuse `//`, `\` and `;` in a prefix: the readings of a request must not differ in what a rule can name.
2. `methods: []` is an error: "leave it out for any method, or give at least one".
3. `NetRule::intercepted()`: `methods` or `path_prefix` is there. `covers`: an intercepted parent covers only an intercepted child. An opaque parent covers both.
4. `net.allow` takes 256 entries; the other lists keep 64. The rules of one list take at most 32 KiB, counted as their normalised JSON text with the ports filled in.
5. D29: `pub fn overlap(rules: &[NetRule]) -> Option<(usize, usize)>`: an opaque and an intercepted rule, on any ports, whose hosts share a name (equal, or one under the other's `*.`). Also refused: an opaque host under an exact intercepted one, when another intercepted rule covers a name under that one too (`a.test` and `b.a.test` intercepted, `c.a.test` opaque). `parse` refuses such a layer and names both rules. `resolve` checks the result again, with what was inherited.
6. `pub fn path_under(path, prefix) -> bool`, by whole segments (D9), public, so that the proxy uses the same rule and not a copy.
7. `control::Rule` gains `methods?` and `pathPrefix?`, left out when not set. Nothing fills them yet. Tasks 3 and 6 both build on this type.
8. Tests first: each point with one case that passes and one that fails; a parent `pathPrefix: "/"` refuses a child with the same host and no fields, by a test of its own; the randomized test of `narrow.rs` gains "if a child is accepted, then nothing is allowed by the child and not by the parent", with an independent small matcher in the test, whose cases are requests (host, port, method, path) **and opaque connections** (host, port); 256 rules pass and 257 fail; 32 KiB and one byte more.

**Check:** `cargo test --workspace --exclude sandpiper-vmm` → all pass. Take the new line out of `covers`: the `pathPrefix: "/"` test and the randomized test fail.
**Commit:** `sandpiper-policy: intercepted rules, and 256 of them (§7.1)`

### Task 2 — HTTP/1.1 heads and bodies

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/`: `src/http.rs` (new), `src/lib.rs`, `fuzz/fuzz_targets/http_request.rs`, `fuzz/fuzz_targets/http_response.rs` (new), `fuzz/Cargo.toml`
**Depends on:** nothing (D8)

**Do:**
1. Pure code, no I/O. `HeadEnd` finds the end of a head **step by step**: it looks at each byte once, however small the pieces are, and says `TooLong` at 16 KiB. Only a complete head is parsed, once: `parse_request(head)`, `parse_response(head, method)`. The bytes after a head are given back untouched: they are the body, or the next request.
2. `Request { method, target, fields, body: Body }`; `Body` is `None`, `Length(u64)`, `Chunked`, and for a response also `UntilClose`. A response to `HEAD`, and a 1xx, 204 or 304, has no body, whatever its fields say. `101` is bad.
3. `write_request` and `write_response` write a head from the parsed parts: method, target in origin form, one `Host`, the fields in their order without `Connection`, the fields that it names, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer` and `Upgrade`. A message with a body gets exactly one framing field. One without a body: a request of `POST`, `PUT` or `PATCH` gets `Content-Length: 0`; a 1xx and a 204 get none; an answer to `HEAD` and a 304 keep the length that the server gave. Both take `close: bool`; when it is true they write `Connection: close`. The caller sets it on both legs when either side said `close`. A response that is `UntilClose` gets no framing field and always `Connection: close`, and its end is a clean end of TLS and of the connection.
4. `Chunks`: a small state machine that reads chunked bytes and gives the ranges of data. Strict: hex size of at most 16 digits, no extension, CRLF only, trailers dropped, at most 1 KiB of them. The writer frames the data again. The last chunk is written only when the last one was read.
5. Tests first: a table of request smuggling cases (both framing fields; two `Content-Length`; `chunked` with another coding, in odd case, in two fields; `\n` alone; a space before `:`; a folded line; a NUL; an absolute target; `HTTP/1.0`; `PRI * HTTP/2.0`; `Connection: content-length`); a good head cut at every length is not complete, and the same head in pieces of one byte costs one look at each byte (count them); 16 KiB and one byte more; 100 and 101 fields; an empty `POST` with exactly 100 fields, and one with a head of exactly 16 KiB, each written with `close`, and read again; two requests in one buffer; `HEAD` with a length of 5; `100`, then `200`; `204` with a length.
6. Fuzz targets: no panic; the split into pieces never changes the result; what `write` gives, parsed again, equals `outgoing(head, close)`, a small function in the test that says what must go out: method, target in origin form, one `Host`, the fields that stay, the body kind (an empty `POST` has become `Length(0)`; `UntilClose` stays so), and the given `close` (always true for `UntilClose`), read with the larger bounds of "What goes out"; no CR, LF or NUL in any part. Whether a connection goes on after a message is a test of its own.

**Check:** `cargo test -p sandpiper-proxy http` → all pass. On the dev VM each fuzz target for 600 s → no crash.
**Commit:** `sandpiper-proxy: strict HTTP/1.1 heads, with fuzz targets (§7.3)`

### Task 3 — Is this request allowed?

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/src/`: `rules.rs`, `route.rs` (new), `lib.rs`; `fuzz/fuzz_targets/request_path.rs`, `fuzz/Cargo.toml`; `crates/sandpiper-policy/src/preset.rs` (new, the type only)
**Depends on:** 1, 2 (D9, D28)

**Do:**
1. `route::readings(target) -> Result<Readings, Reason>`: splits off the query, refuses what "Request rules" call `bad-path`, and gives the four readings: as sent and decoded once, each with and without its empty segments.
2. `Rules::mode(name, port) -> Opaque | Intercepted | None`.
3. `Rules::request(name, port, &Request) -> Result<(), Refusal>`: authority, then method, then path. One and the same rule must cover method and **every** reading. A refusal carries `complete` and `detail`; for `detail` it looks at every preset of the platform for that host, not only at the selected ones. Until task 9 that table is empty.
4. A `Pattern` (presets only, D28): host, methods, segments that are text or `*` (exactly one segment, not empty), an optional open end, and an optional exact query. All readings must match a pattern, too. So `/a%2fb` is refused where a pattern without an open end has one `*`. The type lives in `sandpiper-policy`, beside the presets of task 9.
5. Tests first: a table with at least 40 rows of rule, request and answer, among them `/v1/messages`, `/v1/messagesX`, `/v1/messages/`, `/v1//messages`, `/v1/%6dessages`, `/v1/x/../messages`, `/v1/x/%2e%2e/admin`, `/v1%2fadmin`, `/v1/%252e%252e/x`, `/v1/%25252e%25252e/admin`, `/v1/..;x/admin`, `/v1/x%3b/y`, `/v1/messages?x=/../`, `/@scope%2fname` under `/`; `HEAD` where only `GET` is allowed (refused); the authority with the port, without, in upper case (allowed), with a dot at the end (refused), each on 443 and on 8443; each `override-field`.
6. A test against an *origin*, not a copy of our matcher: a small path resolver as servers have it (decodes up to three times, drops `;` and what follows in a segment, joins `//`, resolves dots), written in the test. For 100,000 seeded paths and rules: if we allow a path under `/v1`, every result of that resolver is under `/v1`. The fuzz target asserts the same.

**Check:** `cargo test -p sandpiper-proxy` → all pass; `cargo +nightly fuzz run request_path -- -max_total_time=600` on the dev VM → no crash. Two walls, each taken out alone. Judge only the reading as sent: the rows for a pattern with one `*` and `/a%2fb` fail (the prefix rows need not). Take out the refusal of dot segments and `;`: the seeded test fails.
**Commit:** `sandpiper-proxy: match method and path in every reading (§7.3)`

### Task 4 — The machine's CA

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/`: `src/der.rs`, `src/ca.rs` (new), `src/lib.rs`, `Cargo.toml`; `Cargo.lock`
**Depends on:** nothing (§8.3)

**Do:**
1. Add the dependencies of "Global constraints". In the report: each new crate with its licence, the count, and the build time before and after.
2. `der.rs`, in the library, no dependency and no parser: `ca_body(serial, scope, not_before, not_after, public_key) -> Vec<u8>` (the part that is signed) and `ca_certificate(body, signature) -> Vec<u8>`, with the extensions as in "The CA". The serial comes from the machine's ID. Hosts are taken once each, in order, so both sides get the same bytes; `*.x.com` gives `.x.com`. `scope(intercepted_hosts) -> Scope` gives the permitted and the excluded names from a plain list of hosts (`a.test`, `*.x.com`). This task knows no rules and no presets: task 6 makes that list from the rules, and task 9 adds the presets.
3. `MachineCa::new(…)` makes the key and the signature. The key has no `Debug`, no `Clone` and no way out of the type. `leaf(&self, name) -> Arc<CertifiedKey>`: only for a name that a host of the CA covers by *our* rule (`host_under`), else an error: X.509 would allow more (spike, point 2), we do not. One leaf key for each machine; the certificate as the spike says (point 4). Keeps 64 leaves; the one that was not used for the longest time goes.
4. `server_config(&self, name)`: TLS 1.2 and 1.3, ALPN `http/1.1` only, no client certificates, no tickets, no session storage (`NoServerSessionStorage`: rustls keeps 256 sessions otherwise), no early data, send buffer 16 KiB.
5. Tests first: rustls' own client accepts an exact host and a name under `*.`; it refuses, with leaves that the test signs with the same key past `leaf`, another name, a sibling (`notexample.test`), an IPv4 and an IPv6 address, and an expired one. `leaf` refuses `x.a.test` for the rule `a.test`, and `x.com` for `*.x.com`. The 65th leaf. A signature over a body with one host more, or without the excluded addresses, does not verify over the host's own body. The certificate for the longest 32 KiB of rules stays under 64 KiB. OpenSSL reads the certificate, and says what `der.rs` meant.

**Check:** `cargo test -p sandpiper-proxy ca` → all pass. Take the excluded addresses out: the IP test fails. On the dev VM, `openssl x509 -text` shows critical constraints with both parts, and the clients of the spike's table give the same table for the spike's own constraints (a test CA that permits `a.test` and `example.test` and excludes nothing; only for the row "the CA also excludes" it excludes `0.0.0.0/0` and `::/0`). Then CAs as `scope` makes them. For the rule `*.example.test`: `x.example.test` is accepted, `example.test` is refused; and for a CA of the exact host `a.test` alone: `a.test` is accepted; `c.a.test`, and a leaf for `*.a.test` asked as `c.a.test`, are refused. With `a.test` and `b.a.test`: both are accepted. With `*.example.test` and `api.example.test`: `api.example.test` and `v2.api.example.test` are accepted, because the wildcard covers names of any depth.
**Commit:** `sandpiper-proxy: a name-constrained CA for each machine (§8.3)`

### Task 5 — Guest: install the CA

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiper-proto/src/lib.rs`, `crates/sandpiper-guest/src/`: `linux.rs`, `ca.rs` (new); `crates/sandpiper-vmm/src/`: `relay.rs`, `main.rs`; `crates/sandpiperd/src/machines.rs` (the exchange only, not yet called); `scripts/m1-image.sh`
**Depends on:** 4 (§4.4)

**Do:**
1. Protocol version 3: a request `InstallCa { pem }`, at most 96 KiB, answered with `CaInstalled` or an error, within 10 s. The guest takes it once, and only before the first exec, the wall probe and `/sandpiper/boot`; else an error. Today the relay in the VMM passes on only an exec, its input and its output (`crates/sandpiper-vmm/src/relay.rs`), so it gets this exchange too: one request, one answer, nothing else. The host takes the VMM as hostile here as well: an answer that nobody asked for, or output during the exchange, fails the create.
2. `ca.rs`, as in "In the guest". The PEM must be exactly one certificate block. The bundle: the first of the two paths that exists; symlinks are resolved inside the guest's root; at most 4 MiB; written to a new file in the same directory, then renamed, with the same mode. No bundle in the image: make the first one with the CA alone. If any step fails, the request fails, and so does the create.
3. The variables on each exec, below the caller's `env`: a caller's own value wins. None is set on a machine without a CA.
4. The wall probe and `sandpiper-vmm run` work as before without a CA. `sandpiper-vmm run --ca FILE` installs one, for tests. `TEMPLATE=tools scripts/m1-image.sh` builds a test image with the `openssl` command, git, curl, node, npm, cargo, Python, requests and pip.
5. Tests: the version; a second request; one after an exec; two certificates in the PEM; a bundle that is a symlink (Alpine's `/etc/ssl/cert.pem` points at it); a bundle without a newline at its end; the order of the variables; through the real relay: the good exchange, an answer before the question, two answers, output in between, no answer.

**Check:** `cargo test -p sandpiper-proto -p sandpiper-guest` on Linux and the musl clippy → pass. On the dev VM, with the new image: a machine from the `tools` image, started with `sandpiper-vmm run --ca`, verifies a certificate of that CA with `openssl`, `git`, `curl`, `node` and Python, against a server in the guest itself.
**Commit:** `guest: install the machine's CA before any workload (§4.4)`

### Task 6 — Messages and jail for interception

**Writer:** Opus
**Files:** `crates/sandpiper-proxy/src/`: `control.rs`, `main.rs`, `jail.rs`, `ca.rs` (`hosts` only), `serve.rs` (`Add` and `Activate` only); `crates/sandpiper-proxy/tests/jailed.rs`; `crates/sandpiperd/src/proxy.rs`, `machines.rs` (the wait, and what must change to compile), `walls.rs` (its test message)
**Depends on:** 1, 4 (D31; #62, #66, #76)

**Do:**
1. The messages of "Shared facts", but for `Rule` (task 1). `ca::hosts(rules, presets)` in the library gives the list for `scope`, and the host and the proxy both call it; until task 9 a preset in an `Add` is refused, so the list comes from the rules. Until task 10 no machine can have interception, so the host takes a `Kind::Request` as a message that it cannot read, and ends the proxy. The host takes `Added.ca` as hostile: exact lengths, and a signature that verifies over the host's own bytes (`p256` or the provider of task 4, no certificate parser), else the add fails.
2. `Activated`: a create waits for it for as long as for `Added`, and only then is the machine `running`. A proxy that ends in between fails the create.
3. The proxy opens the file of roots, given by `--upstream-ca`, as its first act as root, reads at most 4 MiB, and parses it **after** the jail is closed. Fewer than one usable authority: it does not start, and says why. Entries that do not parse are counted in one log line.
4. Everything that the provider does once (self-test, random source) happens before the syscall filter. The filter gets no new syscall; if one is needed, that is a question for the coordinator.
5. `--probe` tries `/etc/passwd` after the root was swapped and before the filter, and says `open` if that works (#62).
6. A root test in `jailed.rs`: the real binary in its real jail takes a machine with an intercepted rule and gives a CA that the host's check accepts. So a syscall missing from the filter shows. (Task 8 adds a handshake to it.)

**Check:** `cargo test -p sandpiper-proxy -p sandpiperd` on Linux and the `root_*` tests → pass. Take `recvmsg` out of the filter's list: the root test fails. Take `empty_root()` out: `--probe` says `open`.
**Commit:** `sandpiper-proxy: rules, CA and roots over the control channel`

### Task 7 — Upstream: fast connect, checked TLS

**Writer:** Opus
**Files:** `crates/sandpiper-proxy/src/upstream.rs`, `serve.rs` (the call only)
**Depends on:** 6 (#57, #67, #73)

**Do:**
1. `connect`: start the next address 300 ms after the one before, or at once when that one fails. At most 2 tries are open at a time, and each ends after 5 s, so a third address gets its turn; the first that connects stays, the other is closed. All within today's 10 s.
2. Each address is judged with the **live** deny list right before its connect. A denied one is skipped; if none is left: `address-denied`.
3. `Decision.address` stays the first judged address (§7.3 says so). A log line names the address that answered when it is another one.
4. `tls(stream, name, &roots) -> Result<TlsStream, Failed>`: SNI is the name, ALPN `http/1.1`, TLS 1.2 or later, 10 s in all, send buffer 16 KiB. No option anywhere turns the check off; the tests give their own roots. The verifier is rustls' own, with one check before it: the whole chain is at most 16 KiB. No session cache.
5. Tests first: a silent first address costs under 1 s; two silent ones and a good third one connect in under 6 s; a deny list that comes between the decision and the connect stops it (#67); at most 2 sockets open at a time; a server with another name, an expired certificate, an unknown issuer and a self-signed one are each refused; a chain of 16 KiB passes, and one of 17 KiB and one of 60 KiB are refused; a server that says nothing ends after 10 s.

**Check:** `cargo test -p sandpiper-proxy upstream` on Linux → all pass. Take out the second judging: its test fails.
**Commit:** `sandpiper-proxy: try the next address early, and verify upstream TLS`

### Task 8 — Serve intercepted connections

**Writer:** Opus
**Files:** `crates/sandpiper-proxy/src/`: `intercept.rs` (new), `serve.rs`, `limits.rs`, `main.rs`
**Depends on:** 2, 3, 4, 6, 7 (D30)

**Do:**
1. The seven steps of "What happens to one intercepted connection". `serve.rs` keeps the opaque path as it is; `check` splits after the SNI.
2. Times: the TLS handshake with the guest and the first head share `HELLO_TIME` (10 s); a later head may wait for `IDLE_TIME`, but once its first byte is there it has 10 s (`head-timeout`). An answer has 5 min from the end of the request to its final head, however many 1xx come in between: a model API may think.
3. Request and answer bodies stream at the same time, through 16 KiB buffers. A *final* answer may come before the request's body has ended; then the connection ends after it. `Expect: 100-continue` and 1xx answers pass through, and the upload goes on.
4. A new handshake waits for a token of its machine's bucket and one of the host's (see "Limits"), given out in turn. It waits with its connection counted, so it holds only its own machine up.
5. A refused request: the event, then `403` with one line of text and `connection: close`; the rest of the body is not read. The table "Refusals" says what the guest sees at each stage.
6. The end of a connection, the counting of its last bytes, the idle limit and a machine's `Remove` work as for an opaque one (`Relayed`). Every task of a connection ends with its machine.
7. No log line and no event holds a query, a field value or a body. The path is cut and escaped.
8. Tests first, with a real TLS client and server in the test: `GET` allowed and `POST` refused on the same connection, and the server saw only the `GET`; another `Host` behind an allowed SNI; two requests in one packet, the second one refused; a body over 1 MiB each way, with a length and chunked; an answer until close; `HEAD`; `304`; a client that does not trust the CA (`tls-failed`, one record, one denial); `no-ca`: 1000 tries give one event with a count, spend nothing, make no key, and opaque traffic goes on; after `Add` with `replay`: a connection to an address that an old process gave for a name under `*.`, and one whose address now stands for another name (once with the same port, once with a port that the new name does not have), are all refused as `stale-name` and spend nothing, after 10 s they cost a denial again, a wrong port for the *right* name costs one at once, and a new lookup works at once; the server's answer breaks in its body (the client sees an incomplete one); a chunked upload that turns bad in the middle (the server never sees its last chunk, nor another request); `100`, then `200`; `close` from the server with a request already waiting; a server with a wrong certificate gets no byte of the request; a head in pieces of one byte, from the guest and from the server; nothing goes to the resolver before a request passed; another machine is served while one sends slow heads and one makes handshakes without an end. The root test of task 6 gains a real handshake through a real redirect.

**Check:** `cargo test -p sandpiper-proxy` on Linux and the `root_*` tests → all pass. In the report, for each wall (authority, method, path, upstream check, `no-ca`): taken out, the test that fails.
**Commit:** `sandpiper-proxy: intercept TLS and check each request (§7.3)`

### Task 9 — Presets

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiper-policy/src/`: `preset.rs`, `lib.rs`, `narrow.rs`, `parse.rs`; `crates/sandpiper-proxy/src/`: `rules.rs`, `ca.rs` (`hosts` only); `crates/sandpiperd/src/`: `api.rs`, `policy.rs` (both list every field of `net`)
**Depends on:** 1, 3, 6 (D28, D33)

**Do:**
1. `net.presets?: string[]`, at most 16 known names, no repeats. In the pool and the template it is a ceiling. **Left out in a machine means none**, unlike every other field, because §7.3 wants a machine to name its presets. An old pool file without the field has none. On an exec the field is a 400, also when it is empty (D3). The check of the pool against the host's own ceiling lets presets through, as it does `net.allow`. A create whose machine selects a preset is a 501 until task 10, like `methods`.
2. The table, one constant. Each entry has a name, a one-line text, and patterns. Check each host, method and path against the service's own documentation and one real run when you write it, and put the date beside it:
   - `npm`: `registry.npmjs.org`, `GET` and `HEAD`, any path (an open end after `/`, so `%2f` in scoped names is fine). `npm publish` is a `PUT`; `npm audit` a `POST`: both refused.
   - `pypi`: `pypi.org` `GET /simple/…` and `/pypi/*/json`; `files.pythonhosted.org` `GET /packages/…`.
   - `crates`: `index.crates.io` and `static.crates.io`, `GET`.
   - `github`, `gitlab`: `GET /*/*/info/refs` with exactly the query `service=git-upload-pack`; `POST /*/*/git-upload-pack`. GitLab has deeper groups: one more pattern for each depth up to 5. No API, no release files, no LFS, no raw files: these are storage.
   - `anthropic`: `api.anthropic.com` `POST /v1/messages`, `/v1/messages/count_tokens`, `GET /v1/models…`. `openai`: `api.openai.com` `POST /v1/responses`, `/v1/chat/completions`, `/v1/embeddings`, `GET /v1/models…`. No file or batch endpoint: these are storage.
3. Narrowing: a child's preset is accepted when the parent names it too, or when the parent's `allow` covers, for each pattern, the plain rule around it (host, port, methods, the path up to the first `*`).
4. A child's `allow` rule is never covered by a parent's preset: the pattern is narrower than any prefix. The error says so.
5. D29 counts a preset's hosts as intercepted. `Rules` in the proxy takes the names of `Add.presets`; a name that it does not know refuses the `Add`. `ca::hosts` gives a preset's hosts, too: a test makes the CA of a machine with only the `npm` preset on both sides, and the host's check accepts it. The test also compares the scope with names that it writes out itself: permitted `registry.npmjs.org`, excluded `.registry.npmjs.org` and the addresses.
6. Tests: narrowing both ways; an unknown name lists the known ones; a machine that leaves the field out has none, though pool and template name some; a pool with presets only; a preset beside an inherited opaque rule for its host (D29: refused); no preset allows a `PUT` or a `DELETE`; on `github` and `gitlab` no `POST` whose last segment is `git-receive-pack` and no query with that service, while a repository of that name can be cloned; each pattern has one real request that passes and one near it that does not.

**Check:** `cargo test --workspace --exclude sandpiper-vmm` → all pass.
**Commit:** `sandpiper-policy: reviewed presets for registries, source hosts and model APIs (§7.3)`

### Task 10 — Host: create machines with interception

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiperd/src/`: `machines.rs`, `proxy.rs`, `policy.rs`, `main.rs`, `guest` calls where they are today
**Depends on:** 5, 8, 9

**Do:**
1. Take the 501 away, for rules and presets. Rules go to the proxy as `Rule`s, presets by name ("Messages").
2. Create: namespace, `Add` with the dates of a CA if interception is on ("Shared facts": `egress` counts, not only the rules), boot, check of the signature, `InstallCa`, wall check, `Activate`, `Activated`, `running`. Any failure destroys the machine and gives today's kind of error. `expires` is the machine's `maxMs` and one day.
3. After a restart of the proxy each machine is added with `replay`, and one with a CA with `ca: "lost"`. `GET /v1/machines/:id` shows `"interception": "none" | "on" | "lost"`, and the log gets one `net.degraded` event with the reason.
4. `net.refused`, and the new fields of `net.allowed`. The host's own doubled budget uses `Reason::cost()`: a certificate fault of a server, 500 times within the record budget, stops no machine. The free ones pass only under the host's own rule in "Refusals", checked **before** the recorder's queue. The 64 MiB of the log hold for them, too.
5. The flag `--upstream-ca FILE` and its default. A missing file stops the start only when the pool allows egress.
6. `machine.created` also holds the net rules and presets of each layer (`netLayers`: pool, template, machine), for task 12.
7. The host cuts `method` and `path` to fresh short copies before the queues of the recorder and the wall check, and computes the memory of all queues again in `proxy.rs`, from `size_of` of the real messages, their longest strings, and 2 × N waiting `Add`s with the largest rules. The number goes into "Limits".
8. Tests with the fake proxy of `proxy.rs`: the order of the steps; each step that fails; `ca: "lost"` after a restart, never new dates; a proxy that gives no CA, a wrong signature, or a 60 KiB path; a proxy that sends `no-ca` 1000 times for a lost machine, for one whose CA is fine, and `stale-name` twice (at most two events for the lost one, one `stale-name`, nothing for the fine one, no machine stops, the proxy ends); one `stale-name` from each of two replayed machines (both kept), a second one from the first and one from a new machine (both dropped); two honest `no-ca` that arrive together, and one from the next proxy right after a second restart (all are kept); a child with `egress: none` under a template with intercepted rules (no `Add`, no `InstallCa`, `interception: "none"`); a machine with opaque rules gets none and no `InstallCa`.

**Check:** `cargo test -p sandpiperd` on Linux → all pass. On the dev VM, under the lock: a machine with `{ "host": "example.com", "methods": ["GET"] }`: `curl https://example.com/` gives 200, `curl -X POST` gives 403.
**Commit:** `sandpiperd: machines with intercepted rules (§7.3, §8.3)`

### Task 11 — All limits against each other

**Writer:** Opus
**Files:** `crates/sandpiperd/src/cgroup.rs`, `machines.rs` (`alloc_slot`); `crates/sandpiper-proxy/src/`: `jail.rs`, `limits.rs`, `main.rs`; a load script under `scripts/`; the table "Limits" of this plan
**Depends on:** 10 (D27; #74, #75)

**Do:**
1. Put the numbers of the table that live in the proxy into `limits.rs`, public, and let the code use them. `fn per_machine() -> Sum` adds them up. A test in `sandpiperd` compares: sum ≤ `PROXY_MEM_PER_MACHINE`; descriptors for N machines ≤ the limit; the largest accepted `Add` with all presets, as real JSON, ≤ 64 KiB, and the largest `Added`; the largest certificate ≤ what the guest takes; for N of 1, 16, 31, 64 and 256.
2. `PROXY_MEM_PER_MACHINE` is 96 MiB. The descriptor limit follows `--max-machines` (`--max-machines` is given to the proxy; the hard limit of the host is checked at the start, with a clear error). The proxy's outbox counts bytes, too. The host's queue for the proxy takes no memory at the start for machines that do not exist (#85).
3. `alloc_slot` counts creates in progress against `--max-machines`; slots in quarantine keep their factor of 2 (#75).
4. Measure with the **real proxy in its real cgroup**, a hostile guest and a hostile server, each phase alone, with as many connections as `MAX_CONNECTIONS` says:
   (a) handshakes with the guest, held open (the bucket lets all of them in after about 4 s);
   (b) two addresses that both stay *pending* (no answer to the SYN), held; then both answer at one signal and send at once. The state with two connected sockets lasts only for a moment, so it cannot be held: report the peak that was reached and that the loser's memory is gone afterwards. For the 79 MiB, a `wall-tests` build may pause right before the loser is closed; report that number separately, as the upper limit, not as what the normal build does;
   (c) handshakes with the server, held after a chain of 60 KiB, before our check can refuse it;
   (d) full heads in both directions, after a chain of 16 KiB;
   (e) blocked bodies both ways, after a chain of 16 KiB, with unread bytes on both sides;
   (f) half opaque; (g) ended connections with unsent bytes.
   Then the worst phase with 16 machines at once.
   `ss` shows sockets and their queues, but not what the proxy has read. So a build with the `wall-tests` feature logs how many connections are in each phase (never in a normal build), and the test's own client and server hold each step that can be held until all have reached it. Except for (b), a run that did not get there proves nothing. Take the numbers of the normal build, too, and compare.
   The 16 machines need a host whose `tcp_mem` does not stop them first (about 6 did on 8 GiB): raise it for the run, put it back, and say so. Report the peak for each machine and for the host, and `oom_kill`. Then end one of the 16, and show that a new machine can be made and connects. Every *estimate* in the table becomes a measured number.
5. If a machine passes 90 % of its share, or the 16 pass 90 % of the limit: stop, and tell the coordinator before anything else.
6. Time: how long a well-behaved machine's `GET` takes while one other machine does all it can (handshakes, slow heads, all its connections), and while 15 do (with it, that is the default of 16); from the first second, when all buckets are full. Under 2 s, 95 of 100 times.

**Check:** `cargo test -p sandpiperd limits` → passes; set `MAX_CONNECTIONS` to 200: it fails. The load script on the dev VM, under the lock → the numbers of step 4, `oom_kill 0`.
**Commit:** `sandpiperd: one check of all proxy limits, and memory for interception`

### Task 12 — Blocked view

**Writer:** Sonnet high
**Files:** `crates/sandpiperd/src/`: `api.rs`, `blocked.rs` (new), `machines.rs`; `crates/sandpiper/` (`Cargo.toml`, `src/main.rs`; today only a name)
**Depends on:** 10 (§7.3)

**Do:**
1. `GET /v1/machines/:id/net/blocked`: from the machine's `net.denied` and `net.refused` events, also after its end while the log is kept. SQLite does the grouping (kind, host, port, method, path, reason, `complete`, `detail`), up to the last event at the time of the call, on a read-only connection of its own: counts are exact, also for a name that comes late and often. The budgets of D19 and the 64 MiB of the log bound the work. Gives `count`, `first`, `last` and `layer`; the 200 largest groups, equal counts in order of `first`, with `more: true` when some are left out.
2. `layer` is the highest layer whose rules do not cover the refusal, worked out from `netLayers`. For a DNS name it asks each layer's hosts, on any port; a name that the proxy's own check of host names refuses (`host.rs`) has no layer, because no layer refused it. It is `null` when that is not certain: a *request* whose path is not `complete`, a `detail`, a reason that is not about rules, or a creation event that is gone. A wrong layer is worse than none.
3. `suggest`: for `name-not-allowed`, `{ "host", "port"? }`; for `request-not-allowed` without a `detail` and with a complete path that a rule can hold (`parse` accepts it), the rule with that method and path, and the note that it also allows what is under that path; else none. Each suggestion is tried out as text: put it into the machine's layer, `parse` the whole layer (a DNS name like `_x.example.com` or a method outside the seven of `NetRule` gives no suggestion), and resolve against the template and the pool with the real code. Layers that do not cover it are listed: `"notAllowedBy": ["template", "pool"]`. If it would break D29, there is no suggestion. A suggestion never has a `*`.
4. The binary `sandpiper` with one command, `sandpiper net blocked <machine>`, that reads `SANDPIPER_URL` and `SANDPIPER_TOKEN` and prints a table. A small HTTP client on `std` is enough: the host agent speaks plain HTTP on loopback. An `https` URL gives a clear error. The token never goes into an error text or an argument.
5. The host and path are escaped in the API already. The command has its own escape for a table cell: every control character, tab and newline too (`sanitize` lets those two pass), and U+2028 and U+2029.
6. `no-ca` and `stale-name` are not in the groups. They come in a list of their own, `restarts`: reason, the sum of the counts, `first` and `last` (times of the events, not of the tries).
7. Tests: each layer as the one that denies, for a DNS name and for a request; a DNS name (`_x.example.com`: no layer, no suggestion) and a method that no rule can hold; two `no-ca` events with counts 3 and 5 give 8; a pool and a template with the `github` preset and a plain rule, and a machine with the plain rule only: a refused discovery has no layer, with either query; a complete path and a longer one that was cut to the same text are two groups; a suggestion that the pool covers and the template does not; one that would overlap an opaque rule; the command's real output for a host name with escape characters, a tab and a newline; 5000 different names and then one name 300 times (it comes first, with the right `first` and `last`); two refusals that differ only in the query; a path over 256 bytes (no suggestion, no layer); a machine that is gone.

**Check:** `cargo test -p sandpiperd blocked && cargo test -p sandpiper` → all pass. On the dev VM a machine with three kinds of denial shows three groups.
**Commit:** `sandpiperd: list what a machine was refused, and the rule that would allow it (§7.3)`

### Task 13 — TS client

**Writer:** Sonnet high
**Files:** `clients/ts/src/index.ts`, `types.ts`, `test/client.test.mjs`, `README.md`, `scripts/integration.mjs`
**Depends on:** 12 (#65)

**Do:** types and checks for `net.refused`, `net.degraded`, the new fields of `net.allowed` and `machine.created`, `net.presets`, `interception` on `MachineInfo`, and `machine.blocked()`. Every new field may be missing, so that the client still works with an older host. `kind` and `reason` are typed as open strings with the known values listed.

**Check:** in `clients/ts`: `npm test` → all pass, with a bad row for every checked field; the events of a part 2 host still parse. From the Mac against a host agent in the VM: `npm run test:integration` → all pass.
**Commit:** `client: intercepted rules, presets and the blocked view`

### Task 14 — Docs, design and threat rows

**Writer:** Sonnet high
**Files:** `DESIGN.md`, `docs/threats.md`, `docs/host-setup.md`, `crates/sandpiperd/src/main.rs` (usage)
**Depends on:** 13, 16

**Do:**
1. `DESIGN.md`: §4.4, the real list of variables and the appended bundle; §7, `presets` in the interface and the 256 rules; §7.1, the rows for presets, intercepted rules and D29; §7.3, no more "until M2 part 3", the request rules and the four readings, D30, D31; §8.3, the excluded IP addresses, what a leaked key can sign (spike, point 2), the excluded names under an exact host, and that the host writes the certificate; §9 or §7.3, D30 as a change of D10; §13 and §14 question 3 where they are now settled.
2. `docs/threats.md`: domain fronting (on intercepted rules **Blocked** by host name, with the stated limit on what a server does inside; on opaque ones **Narrowed**), a stolen CA key, a taken-over proxy (it now holds CA keys and sees plain text), a server with a wrong certificate, request smuggling, exhausting the proxy (the new numbers). Each row names its check of task 16. A row that no check can show (a taken-over proxy, a stolen key) says "by design, not tested" for the part that is not.
3. `docs/host-setup.md`: a rule with `methods`, a preset, `--upstream-ca`, the memory ceiling for some values of `--max-machines`, what a pinned client sees, what a restart of the proxy does to machines, keys in machines before M3 (D33), `sandpiper net blocked`.
4. The items of #72 that touch a sentence you change.

**Check:** `grep -rn 'part 3' DESIGN.md docs/host-setup.md docs/threats.md` shows no sentence about something that is now there. Each flag of `main.rs` is in the guide.
**Commit:** `docs: interception, presets and the blocked view`

### Task 15 — `scripts/m2-net-smoke.sh`: interception

**Writer:** Opus
**Files:** `scripts/m2-net-smoke.sh`, `scripts/m2-stub-https.py` (new)
**Depends on:** 5, 11, 12 (part 3 row of `m2.md`)

**Do:**
1. `m2-stub-https.py`: **the controlled server**, in a network namespace of its own behind a `veth`, with one address from `192.31.196.0/24` (public by the IANA list, used by no real service that we need) and a host route to it; the stub resolver names it. So the address rules and the firewall of the proxy's uid stay as they are, and the address is not one of the host's own. Its certificate comes from the script's own authority, given with the host's bundle by `--upstream-ca`. It writes each request head, and whether its body was complete, to a file: **the proof that a refused request did not arrive.** It also serves a throwaway git repository with push allowed, and an npm registry that takes a publish, so that a refusal can only come from the proxy. It has certificates for `github.com` and `registry.npmjs.org`, too. The host agent runs twice: once with the real public services, for reading only, and once with the stub resolver's `--answer` for those two names pointing at the controlled server.
2. Checks, each with the event and, for a refusal, the server that saw nothing:
   - an exact rule and a `*.` rule: `GET` passes, `POST` is refused, a path outside is refused; `/v1/../admin`, `/v1/%2e%2e/admin`, `/v1%2f..%2fadmin` are refused;
   - another `Host` behind an allowed SNI; `CONNECT`; `Upgrade: websocket`;
   - a client that pins the server's real key says itself that the pin does not match (curl: exit 90), and the server got no request;
   - a server with a wrong certificate: the guest gets 502, the server got no request;
   - curl, git, node `fetch`, npm, cargo and Python each work through an intercepted rule and through an opaque one **on the same machine**;
   - real services: with the `gitlab` preset `git clone` of a small public repository works; `npm`: `npm install` of a scoped package with an empty cache; `pypi`: `pip download`; `crates`: `cargo fetch` of one small crate;
   - **the shipped `github` and `npm` presets themselves, with no plain rule, on the controlled server:** clone and install work; `git push` and `npm publish` are refused, and the server saw no request with `git-receive-pack`, neither the question with that `service` nor the `POST`, and no `PUT`. The control: the same push and publish from a machine with a plain rule for all methods on that host arrive and succeed;
   - after `kill -9` of the proxy: opaque traffic works again; intercepted traffic fails in TLS, 300 tries in a row do not stop the machine, the log has `no-ca` with a count, the machine says `lost`, its CA file is the old one; a loop over a name under `*.` that runs through the restart does not stop its machine; a new machine's works;
   - `sandpiper net blocked` lists the refusals with layer and rule, and prints no raw escape character;
   - two machines with the **same** rule have different CAs, and one refuses a leaf of the other's for that same name.
3. For each wall a *control*: the same request, allowed by its rule, reaches the server. A wall-test build without the authority check, the method check and the `no-ca` refusal makes exactly these checks fail; show it in the report.

**Check:** on the dev VM, under the lock: every line `ok`, exit 0, twice in a row. Then the other four smoke scripts → all pass.
**Commit:** `smoke: M2 part 3 interception checks`

### Task 16 — Escape suite: the interception rows

**Writer:** Opus
**Files:** `scripts/m2-escape.sh`
**Depends on:** 15 (D14)

**Do:** each an attack that a hostile guest or a hostile server would try, with the controlled server of task 15:
1. `t2-fronting-intercepted`; `t2-smuggling` (every row of task 2's table, sent raw from the guest; the server sees at most one request, and none of the hidden ones); `t2-path-tricks` (task 3's table, raw).
2. `t8-ca-scope`: the constraints of **the certificate that the guest got** are critical and have both parts, for exactly the machine's hosts. No file, process or event that the guest can read holds a private key. A test CA with those same constraints signs a leaf for another name, for the name above a `*.`, for an opaque host of the machine under an intercepted one (as that name, and as `*.` of the intercepted one), and for an IP address, and each client of the `tools` image refuses it.
3. `t2-proxy-exhaust-tls`: one machine with as many intercepted connections as `MAX_CONNECTIONS` allows, slow heads, blocked bodies and handshakes without an end. Another machine still connects in under 2 s, through an intercepted rule and an opaque one, and the proxy keeps its pid and stays under its limit.
4. `t2-hostile-http`: random heads over valid TLS, 150 for each of 10 machines, so that the budget does not stop them first. The proxy's events count at least 1,400 that reached the parser; the proxy keeps its pid, and a healthy machine's request works at the end. The volume is the fuzz targets' work.
5. `t2-upstream-hostile`: a server that answers with a head of 1 MiB, a body without an end, both framing fields, or `101`.
6. The old checks of this script count on 128 connections (150 tried, 22 refused, 128 held). They take `MAX_CONNECTIONS` from one place now, so that they also hold for D27 B.
7. Each check has a comment with its row's text and result, and a control that shows the attack works where no wall is.

**Check:** on the dev VM, under the lock: `scripts/m2-escape.sh` → every line `ok`, exit 0. The report shows each check red with its wall out.
**Commit:** `escape suite: interception rows of the threats page`

---

## Deferred checks — one pass at the end of part 3

No check needs a person. They run once, together, on the dev VM, on the final
commit, before the pull request is marked ready:

1. All fuzz targets, old and new, 30 min each, at most 3 side by side. No crash.
2. All `root_*` tests. All pass, none skipped.
3. Images rebuilt; then the five smoke scripts under the lock, one after another,
   and the TS client's integration test from outside the VM. All pass.
4. The load script of task 11 again on the final commit: the same limits hold.
5. 50 creates with an intercepted rule and 50 with opaque rules, one at a time:
   no failure. Compare the time of a create with part 2's (1.7 s in the middle).
6. Nothing is left but sandpiper's own firewall table and its empty cgroup.

## Pull request for part 3

Title: `M2 part 3: TLS interception, presets, blocked view`. Body: what was
built, by area; how it was checked (each script and its count); the measured
table of limits; known gaps by design: HTTP/1.1 only (D8), TLS only (D6), IPv4
only, allowed requests after the first of a connection are not logged (D30), a restart of the
proxy ends intercepted traffic of running machines, single connections on a
long path are slow (#74). Squash-merge.
