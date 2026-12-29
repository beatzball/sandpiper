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
2. **A constraint for an exact host covers the names under it too.** X.509 has
   no exact form. So a leaked key is good for the machine's intercepted hosts
   *and the names under them*. The proxy itself signs only names that a rule
   covers.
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
| D27 | Interception needs more memory than the 64 MiB that each machine has in the proxy. Where does it come from? | **A.** 96 MiB for each machine. The proxy's ceiling on a host with 16 machines goes from 1152 to 1664 MiB. **B.** Keep 64 MiB, and allow at most 64 intercepted connections among a machine's 128. | **A.** It is a ceiling, not memory that is taken: a normal machine uses a few MiB. B makes a parallel install fail now and then, and each refused connection counts towards the stop of the machine. Cost of A: on a small host, set `--max-machines` lower. | 11 |
| D28 | How does a preset say "git clone from any repository, but no push"? A rule has only a path *prefix*. | **A.** Presets are part of the platform. Inside, they may use patterns with `*` for one segment (`/*/*/git-upload-pack`), as the deny list of §8.9 does. Users name a preset; they cannot write a pattern. **B.** Add patterns to `NetRule`, for everyone. | **A.** §7.1 keeps the rule language small, so that "is A narrower than B?" stays simple. A user who needs one repository writes a normal rule: `pathPrefix: "/org/repo.git"`. | 1, 3, 9 |
| D29 | What if an opaque rule and an intercepted rule cover the same name and port? (`*.x.com`, and `GET` only on `api.x.com`) | **A.** The layer is refused, and the error names both rules. **B.** The more exact rule wins. | **A.** With "any rule allows", the opaque rule would let everything through and the `GET` limit would do nothing, without a word. With B a child layer could drop the exact rule and get more than its parent. | 1, 9 |
| D30 | What goes into the event log for an intercepted connection with many requests? | **A.** One `net.allowed` for each connection, as today, with the first request's method and path; one event for each refused request. Later allowed requests are not logged. **B.** One event for each request. | **A.** `npm install` sends thousands of requests on a few connections; with B its machine would pass the budget of D19 and be stopped, or fill its log. Cost of A: the log does not list every file that was read. M3 logs each request that uses a secret. | 8, 10, 13 |
| D31 | Which certificate authorities does the proxy trust for the real servers? | **A.** The host's own bundle, read at each start of the proxy (`/etc/ssl/certs/ca-certificates.crt`, or `--upstream-ca FILE`). **B.** Mozilla's list, built into the binary. | **A.** The host's updates remove a bad authority without a new release of sandpiper, and a site can add its own. Cost: a host with an extra authority, such as a company's inspecting proxy, trusts it here too. | 6, 7 |
| D32 | #79: 64 `net.allow` rules are too few for a CI runner (140 names). | **A.** 256 rules in one list, and at most 32 KiB of rules in all. **B.** Keep 64, and let the operator define named lists in the pool file. | **A.** One number and one check. B is a new thing to name, to narrow and to explain. The 32 KiB keep the machine's rules and its CA inside one 64 KiB message. | 1 |
| D33 | Do presets for model APIs ship now, before secret grants (M3)? | **A.** Yes. Until M3 the caller must put a real key into the machine, and the guide says so. **B.** Only registries and source hosts now; model APIs with M3. | **A.** Callers with their own keys do this today with opaque rules, and the preset is narrower than that. If you do not want to invite keys into machines at all, take B: it only leaves out two entries of a table. | 9, 14 |

**Settled here, no owner needed** (each follows from D1 to D26 or the spike):

- The proxy holds its own strict HTTP/1.1 head parser, and writes each request
  again from what it parsed. It never passes on the guest's raw head.
- One upstream connection for each guest connection. No sharing, no pool.
- A denied request gets a `403` that names the reason, and the connection ends.
  It tells the guest only what its own policy says, like NXDOMAIN (D16).
- `methods: []` is refused (#27). A trailing `/` of a `pathPrefix` is dropped (#26).
  An intercepted parent rule covers only an intercepted child rule (#31).
- A refused request is a **new event type**, `net.refused`: the published client
  skips types that it does not know, but throws on a new `kind` of `net.denied` (#65).
- `pathPrefix` looks at the path only, never at the query. So a `GET` rule on
  a repository also lets a push ask what is there; the push itself is a `POST`
  and is refused. In presets a pattern may fix the query (task 9).

---

## Shared facts

Every task may use this section. The names and numbers are fixed. All of
part 2's shared facts still hold.

**Words.** A rule is *intercepted* when it has `methods` or `pathPrefix`, or
comes from a preset. Else it is *opaque*. A name and port are intercepted when an
intercepted rule covers them; D29 makes sure that no opaque rule does too.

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
6. The request goes out, written again. The answer comes back. Then the next
   request of the same connection from step 3, without a new lookup.

**Request rules** (task 2 parses, task 3 decides). Refused with the reason in
brackets:

- not HTTP/1.1, a head over 32 KiB, more than 100 fields, a bare CR or LF, a
  folded line, a space before `:`, a NUL, a name that is not a token; both
  `Content-Length` and `Transfer-Encoding`; a repeated `Content-Length`; a
  `Transfer-Encoding` that is not exactly `chunked`; a chunk extension or a
  trailer over 1 KiB (`bad-request`);
- no `Host`, two of them, or one that is not the SNI, with or without the
  port of the connection; an absolute target with another authority
  (`authority-mismatch`);
- `CONNECT`, `Upgrade`, or `Connection` with a word other than `close` or
  `keep-alive` (`upgrade`);
- a path with a `.` or `..` segment, plain or percent-encoded, a backslash, a
  control character, or a broken `%` (`bad-path`);
- no rule covers host, port, method and path (`request-not-allowed`).

**Encoded slashes.** npm asks for `/@scope%2fname`, so `%2F` cannot be refused.
A server may read it as a slash or not. So a path is judged in **both
readings**, as sent and fully decoded, and both must be covered. `//` is
judged the same way: with and without the empty segment.

**Refusals.** `net.refused` `{ host, port, method?, path?, reason }`. `method` is
cut at 16 bytes and `path` at 512, both escaped. The reasons are the ones above and
`tls-failed` (the guest ended the handshake, as a client that pins does),
`no-http1` (a client with `h2` only), `no-ca` (after a restart of the proxy),
`upstream-tls`, `bad-response`, `head-timeout`. Each one spends a record and a
denial (D19), but `upstream-tls` and `bad-response` spend a record only, like
`resolve-failed`. `net.allowed` gains `method?` and `path?`.

**The CA.** Made by the proxy at `Add`, when the machine has an intercepted rule.
P-256, critical name constraints: each intercepted host permitted (for `*.x.com`:
`x.com`), `0.0.0.0/0` and `::/0` excluded, path length 0. The key never
leaves the proxy's memory. Dated back 24 h, and valid until the machine's `maxMs`
and one more day. `Added` gives the public certificate to the host, the host gives
it to the guest agent before the wall check.
After a restart of the proxy, a machine that was there before gets `ca: "lost"`
in its `Add`: no new CA is made, and its intercepted connections are refused
with `no-ca` (§8.3).

**In the guest.** The guest agent appends the CA to the image's bundle
(`/etc/ssl/certs/ca-certificates.crt`, or `/etc/pki/tls/certs/ca-bundle.crt`),
writes it alone to `/sandpiper/ca.pem`, and sets on every exec, below the
caller's own `env`: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`,
`CURL_CA_BUNDLE`, `PIP_CERT`, `CARGO_HTTP_CAINFO` (the bundle) and
`NODE_EXTRA_CA_CERTS` (the file with the CA alone).

**Messages** (`control.rs`): `Rule` gains `methods?`, `pathPrefix?`, `pattern?`;
`Add` gains `ca: "none" | "new" | "lost"` and `expires`; `Added` gains `ca?` (PEM);
`Activate` gets an answer, `Activated` (#66, #76); `ToHost::Decision` gains
`method?` and `path?`, and `Kind::Request`.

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
| … HTTP heads | request 32 KiB, answer 32 KiB | 128 × 64 KiB = 8 MiB | estimate |
| … names tried at once (#73) | 2 sockets while connecting, none with data | under 1 MiB | estimate |
| leaf certificates | 64, the oldest goes | under 1 MiB | estimate |
| made-up names | 4096 | 2.5 MiB | estimate |
| rules and presets | 256 rules, 32 KiB in all; 16 presets | under 0.5 MiB | estimate |
| **sum** | | **about 77 MiB** of 96 (D27) | |

**In the proxy, for the host, with `--max-machines` N:**

| What | Limit | At N = 16 |
|---|---|---|
| memory (`cgroup.rs`) | 128 MiB + N × 96 MiB | 1664 MiB |
| descriptors (`jail.rs`: 8192 today, #75) | 512 + N × 512; a full machine needs 2 × 128, 128 more while connecting, and 2 | 8704 |
| messages that wait for the host | 65,536, then the proxy ends | the budgets keep it far lower |
| new handshakes for each machine | 20 a second, 100 at once; more of them wait | 16 × 20 × 1 ms = 32 % of the one thread |
| the kernel's memory for all TCP (`tcp_mem`) | not ours; about 6 full machines on an 8 GiB host | known, #74 |

**In the host agent, for each machine:**

| What | Limit | Costs at the limit |
|---|---|---|
| one control message | 64 KiB. Rules take at most 32 KiB, so the CA takes at most about 45 KiB as PEM | — |
| what waits for the proxy, and for the event log | set by the pull request "fixes before part 3" | the number in `proxy.rs` |
| event log | 64 MiB, then the machine is stopped (D10) | a refused request is at most about 1.5 KiB, and the denial budget allows 1 a second |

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
  provider and without its default features, `tokio-rustls`, `rcgen`,
  `rustls-pki-types`. No HTTP crate. Task 4 states the licences and the full list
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
| 2 | 3, 5, 6 | 3 needs 1 and 2; 6 needs 1 and 4 |
| 3 | 7, 9 | 7 needs 6; 9 needs 1 and 3 |
| 4 | 8 | 2, 3, 4, 6, 7 |
| 5 | 10 | 5, 8, 9 |
| 6 | 11, 12, 13 | 10 |
| 7 | 14, 15 | 11, 12, 13 |
| 8 | 16 | 15 |

Tasks in one wave use a branch and worktree of their own, and merge into
`m2/part3-intercept` in task order. The 501 for `methods` and `pathPrefix`
stays until task 10, so no half-built wall can be used before.

### Task 1 — Policy: rules that the proxy can trust

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiper-policy/src/`: `lib.rs`, `parse.rs`, `narrow.rs`
**Depends on:** nothing (D29, D32; #26, #27, #31, #79)

**Do:**
1. `path_prefix`: drop trailing slashes (`/v1/` is `/v1`; `/` stays). Refuse `//`, `\` and `;` in a prefix: the two readings of a request must not differ in what a rule can name.
2. `methods: []` is an error: "leave it out for any method, or give at least one".
3. `NetRule::intercepted()`: `methods` or `path_prefix` is there. `covers`: an intercepted parent covers only an intercepted child. An opaque parent covers both.
4. `net.allow` takes 256 entries; the other lists keep 64. The rules of one list take at most 32 KiB, counted as their JSON text.
5. D29: `pub fn overlap(rules: &[NetRule]) -> Option<(usize, usize)>`: an opaque and an intercepted rule with the same port whose hosts share a name (equal, or one under the other's `*.`). `parse` refuses such a layer and names both rules. `resolve` checks the result again.
6. `pub fn path_under(path, prefix) -> bool`, by whole segments (D9), public, so that the proxy uses the same rule and not a copy.
7. Tests first: each point with one case that passes and one that fails; the randomized test of `narrow.rs` gains "if a child is accepted, then no (host, port, method, path) is allowed by the child and not by the parent", with an independent small matcher in the test; 256 rules pass and 257 fail; 32 KiB and one byte more.

**Check:** `cargo test -p sandpiper-policy` → all pass. Take the new line out of `covers`: the randomized test fails.
**Commit:** `sandpiper-policy: intercepted rules, and 256 of them (§7.1)`

### Task 2 — HTTP/1.1 heads and bodies

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/`: `src/http.rs` (new), `src/lib.rs`, `fuzz/fuzz_targets/http_request.rs`, `fuzz/fuzz_targets/http_response.rs` (new), `fuzz/Cargo.toml`
**Depends on:** nothing (D8)

**Do:**
1. Pure code, no I/O. `parse_request(buf) -> Head<Request>` and `parse_response(buf, method) -> Head<Response>`, called again as bytes come; `NeedMore`, `Bad`, or the head and its length. The limits and refusals are in "Request rules". Decide `Bad` from the first wrong byte where that is possible.
2. `Request { method, target: Target, fields, body: Body }`; `Body` is `None`, `Length(u64)`, `Chunked`, and for a response also `UntilClose`. A response to `HEAD`, and a 1xx, 204 or 304, has no body, whatever its fields say. A `101` is `Bad`.
3. `Request::write(&self, authority) -> Vec<u8>` writes the head from the parsed parts: method, target in origin form, `Host`, the fields in their order without `Connection`, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Upgrade`, then exactly one framing field. The same for a response.
4. `Chunks`: a small state machine that reads chunked bytes and gives the ranges of data. Strict: hex size of at most 16 digits, no extension, CRLF only, trailers dropped, at most 1 KiB of them. The writer frames the data again.
5. Tests first: a table of request smuggling cases (both framing fields; two `Content-Length`; `chunked` with another coding, in odd case, in two fields; `\n` alone; a space before `:`; a folded line; a NUL; an absolute target; `HTTP/1.0`; `PRI * HTTP/2.0`); each head cut at every length gives `NeedMore`; what `write` gives, parsed again, is the same request; the longest head allowed, and one byte more; 100 and 101 fields. A seeded random test in the style of `hello.rs`.
6. Fuzz targets: no panic; more bytes never change an answer; `parse(write(x)) == x`; no CR, LF or NUL in any part.

**Check:** `cargo test -p sandpiper-proxy http` → all pass. On the dev VM each fuzz target for 600 s → no crash.
**Commit:** `sandpiper-proxy: strict HTTP/1.1 heads, with fuzz targets (§7.3)`

### Task 3 — Is this request allowed?

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/src/`: `rules.rs`, `route.rs` (new), `lib.rs`; `fuzz/fuzz_targets/request_path.rs`
**Depends on:** 1, 2 (D9, D28)

**Do:**
1. `route::readings(target) -> Result<Readings, Reason>`: splits off the query, refuses what "Request rules" call `bad-path`, and gives the path in both readings: as sent, and decoded with empty segments taken out. Decoding is done once, not again on its own result; a `%25` that would give a new `%2e` or `%2f` when decoded twice is refused.
2. `Rules::mode(name, port) -> Opaque | Intercepted | None`.
3. `Rules::request(name, port, &Request) -> Result<(), Reason>`: authority, then method, then path. One and the same rule must cover method and **both** readings.
4. A `Pattern` (presets only, D28): host, methods, segments that are text or `*` (exactly one segment, not empty), an optional open end, and an optional exact query. A pattern matches both readings, too. In a pattern without an open end `/a%2fb` is therefore refused where `*` stands for one segment, except in the npm preset, whose pattern says so (task 9).
5. Tests first: a table with at least 40 rows of rule, request and answer, among them `/v1/messages`, `/v1/messagesX`, `/v1/messages/`, `/v1//messages`, `/v1/%6dessages`, `/v1/x/../messages`, `/v1/x/%2e%2e/admin`, `/v1%2fadmin`, `/v1/%252e%252e/x`, `/v1/messages?x=/../`; `HEAD` where only `GET` is allowed (refused); the authority with the port, without, in upper case, with a dot at the end.
6. A test against an oracle: a slow and simple matcher, written in the test, agrees on 100,000 seeded pairs. The fuzz target asserts: if `/v1` alone is allowed, no accepted path leaves `/v1` in either reading.

**Check:** `cargo test -p sandpiper-proxy rules route` → all pass; the fuzz target for 600 s → no crash. Judge only one reading: the table fails.
**Commit:** `sandpiper-proxy: match method and path in both readings (§7.3)`

### Task 4 — The machine's CA

**Writer:** Opus
**Files:** in `crates/sandpiper-proxy/`: `src/ca.rs` (new), `src/lib.rs`, `Cargo.toml`; `Cargo.lock`
**Depends on:** nothing (§8.3)

**Do:**
1. Add the dependencies of "Global constraints". In the report: each new crate with its licence, the count, and the build time before and after.
2. `MachineCa::new(hosts, not_after) -> MachineCa`, as in "The CA". `certificate() -> &str` (PEM). The key has no `Debug`, no `Clone` and no way out of the type.
3. `leaf(&self, name) -> Arc<CertifiedKey>`: only for a name that a host of the CA covers by *our* rule (`host_under`), else an error: X.509 would allow the names under an exact host, we do not. One leaf key for each machine; the certificate as the spike says (point 4). Keeps 64 leaves; the one that was not used for the longest time goes.
4. `server_config(&self, name)`: TLS 1.2 and 1.3, ALPN `http/1.1` only, no client certificates, no tickets, no early data, send buffer 16 KiB.
5. Tests first: rustls' own client accepts an exact host and a name under `*.`; it refuses, with leaves that the test signs with the same key past `leaf`, another name, a sibling (`notexample.test`), an IPv4 and an IPv6 address, and an expired one. `leaf` refuses `x.a.test` for the rule `a.test`. The 65th leaf. The certificate of 256 hosts of the longest names that 32 KiB of rules can hold fits, with its message, in 64 KiB.

**Check:** `cargo test -p sandpiper-proxy ca` → all pass. Take the excluded addresses out: the IP test fails. On the dev VM, `openssl x509 -text` shows critical constraints with both parts.
**Commit:** `sandpiper-proxy: a name-constrained CA for each machine (§8.3)`

### Task 5 — Guest: install the CA

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiper-proto/src/lib.rs`, `crates/sandpiper-guest/src/`: `linux.rs`, `ca.rs` (new); `crates/sandpiper-vmm` only where the protocol's version needs it
**Depends on:** nothing (§4.4)

**Do:**
1. Protocol version 3: a request `InstallCa { pem }`, at most 64 KiB, answered with `Ok` or an error. The guest takes it once, and only before the first exec, the wall probe and `/sandpiper/boot`; else an error.
2. `ca.rs`, as in "In the guest". The PEM must be exactly one certificate block. The bundle: the first of the two paths that exists; symlinks are resolved inside the guest's root; at most 4 MiB; written to a new file in the same directory, then renamed, with the same mode. No bundle in the image: make the first one with the CA alone. If any step fails, the request fails, and so does the create.
3. The variables on each exec, below the caller's `env`: a caller's own value wins. None is set on a machine without a CA.
4. The wall probe and `sandpiper-vmm run` work as before, without a CA.
5. Tests: the version; a second request; one after an exec; two certificates in the PEM; a bundle that is a symlink (Alpine's `/etc/ssl/cert.pem` points at it); a bundle without a newline at its end; the order of the variables.

**Check:** `cargo test -p sandpiper-proto -p sandpiper-guest` on Linux and the musl clippy → pass. On the dev VM, with the new image: a machine started by the VMM's test path has the CA in its bundle, and `git`, `curl` and `node` connect to a local server that uses it.
**Commit:** `guest: install the machine's CA before any workload (§4.4)`

### Task 6 — Messages and jail for interception

**Writer:** Opus
**Files:** `crates/sandpiper-proxy/src/`: `control.rs`, `main.rs`, `jail.rs`, `serve.rs` (`Add` and `Activate` only); `crates/sandpiper-proxy/tests/jailed.rs`; `crates/sandpiperd/src/proxy.rs`, `machines.rs` (the wait only)
**Depends on:** 1, 4 (D31; #62, #66, #76)

**Do:**
1. The messages of "Shared facts". The host takes `Added.ca` as hostile: one PEM block, at most 48 KiB, else the add fails.
2. `Activated`: a create waits for it for as long as for `Added`, and only then is the machine `running`. A proxy that ends in between fails the create.
3. The proxy opens the file of roots, given by `--upstream-ca`, as its first act as root, reads at most 4 MiB, and parses it **after** the jail is closed. Fewer than one usable authority: it does not start, and says why. Entries that do not parse are counted in one log line.
4. Everything that the provider does once (self-test, random source) happens before the syscall filter. The filter gets no new syscall; if one is needed, that is a question for the coordinator.
5. `--probe` tries `/etc/passwd` after the root was swapped and before the filter, and says `open` if that works (#62).
6. A root test in `jailed.rs`: the real binary in its real jail takes a machine with an intercepted rule, gives a CA, and makes a TLS handshake with it. So a syscall missing from the filter shows.

**Check:** `cargo test -p sandpiper-proxy -p sandpiperd` on Linux and the `root_*` tests → pass. Take `recvmsg` out of the filter's list: the root test fails. Take `empty_root()` out: `--probe` says `open`.
**Commit:** `sandpiper-proxy: rules, CA and roots over the control channel`

### Task 7 — Upstream: fast connect, checked TLS

**Writer:** Opus
**Files:** `crates/sandpiper-proxy/src/upstream.rs`, `serve.rs` (the call only)
**Depends on:** 6 (#57, #67, #73)

**Do:**
1. `connect`: start the next address 300 ms after the one before, or at once when that one fails. At most 2 tries are open at a time; the first that connects stays, the other is closed. All within today's 10 s.
2. Each address is judged with the **live** deny list right before its connect. A denied one is skipped; if none is left: `address-denied`.
3. `Decision.address` stays the first judged address (§7.3 says so). A log line names the address that answered when it is another one.
4. `tls(stream, name, &roots) -> Result<TlsStream, Failed>`: SNI is the name, ALPN `http/1.1`, TLS 1.2 or later, 10 s in all, send buffer 16 KiB. No option anywhere turns the check off; the tests give their own roots.
5. Tests first: a silent first address costs under 1 s; a deny list that comes between the decision and the connect stops it (#67); at most 2 sockets open at a time; a server with another name, an expired certificate, an unknown issuer and a self-signed one are each refused; a server that says nothing ends after 10 s.

**Check:** `cargo test -p sandpiper-proxy upstream` on Linux → all pass. Take out the second judging: its test fails.
**Commit:** `sandpiper-proxy: try the next address early, and verify upstream TLS`

### Task 8 — Serve intercepted connections

**Writer:** Opus
**Files:** `crates/sandpiper-proxy/src/`: `intercept.rs` (new), `serve.rs`, `limits.rs`, `main.rs`
**Depends on:** 2, 3, 4, 6, 7 (D30)

**Do:**
1. The six steps of "What happens to one intercepted connection". `serve.rs` keeps the opaque path as it is; `check` splits after the SNI.
2. Times: the TLS handshake with the guest and the first head share `HELLO_TIME` (10 s); a later head may wait for `IDLE_TIME`, but once its first byte is there it has 10 s (`head-timeout`). An answer's head has 5 min: a model API may think.
3. Request and answer bodies stream at the same time, through 16 KiB buffers. An answer may come before the request's body has ended; then the connection ends after it. `Expect: 100-continue` passes through, and so do 1xx answers.
4. A new handshake waits for a token of the machine's bucket (20 a second, 100 at once). It waits with its connection counted, so it holds only its own machine up.
5. A refused request: the event, then `403` with one line of text and `connection: close`; the rest of the body is not read. `502` for `upstream-tls` and `bad-response`.
6. The end of a connection, the counting of its last bytes, the idle limit and a machine's `Remove` work as for an opaque one (`Relayed`). Every task of a connection ends with its machine.
7. No log line and no event holds a query, a field value or a body. The path is cut and escaped.
8. Tests first, with a real TLS client and server in the test: `GET` allowed and `POST` refused on the same connection, and the server saw only the `GET`; another `Host` behind an allowed SNI; two requests in one packet, the second one refused; a body over 1 MiB each way, with a length and chunked; an answer until close; `HEAD`; `304`; a client that does not trust the CA (`tls-failed`, one record, one denial); `no-ca`; a server with a wrong certificate gets no byte of the request; a slow head; nothing goes to the resolver before a request passed; another machine is served while one sends a slow head and one makes handshakes without an end.

**Check:** `cargo test -p sandpiper-proxy` on Linux and the `root_*` tests → all pass. In the report, for each wall (authority, method, path, upstream check, `no-ca`): taken out, the test that fails.
**Commit:** `sandpiper-proxy: intercept TLS and check each request (§7.3)`

### Task 9 — Presets

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiper-policy/src/`: `preset.rs` (new), `lib.rs`, `narrow.rs`, `parse.rs`; `crates/sandpiper-proxy/src/rules.rs` (the type only)
**Depends on:** 1, 3 (D28, D33)

**Do:**
1. `net.presets?: string[]`, at most 16 known names, no repeats; left out means the parent's. No layer has one by default.
2. The table, one constant. Each entry has a name, a one-line text, and patterns. Check each host, method and path against the service's own documentation and one real run when you write it, and put the date beside it:
   - `npm`: `registry.npmjs.org`, `GET` and `HEAD`, any path; a segment may hold `%2f` (scoped names). `npm publish` is a `PUT`; `npm audit` a `POST`: both refused.
   - `pypi`: `pypi.org` `GET /simple/…` and `/pypi/*/json`; `files.pythonhosted.org` `GET /packages/…`.
   - `crates`: `index.crates.io` and `static.crates.io`, `GET`.
   - `github`, `gitlab`: `GET /*/*/info/refs` with exactly the query `service=git-upload-pack`; `POST /*/*/git-upload-pack`. GitLab has deeper groups: one more pattern for each depth up to 5. No API, no release files, no LFS, no raw files: these are storage.
   - `anthropic`: `api.anthropic.com` `POST /v1/messages`, `/v1/messages/count_tokens`, `GET /v1/models…`. `openai`: `api.openai.com` `POST /v1/responses`, `/v1/chat/completions`, `/v1/embeddings`, `GET /v1/models…`. No file or batch endpoint: these are storage.
3. Narrowing: a child's preset is accepted when the parent names it too, or when the parent's `allow` covers, for each pattern, the plain rule around it (host, port, methods, the path up to the first `*`).
4. A child's `allow` rule is never covered by a parent's preset: the pattern is narrower than any prefix. The error says so.
5. D29 counts a preset's hosts as intercepted.
6. Tests: narrowing both ways; an unknown name lists the known ones; no pattern of any preset matches a `PUT`, a `DELETE` or a path with `git-receive-pack`, in either reading; each pattern has one real request that passes and one near it that does not.

**Check:** `cargo test -p sandpiper-policy -p sandpiper-proxy` → all pass.
**Commit:** `sandpiper-policy: reviewed presets for registries, source hosts and model APIs (§7.3)`

### Task 10 — Host: create machines with interception

**Writer:** Sonnet xhigh
**Files:** `crates/sandpiperd/src/`: `machines.rs`, `proxy.rs`, `policy.rs`, `main.rs`, `guest` calls where they are today
**Depends on:** 5, 8, 9

**Do:**
1. Take the 501 away. Rules and presets go to the proxy as `Rule`s.
2. Create: namespace, `Add` with `ca: "new"` if a rule is intercepted, boot, `InstallCa`, wall check, `Activate`, `Activated`, `running`. Any failure destroys the machine and gives today's kind of error. `expires` is the machine's `maxMs` and one day.
3. After a restart of the proxy each machine with a CA is added with `ca: "lost"`. `GET /v1/machines/:id` shows `"interception": "none" | "on" | "lost"`, and the log gets one `net.degraded` event with the reason.
4. `net.refused`, and the new fields of `net.allowed`. The host's own doubled budget counts refusals as denials, with the exceptions of "Refusals".
5. The flag `--upstream-ca FILE` and its default. A missing file stops the start only when the pool allows egress.
6. `machine.created` also holds the net rules of each layer (`netLayers`: pool, template, machine), for task 12.
7. Tests with the fake proxy of `proxy.rs`: the order of the steps; each step that fails; `ca: "lost"` after a restart, never `"new"`; a proxy that gives no CA, or two; a machine with opaque rules gets none and no `InstallCa`.

**Check:** `cargo test -p sandpiperd` on Linux → all pass. On the dev VM, under the lock: a machine with `{ "host": "example.com", "methods": ["GET"] }`: `curl https://example.com/` gives 200, `curl -X POST` gives 403.
**Commit:** `sandpiperd: machines with intercepted rules (§7.3, §8.3)`

### Task 11 — All limits against each other

**Writer:** Opus
**Files:** `crates/sandpiperd/src/cgroup.rs`, `machines.rs` (`alloc_slot`); `crates/sandpiper-proxy/src/`: `jail.rs`, `limits.rs`, `main.rs`; a load script under `scripts/`; the table "Limits" of this plan
**Depends on:** 10 (D27; #74, #75)

**Do:**
1. Put the numbers of the table that live in the proxy into `limits.rs`, public, and let the code use them. `fn per_machine() -> Sum` adds them up. A test in `sandpiperd` compares: sum ≤ `PROXY_MEM_PER_MACHINE`; descriptors for N machines ≤ the limit; the largest `Add` and `Added` ≤ 64 KiB; for N of 1, 16, 31, 64 and 256.
2. `PROXY_MEM_PER_MACHINE` is 96 MiB. The descriptor limit follows `--max-machines` (`--max-machines` is given to the proxy; the hard limit of the host is checked at the start, with a clear error).
3. `alloc_slot` counts creates in progress against `--max-machines`; slots in quarantine keep their factor of 2 (#75).
4. Measure with the **real proxy in its real cgroup** and a hostile guest and server: 128 intercepted connections, each with a full head, a blocked request body, a blocked answer and unread bytes on both sides; then 16 such machines at once; then the same with half opaque; then connections that ended with unsent bytes. Report the peak for each machine, for the host, `oom_kill`, and that a new machine still connects. Every *estimate* in the table becomes a measured number.
5. If a machine passes 80 of its 96 MiB, or the 16 pass 90 % of the limit: stop, and tell the coordinator before anything else.
6. Time: how long a well-behaved machine's `GET` takes while one other machine does all it can (handshakes, slow heads, 128 connections); under 2 s, 95 of 100 times.

**Check:** `cargo test -p sandpiperd limits` → passes; set `MAX_CONNECTIONS` to 200: it fails. The load script on the dev VM, under the lock → the numbers of step 4, `oom_kill 0`.
**Commit:** `sandpiperd: one check of all proxy limits, and memory for interception`

### Task 12 — Blocked view

**Writer:** Sonnet high
**Files:** `crates/sandpiperd/src/`: `api.rs`, `blocked.rs` (new), `machines.rs`; `crates/sandpiper/` (`Cargo.toml`, `src/main.rs`; today only a name)
**Depends on:** 10 (§7.3)

**Do:**
1. `GET /v1/machines/:id/net/blocked`: reads the machine's `net.denied` and `net.refused` events, also after its end while the log is kept. Groups by kind, host, port, method, path and reason; gives `count`, `first`, `last`, the `layer` that denied (the highest layer whose rules do not cover it; none when no layer can), and at most 200 groups, the largest counts first, with `more: true` when some are left out. It reads the log as a stream and holds at most 4096 groups.
2. `suggest`: for `name-not-allowed`, `{ "host": … }`; for `request-not-allowed`, the rule with that method and the exact path; else none. When the pool does not cover the rule: `"notAllowedBy": "pool"`. A suggestion never has a `*`.
3. The binary `sandpiper` with one command, `sandpiper net blocked <machine>`, that reads `SANDPIPER_URL` and `SANDPIPER_TOKEN` and prints a table. A small HTTP client on `std` is enough: the host agent speaks plain HTTP on loopback. An `https` URL gives a clear error. The token never goes into an error text or an argument.
4. The host and path are escaped in the API already; the command escapes again before it prints.
5. Tests: each layer as the one that denies; a host name with escape characters and a newline; 5000 different names; a path with `"` and `\`.

**Check:** `cargo test -p sandpiperd blocked && cargo test -p sandpiper` → all pass. On the dev VM a machine with three kinds of denial shows three groups.
**Commit:** `sandpiperd: list what a machine was refused, and the rule that would allow it (§7.3)`

### Task 13 — TS client

**Writer:** Sonnet high
**Files:** `clients/ts/src/index.ts`, `types.ts`, `test/client.test.mjs`, `README.md`, `scripts/integration.mjs`
**Depends on:** 10 (#65)

**Do:** types and checks for `net.refused`, `net.degraded`, the new fields of `net.allowed` and `machine.created`, `net.presets`, `interception` on `MachineInfo`, and `machine.blocked()`. Every new field may be missing, so that the client still works with an older host. `kind` and `reason` are typed as open strings with the known values listed.

**Check:** in `clients/ts`: `npm test` → all pass, with a bad row for every checked field; the events of a part 2 host still parse. From the Mac against a host agent in the VM: `npm run test:integration` → all pass.
**Commit:** `client: intercepted rules, presets and the blocked view`

### Task 14 — Docs, design and threat rows

**Writer:** Sonnet high
**Files:** `DESIGN.md`, `docs/threats.md`, `docs/host-setup.md`, `crates/sandpiperd/src/main.rs` (usage)
**Depends on:** 11, 12, 13

**Do:**
1. `DESIGN.md`: §4.4, the real list of variables and the appended bundle; §7, `presets` in the interface and the 256 rules; §7.1, the rows for presets, intercepted rules and D29; §7.3, no more "until M2 part 3", the request rules and both readings, D30, D31; §8.3, the excluded IP addresses, and that an exact host also covers the names under it for a leaked key; §13 and §14 question 3 where they are now settled.
2. `docs/threats.md`: domain fronting (**Blocked** on intercepted rules, **Narrowed** on opaque ones), a stolen CA key, a taken-over proxy (it now holds CA keys and sees plain text), a server with a wrong certificate, request smuggling, exhausting the proxy (the new numbers). Do not raise a result that no check of tasks 15 and 16 shows.
3. `docs/host-setup.md`: a rule with `methods`, a preset, `--upstream-ca`, the memory ceiling for some values of `--max-machines`, what a pinned client sees, what a restart of the proxy does to machines, keys in machines before M3 (D33), `sandpiper net blocked`.
4. The items of #72 that touch a sentence you change.

**Check:** `grep -rn 'part 3' DESIGN.md docs/host-setup.md docs/threats.md` shows no sentence about something that is now there. Each flag of `main.rs` is in the guide.
**Commit:** `docs: interception, presets and the blocked view`

### Task 15 — `scripts/m2-net-smoke.sh`: interception

**Writer:** Opus
**Files:** `scripts/m2-net-smoke.sh`, `scripts/m2-stub-https.py` (new), `scripts/m1-image.sh` (a test template with git, npm, curl and Python)
**Depends on:** 11, 12 (part 3 row of `m2.md`)

**Do:**
1. `m2-stub-https.py`: a server on an address that the test build of the proxy may reach, with a certificate of the script's own authority (given by `--upstream-ca` together with the host's bundle). It writes each request head that it gets to a file: **the proof that a refused request did not arrive.** If the address rules leave no way to reach a local server without a weaker wall, use real public hosts and say in the script which check then has only the event as proof.
2. Checks, each with the event and, for a refusal, the server that saw nothing:
   - an exact rule and a `*.` rule: `GET` passes, `POST` is refused, a path outside is refused; `/v1/../admin`, `/v1/%2e%2e/admin`, `/v1%2f..%2fadmin` are refused;
   - another `Host` behind an allowed SNI; `CONNECT`; `Upgrade: websocket`;
   - a pinned client fails, and the event says `tls-failed`;
   - a server with a wrong certificate: the guest gets 502, the server got no request;
   - curl, git, node `fetch`, npm and Python each work through an intercepted rule and through an opaque one **on the same machine**;
   - the `github` preset: `git clone` of a small public repository works, `git push` is refused; the `npm` preset: `npm install` of a scoped package works, `npm publish` is refused; the `pypi` preset: `pip download` works;
   - after `kill -9` of the proxy: opaque traffic works again, intercepted traffic is refused with `no-ca`, the machine says `lost`, and a new machine's works;
   - `sandpiper net blocked` lists the refusals with layer and rule, and prints no raw escape character;
   - two machines have different CAs, and one does not trust the other's.
3. For each wall a *control*: the same request, allowed by its rule, reaches the server. A wall-test build without the authority check, the method check and the `no-ca` refusal makes exactly these checks fail; show it in the report.

**Check:** on the dev VM, under the lock: every line `ok`, exit 0, twice in a row. Then the other four smoke scripts → all pass.
**Commit:** `smoke: M2 part 3 interception checks`

### Task 16 — Escape suite: the interception rows

**Writer:** Opus
**Files:** `scripts/m2-escape.sh`
**Depends on:** 14, 15 (D14)

**Do:** one check for each threat row of task 14, named like the row, each an attack that a hostile guest would try:
1. `t2-fronting-intercepted`; `t2-smuggling` (every row of task 2's table, sent raw from the guest; the server sees at most one request, and none of the hidden ones); `t2-path-tricks` (task 3's table, raw).
2. `t8-ca-scope`: the guest's CA file holds the critical constraints with both parts; no process of the guest, no file and no event holds a private key. (A leaf outside the constraints is refused by the clients of the image: the test signs one with a CA of its own with the same constraints, in the guest.)
3. `t2-proxy-exhaust-tls`: one machine with 128 intercepted connections, slow heads, blocked bodies and handshakes without an end. Another machine still connects in under 2 s, through an intercepted rule and an opaque one, and the proxy keeps its pid and stays under its limit.
4. `t2-hostile-http`: 5,000 random heads over valid TLS. The proxy keeps its pid.
5. `t2-upstream-hostile`: a server that answers with a head of 1 MiB, a body without an end, both framing fields, or `101`.
6. Each check has a comment with its row's text and result, and a control that shows the attack works where no wall is.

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
only, allowed requests after the first are not logged (D30), a restart of the
proxy ends intercepted traffic of running machines, single connections on a
long path are slow (#74). Squash-merge.
