# Host setup

How to turn a spare machine into a sandpiper host that an agent can reach over
SSH. Repeat per machine; number them `sandpiper-1`, `sandpiper-2`, …

## 0. macOS (M0 development only)

An Apple Silicon Mac runs M0 with libkrun on Hypervisor.framework. There is no
firmware or OS setup:

```sh
brew tap slp/krun && brew trust slp/krun
brew install slp/krun/libkrun
```

A Mac host is for development only and must never run untrusted code — see
DESIGN.md §12.

## 0.1 A Linux KVM dev VM on the Mac (M1 development only)

An M3 or newer Mac on macOS 15 or later can give a Linux VM its own `/dev/kvm`
(nested virtualization). That is enough to build and test M1 without a spare
machine. It is slower than real hardware and it is **not** an isolation
boundary: the whole stack runs inside your Mac. Use a real Linux host
(sections 1–7) before any isolation testing.

```sh
brew install lima
limactl create --name=sandpiper-dev --tty=false --vm-type=vz \
  --cpus=4 --memory=8 --disk=40 \
  --set '.nestedVirtualization=true | .mounts=[{"location":"'"$PWD"'","writable":false}]' \
  template:ubuntu-24.04
limactl start sandpiper-dev
```

Run this from the repository root. It mounts only the repository, read-only.
Build inside the VM with a target directory of its own.

Check KVM inside the VM:

```sh
limactl shell sandpiper-dev bash -lc 'uname -m && ls -l /dev/kvm'
```

Expect `aarch64` and a `/dev/kvm` character device. Then install the build
tools in the VM:

```sh
limactl shell sandpiper-dev bash -lc '
  sudo apt-get update && sudo apt-get install -y build-essential pkg-config git curl nftables e2fsprogs libclang-dev rsync
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal'
```

Then install libkrun (section 4.1) inside the VM:

```sh
limactl shell sandpiper-dev bash -lc '. ~/.cargo/env && scripts/install-libkrun-linux.sh'
```

Stop it with `limactl stop sandpiper-dev` when you are not using it.

The rest of this guide is for real Linux hosts.

## 1. Check the hardware

- x86_64 CPU with Intel VT-x or AMD-V (nearly every Intel/AMD CPU since ~2010),
  or an arm64 board whose kernel exposes `/dev/kvm`.
- 16 GB RAM or more is comfortable; 8 GB works for M0.
- An SSD.
- Wired network if possible.

## 2. Turn on virtualization in the firmware

Reboot into BIOS/UEFI setup (usually `Del`, `F2` or `F10`). Enable:

- **Intel:** "Intel Virtualization Technology" (VT-x). Also VT-d if present.
- **AMD:** "SVM Mode". Also IOMMU if present.

Save and exit.

## 3. Install the OS

Install **Ubuntu Server 24.04 LTS**.

- Hostname: `sandpiper-1`
- User: `sandpiper`
- Tick **Install OpenSSH server**.
- Skip the optional snaps.

After install, give the box a fixed address: a DHCP reservation in your router
is simplest.

## 4. Check KVM on the box

Log in on the box itself and run:

```sh
ls -l /dev/kvm                          # must exist (any architecture)

# x86_64 only:
grep -Ec '(vmx|svm)' /proc/cpuinfo      # must print a number above 0
sudo apt update && sudo apt install -y cpu-checker
kvm-ok                                  # must say "KVM acceleration can be used"
```

If `/dev/kvm` is missing, step 2 did not take.

Do not add `sandpiper` to the `kvm` group. It is the operator account and gets
sudo in step 6. MicroVMs run under separate unprivileged users that the host
agent creates (DESIGN.md §4.2), so a VM escape never lands in an account with
sudo.

### 4.1 Install libkrun

From a checkout of this repository, on the box:

```sh
sudo apt-get install -y build-essential pkg-config git curl e2fsprogs libclang-dev
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
scripts/install-libkrun-linux.sh
```

The script installs a pinned, checksum-verified libkrunfw (the guest kernel)
and builds the pinned libkrun with block and network devices into
`/usr/local`. Then check the whole M1 stack:

```sh
rustup target add "$(uname -m)-unknown-linux-musl"
scripts/m1-smoke.sh
scripts/m1-api-smoke.sh
scripts/m1-wall-smoke.sh
```

`m1-wall-smoke.sh` also builds test binaries in `target/wall-tests` that
start machines with a wall open on purpose. Never install those.

### 4.2 Run the host agent

```sh
cargo build --release -p sandpiperd -p sandpiper-vmm -p sandpiper-proxy
TEMPLATE=node scripts/m1-image.sh                 # Alpine + Node.js
sudo install -m 0755 target/release/sandpiperd target/release/sandpiper-vmm \
  target/release/sandpiper-proxy /usr/local/bin/
sudo install -D -m 0644 target/m1/base.img /var/lib/sandpiper/templates/base.img
sudo install -D -m 0644 target/m1/node.img /var/lib/sandpiper/templates/node.img
sudo install -m 0644 packaging/sandpiperd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sandpiperd
```

Images built before M2 part 1 have a guest agent that speaks protocol 1.
The host agent speaks protocol 2 and refuses them: a machine from such an
image fails at boot with `guest speaks protocol 1, host 2`. Rebuild every
template with `scripts/m1-image.sh` (and `TEMPLATE=node
scripts/m1-image.sh`), then install the images again.

The host agent refuses to start if SMT (hyper-threading) is on, or if any
file in `/sys/devices/system/cpu/vulnerabilities/` starts with
`Vulnerable` (DESIGN.md §12). Turn SMT off with `nosmt` on the kernel
command line (in `/etc/default/grub`, then `sudo update-grub` and reboot),
and keep mitigations on. Update the kernel and CPU microcode for the rest.
Only on a box that never runs untrusted code, such as the dev VM, pass
`--allow-weak-host` instead.

At start it installs its own nftables table, `inet sandpiper`, and checks
it every 10 s. If another program changes it, `GET /v1/health` reports why
and no new machine starts until the host agent is restarted. Every running
`allowlist` machine also loses its network for good, with a `net.down`
event. One failed `nft` read of the table is enough for this. Every machine
is wall-checked before it is handed out; a machine that fails is
`failed`, with the reason in its events.

The host agent's flags set the most any machine may have (DESIGN.md
§7.1): read anywhere, write under `/tmp` and `/work`, no host on the
network, `--cpus` CPUs, `--mem` MiB of memory, a disk of at most 4096 MiB,
1024 processes, 15 min idle, 4 h in all and 1 h per exec.

`--pool-policy PATH` names the pool file, the top layer of every machine's
policy. It is a complete policy, in the JSON shape of DESIGN.md §7, with
every field given. It can only narrow the flags, on every field **except
`net.allow`**. The flags allow no host, so for `net.allow` the pool file is
the top of the stack: the hosts it lists are the most any machine may
reach. A file that does not parse, or that widens the flags, stops the
host agent at start with the reason. Without `--pool-policy`, the pool is
what the flags allow, with `egress: "none"`. Under systemd, add the flag to
`ExecStart` with `sudo systemctl edit sandpiperd`. A pool file:

```json
{
  "fs": { "read": ["/"], "write": ["/tmp", "/work"], "deny": [] },
  "net": { "egress": "none", "allow": [], "expose": false },
  "secrets": [],
  "resources": { "cpus": 1, "memoryMb": 512, "diskMb": 1024, "pids": 512 },
  "time": { "idleMs": 600000, "maxMs": 3600000, "execMaxMs": 600000 }
}
```

With this file no machine has a network. To allow one host, use this
`net` part instead:

```json
  "net": { "egress": "allowlist", "allow": [{ "host": "registry.npmjs.org" }], "expose": false },
```

A rule's `port` is 443 if left out. A host under `invalid` is refused. A
create is also refused when the template image is larger than `diskMb`.

A template may have a policy file beside its image,
`<state>/templates/<name>.policy.json` (here
`/var/lib/sandpiper/templates/node.policy.json`). It is one layer: any
field may be left out, and a field left out keeps the pool's value. It can
only narrow the pool. The host agent reads it at every create. A file that
does not parse fails the create with 500; one that widens the pool fails
it with 400. A template file:

```json
{
  "resources": { "pids": 256 },
  "time": { "execMaxMs": 300000 }
}
```

#### Network access (egress)

A pool that allows egress needs `sandpiper-proxy` beside `sandpiperd`, or
`--proxy PATH`. Without it the host agent does not start.

**Memory.** All machines share one proxy. It may use 128 MiB, plus 64 MiB for
each machine of `--max-machines`: 1152 MiB for the default of 16. This is a
ceiling. The proxy takes about 1 MiB at the start, and more only for
connections: up to 58 MiB for a machine that fills all of its 128. Leave room
for it beside the machines' own memory. Linux also has one limit for all TCP
memory of a host, `net.ipv4.tcp_mem`, in pages. On a small host it is lower
than this ceiling, and connections then get slow before the proxy is full.

**Speed.** The proxy keeps little data for each connection, so one connection
to a far site is slower than without it. At a round trip of 100 ms it gets
about 1.2 MiB/s down and 0.7 MiB/s up. A program that opens several
connections gets that for each one.

**TLS only.** A connection must start with a TLS hello that names an allowed
host. Plain HTTP and SSH are refused. A rule with `methods` or `pathPrefix`
is refused with 501 until M2 part 3.

| Flag | What it does |
|---|---|
| `--proxy PATH` | The egress proxy binary. Default: `sandpiper-proxy` beside `sandpiperd`. |
| `--resolver IP[:PORT]` | The DNS server the proxy asks, IPv4 only, port 53 if left out. Default: the first IPv4 `nameserver` in `/etc/resolv.conf`. With neither, `allowlist` creates get 503. |
| `--egress-deny CIDR` | An address or block the proxy never connects to, such as your site's other public addresses. Give it once per block, at most 200 times. |
| `--public-address auto\|none\|IP` | The host's public address, which goes on the deny list. Default: `auto`. An `IP` must be a global one. Use `none` only for a host that has no public address. |
| `--public-address-from NAME@IP` | Where `auto` asks. Default: `myip.opendns.com@208.67.222.222`. The `IP` must be global. It takes no port: the lookup uses port 53. |

The host's own global addresses go on the deny list by themselves.

With `auto`, the proxy sends one plain DNS question for `NAME` to that server,
at start and every 5 minutes (every 30 s after a failure). The server sees
the host's public address. No machine data is in the question. Until the
first answer, `allowlist` creates get 503 `the host's public address is not
known yet; see --public-address`. `GET /v1/health` shows
`egress.publicAddress` as `known`, `unknown` or `none`.

**Events.** `net.allowed` means allowed, not connected. It names the first
address that passed, also when a later one answers. `net.denied` has a
`reason`. `net.dropped` counts refused packets from the end of the wall
check. `net.down` says that the host took the network away.

**Budgets.** Each denied lookup and each allowed or denied connection is one
record. A machine may make 1000 records at once, then 10 each second. Of
those, 200 denials at once, then 1 each second. A machine that passes a
limit is stopped. `GET /v1/machines/<id>` then shows state `failed` with the
reason `policy violation: too many denied connections` or `policy violation:
too many network records`. A machine may also hold 128 open connections. One
that has ended counts until both ends have read its last bytes, for at most
15 min.

**Limits.**

- If the proxy restarts, names under a `*.` rule lose their made-up
  addresses. A program that kept one gets `literal-address` or
  `sni-mismatch` until it looks the name up again.
- If the guest cannot write `/etc/resolv.conf`, it says so on the guest's
  console, and the machine has no DNS. The wall check does not catch this.
  The machine can reach less, not more.

The API listens on `127.0.0.1:7171`. Its token is in
`/var/lib/sandpiper/token` (root only). Try it:

```sh
T=$(sudo cat /var/lib/sandpiper/token)
curl -s -H "Authorization: Bearer $T" -d '{"template":"base"}' \
  -H 'Content-Type: application/json' http://127.0.0.1:7171/v1/machines
curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"cmd":["uname","-a"]}' http://127.0.0.1:7171/v1/machines/<id>/exec
```

The exec reply is a stream of events, one JSON object per line; output is
base64 in `data`. Each stream of one exec keeps its first 1 MiB. A machine
may put 64 MiB of output into the event log in all; past that it is
stopped.

For a daemon in the Lima dev VM (§0.1), Lima forwards guest loopback TCP
ports to the Mac. Keep the daemon on `127.0.0.1:7171`; a client on the Mac
can use `SANDPIPER_URL=http://127.0.0.1:7171`. Check from the Mac:

```sh
curl --fail http://127.0.0.1:7171/v1/health
```

Read the token in the VM with `limactl shell sandpiper-dev sudo cat
/var/lib/sandpiper/token` and set it as `SANDPIPER_TOKEN` in the Mac's client
environment. If you started the daemon with a different `--state`, read
that directory's `token` instead. Keep the token out of source files.
If the Mac already uses port 7171, stop that listener or choose a free
daemon port and use the same port in the Mac URL. There is no need to bind
the daemon to a LAN address. The [TypeScript client](../clients/ts/README.md)
includes a real-host integration script that runs from the Mac.

## 5. Give the agent SSH access (run on your Mac)

Use a key for sandpiper hosts only. The `-C` comment is public inside the key,
so it holds no name or email.

```sh
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_sandpiper -C sandpiper-agent
ssh-copy-id -i ~/.ssh/id_ed25519_sandpiper.pub sandpiper@<box-ip>
```

Add to `~/.ssh/config`:

```
Host sandpiper-1
  HostName <box-ip>
  User sandpiper
  IdentityFile ~/.ssh/id_ed25519_sandpiper
  IdentitiesOnly yes
```

Test:

```sh
ssh sandpiper-1 'uname -r && ls -l /dev/kvm'
```

## 6. Lock the box down (run on the box)

```sh
# Keys only, no passwords, over SSH.
echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/10-sandpiper.conf
sudo systemctl restart ssh

# Firewall: SSH in, nothing else yet.
sudo ufw allow OpenSSH && sudo ufw --force enable

# Let the agent install packages without a password prompt.
# Only do this on a box used for nothing else.
echo 'sandpiper ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/sandpiper
sudo chmod 440 /etc/sudoers.d/sandpiper
```

Test the key login again from the Mac **before** closing the box's own
session, so a mistake cannot lock you out.

## 7. Not on the same network as the Mac?

Install Tailscale on both and use the box's Tailscale name as `HostName`.
Do not open SSH to the internet.
