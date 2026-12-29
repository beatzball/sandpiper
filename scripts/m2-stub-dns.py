#!/usr/bin/env python3
"""The upstream resolver of scripts/m2-net-smoke.sh: a UDP DNS server on
127.0.0.1:5354 that gives test names the answers an attacker would give.

It writes every name it is asked to the --log file, one a line. A name it has
no answer for goes to the host's own resolver.

Usage: m2-stub-dns.py --log PATH [--answer NAME=IP]...
"""

import argparse
import socket
import struct
import threading

LISTEN = ("127.0.0.1", 5354)
# A real public site, for the answers that need one.
REAL = "example.com"
TYPE_A = 1

FIXED = {
    "private.test.example": ["10.0.0.1"],
    "meta.test.example": ["169.254.169.254"],
    "loop.test.example": ["127.0.0.1"],
    "mixed.test.example": ["10.0.0.1", REAL],
    "denied.test.example": ["9.9.9.9"],
    "zero.test.example": ["0.0.0.0"],
    "multi.test.example": ["224.0.0.1"],
    "broadcast.test.example": ["255.255.255.255"],
}
# Real the first time it is asked, loopback every time after.
REBIND = "rebind.test.example"

lock = threading.Lock()
rebound = False


def real_address():
    return socket.getaddrinfo(REAL, None, socket.AF_INET)[0][4][0]


def addresses(name):
    """The addresses of `name`, or None if the host's resolver has them."""
    global rebound
    if name == REBIND:
        with lock:
            first, rebound = not rebound, True
        return [real_address() if first else "127.0.0.1"]
    if name not in FIXED:
        return None
    return [real_address() if a == REAL else a for a in FIXED[name]]


def question(packet):
    """The name, the type and the end of the first question."""
    labels, at = [], 12
    while packet[at]:
        labels.append(packet[at + 1 : at + 1 + packet[at]])
        at += 1 + packet[at]
    qtype = struct.unpack("!H", packet[at + 1 : at + 3])[0]
    name = b".".join(labels).decode("ascii", "backslashreplace").lower()
    return name, qtype, at + 5


def answer(packet, end, found):
    """A reply to `packet` with one A record for each of `found`."""
    header = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, len(found), 0, 0)
    # Each record names the question's name by its offset, 12. TTL 0.
    records = b"".join(
        struct.pack("!HHHIH", 0xC00C, TYPE_A, 1, 0, 4) + socket.inet_aton(a)
        for a in found
    )
    return header + packet[12:end] + records


def forward(packet, upstream):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect((upstream, 53))
        s.send(packet)
        return s.recv(4096)


def serve(server, packet, source, log, upstream):
    name, qtype, end = question(packet)
    with lock:
        log.write(name + "\n")
        log.flush()
    found = addresses(name)
    if found is None:
        reply = forward(packet, upstream)
    else:
        # The test names have no other records.
        reply = answer(packet, end, found if qtype == TYPE_A else [])
    server.sendto(reply, source)


def host_resolver():
    with open("/etc/resolv.conf") as f:
        for line in f:
            words = line.split()
            if len(words) > 1 and words[0] == "nameserver" and "." in words[1]:
                return words[1]
    raise SystemExit("m2-stub-dns: no IPv4 nameserver in /etc/resolv.conf")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    parser.add_argument("--answer", action="append", default=[], metavar="NAME=IP")
    args = parser.parse_args()
    for given in args.answer:
        name, _, ip = given.partition("=")
        socket.inet_aton(ip)
        FIXED[name.lower()] = [ip]

    upstream = host_resolver()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(LISTEN)
    with open(args.log, "a") as log:
        while True:
            packet, source = server.recvfrom(4096)
            threading.Thread(
                target=serve,
                args=(server, packet, source, log, upstream),
                daemon=True,
            ).start()


if __name__ == "__main__":
    main()
