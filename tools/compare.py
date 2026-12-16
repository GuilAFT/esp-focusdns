#!/usr/bin/env python3
"""Asks the same questions to two resolvers and diffs what comes back.

Made to check the ESP32 against the dnsmasq setup it replaces:

    tools/compare.py 127.0.0.1:53 192.168.1.250:5300

The first one is the reference, the second one is expected to have
downloaded today's lists. Local answers (0.0.0.0, NXDOMAIN, NODATA) have to
match byte for byte apart from the ID, forwarded ones only have to be
forwarded by both. When only one of them blocks a name and the second one
agrees with today's lists, that's just the reference running older lists.
"""

import random
import re
import socket
import struct
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

LISTS = Path(__file__).resolve().parent.parent / "lists"
URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{}-onlydomains.txt"
DOMAIN = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")
TYPES = {"A": 1, "AAAA": 28, "ANY": 255, "HTTPS": 65, "MX": 15, "TXT": 16}
SAMPLE = 100
# answered NXDOMAIN by both (see lists.c), the only names that get a local
# NODATA, and only when they're also on a blocklist
NXDOMAIN = ["use-application-dns.net", "mask.icloud.com"]
EXTRA = ["github.com", "facebook.com", "www.facebook.com", "my.nextdns.io",
         "ngrok.com", "uol.com.br", "web.whatsapp.com", "hexdocs.pm",
         "use-application-dns.net", "x.use-application-dns.net",
         "mask.icloud.com", "mask-h2.icloud.com"]


def domains(text):
    out = set()
    for line in text.splitlines():
        line = re.sub(r"\s", "", line.split("#", 1)[0]).lower()
        if DOMAIN.match(line):
            out.add(line)
    return out


def local(name):
    return domains((LISTS / name).read_text())


def download(name):
    return domains(urllib.request.urlopen(URL.format(name)).read().decode())


def focus_now():
    h = datetime.now(ZoneInfo("Europe/Rome")).hour
    return h < 18 and h >= 2


def query(name, qtype, edns):
    q = struct.pack(">HHHHHH", random.getrandbits(16), 0x0100, 1, 0, 0, int(edns))
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    q += struct.pack(">HH", qtype, 1)
    if edns:
        q += b"\0" + struct.pack(">HHIH", 41, 1232, 0, 0)
    return q


def recv_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


def ask(addr, msg, tcp):
    try:
        if tcp:
            with socket.create_connection(addr, timeout=5) as s:
                s.sendall(struct.pack(">H", len(msg)) + msg)
                return recv_exact(s, struct.unpack(">H", recv_exact(s, 2))[0])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            # UDP gets lost on Wi-Fi now and then, stub resolvers retry too
            for _ in range(2):
                s.sendto(msg, addr)
                try:
                    return s.recv(4096)
                except socket.timeout:
                    pass
    except OSError:
        pass
    return None


def under_nx(name):
    return any(name == d or name.endswith("." + d) for d in NXDOMAIN)


def kind(r, name):
    """local-null, local-nx, local-nodata or forwarded"""
    if r is None:
        return "forwarded"  # only forwarded queries time out twice
    flags, qd, an, ns = struct.unpack(">HHHH", r[2:10])
    rcode = flags & 0xF
    # upstream sends these too, an empty answer is only ours under NXDOMAIN
    if under_nx(name) and rcode == 3 and ns == 0:
        return "local-nx"
    if under_nx(name) and rcode == 0 and an == 0 and ns == 0:
        return "local-nodata"
    if rcode == 0 and flags & 0x0400 and an:
        i = r.index(b"\0", 12) + 5
        for _ in range(an):
            _, ttl, ln = struct.unpack(">HIH", r[i + 4:i + 12])
            if ttl or any(r[i + 12:i + 12 + ln]):
                return "forwarded"
            i += 12 + ln
        return "local-null"
    return "forwarded"


def addr(s):
    host, port = s.rsplit(":", 1)
    return host, int(port)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    a, b = addr(sys.argv[1]), addr(sys.argv[2])
    random.seed(1)

    print("downloading today's lists...")
    nsfw, bypass, gambling = (download(n) for n in
                              ["nsfw", "doh-vpn-proxy-bypass", "gambling.medium"])
    always = (local("always.txt") | nsfw | bypass) - local("always-except.txt")
    focus = (local("custom.txt") | gambling) - local("allow.txt")
    focus_on = focus_now()

    def blocked_today(name):
        parts = name.split(".")
        for i in range(len(parts)):
            s = ".".join(parts[i:])
            if s in always or (focus_on and s in focus):
                return True
        return False

    names = list(EXTRA)
    for f in ["custom.txt", "always.txt", "always-except.txt"]:
        for d in sorted(local(f)):
            names += [d, "x." + d]
    for listed in [nsfw, bypass, gambling]:
        for d in random.sample(sorted(listed), SAMPLE):
            names += [d, "a.b." + d]

    jobs = []
    for name in names:
        for tname, t in TYPES.items():
            for edns in (False, True):
                # random case, the answer has to echo it back as sent
                cased = "".join(c.upper() if random.random() < 0.3 else c
                                for c in name)
                tcp = random.random() < 0.05
                jobs.append((name, cased, tname, query(cased, t, edns), edns, tcp))

    def run(job):
        name, cased, tname, msg, edns, tcp = job
        return ask(a, msg, tcp), ask(b, msg, tcp)

    print(f"{len(jobs)} queries, focus hours: {focus_on}")
    with ThreadPoolExecutor(32) as pool:
        results = list(pool.map(run, jobs))

    same = drifted = 0
    bad = []
    for (name, cased, tname, _, edns, tcp), (ra, rb) in zip(jobs, results):
        ka, kb = kind(ra, name), kind(rb, name)
        if ka == kb and (ka == "forwarded" or ra[2:] == rb[2:]):
            same += 1
        elif "forwarded" in (ka, kb) and (kb != "forwarded") == blocked_today(name):
            drifted += 1
        else:
            bad.append(f"{cased} {tname} edns={int(edns)} tcp={int(tcp)}: {ka} vs {kb}")

    print(f"{same} same, {drifted} only differ by list version, {len(bad)} different")
    for line in bad[:50]:
        print("  " + line)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
