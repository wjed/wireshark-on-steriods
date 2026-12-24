# Wiretrail demo case generator.
# Copyright 2026 the Wiretrail authors
# SPDX-License-Identifier: GPL-2.0-or-later
"""python generate.py --case silent-harbor --out <folder> [--scale 1.0]

Writes the captures (five for each case), case.json (what a case team would know on delivery) and truth.json
(what really happened, with packet numbers). The structure comes from the seed. TLS sessions
use fresh random keys on each run, so file hashes differ between runs.
"""
import argparse
import base64
import datetime as dt
import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import wave
import zipfile

import netgen as n
import numpy as np
from netgen import ACK, C2S, RST, S2C, SYN, Host
from scenarios import SCENARIOS, SITES

SECOND = 10**9
DAY = 86400 * SECOND


def when(text):
    return int(dt.datetime.fromisoformat(text).replace(tzinfo=dt.UTC).timestamp()) * SECOND


def iso(t_ns):
    return dt.datetime.fromtimestamp(t_ns / 1e9, dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def clock(text):
    h, m = text.split(":")
    return (int(h) * 3600 + int(m) * 60) * SECOND


class Case:
    def __init__(self, cfg, scale):
        self.c, self.scale = cfg, scale
        self.rng = random.Random(cfg["seed"])
        self.noise = np.random.default_rng(cfg["seed"]).bytes(80_000_000)
        self.tls = n.Tls()
        self.A = n.Capture("company-gateway")
        self.B = n.Capture("office-wifi")
        self.C = n.Capture("relay-eth0")
        self.D = n.Capture("home-wan")
        self.start, self.end = when(cfg["start"]), when(cfg["start"]) + cfg["days"] * DAY - 6 * 3600 * SECOND
        self.gw = Host(cfg["lan"] + "1", "00:00:5e:00:53:01")
        self.dns = Host(cfg["servers"] + "10", "00:00:5e:00:53:0a", cfg["prefix"] + "-DC-01")
        self.mail = Host(cfg["servers"] + "25", "00:00:5e:00:53:0b", cfg["prefix"] + "-MAIL-01")
        self.backup = Host(cfg["servers"] + "30", "00:00:5e:00:53:0c", cfg["prefix"] + "-BK-01")
        self.scanner = Host(cfg["servers"] + "50", "00:00:5e:00:53:0d", cfg["prefix"] + "-SCAN-01")
        self.ftp = Host(cfg["ftp"]["server"], "00:00:5e:00:53:0e", cfg["ftp"]["name"])
        lap = cfg["laptop"]
        self.laptop = Host(lap["ip"], lap["mac"], lap["name"], 128)
        self.stations = [self.laptop]
        for i in range(1, cfg["machines"]):
            address = 100 + i
            self.stations.append(Host(f"{cfg['lan']}{address}", f"00:00:5e:00:53:{0x20 + i:02x}",
                                      f"{cfg['prefix']}-WS-{i:02d}", 128))
        self.agents = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Fernbrowser/121.0.1",
                       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Tidebrowser/9.4",
                       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Fernbrowser/120.0.7"]
        prefixes = ["192.0.2.", "198.51.100.", "203.0.113."]
        taken = {cfg["wan"], cfg["home"]["ip"]}
        self.site_ip = {}
        for i, site in enumerate(SITES):
            self.site_ip[site] = f"{prefixes[i % 3]}{215 + i // 3}" if cfg["id"] == "silent-harbor" else f"{prefixes[i % 3]}{180 + i // 3}"
            assert self.site_ip[site] not in taken
        # Strangers on the internet must not happen to have an address that means something in the story.
        self.known = {cfg[k]["ip"] for k in ("download", "checkin", "upload", "forward", "mail", "news", "backup", "home")} | set(self.site_ip.values()) | \
            {cfg["wan"], cfg["updater_ip"], cfg["dns"]["ns"], cfg["call"]["server"], cfg["call"]["media"], "192.0.2.53", "192.0.2.123"}
        self.file = self.make_file()
        self.away = [when(x) for x in cfg["away"]]
        self.truth = []
        self.ports = {}

    # -- helpers ---------------------------------------------------------------------------

    def make_file(self):
        """The stolen file: a real zip that says inside that it is made up."""
        f = self.c["file"]
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
            stamp = (2025, 11, 14, 9, 30, 0)
            z.writestr(zipfile.ZipInfo("README.txt", stamp),
                       "SYNTHETIC DEMONSTRATION DATA. This is not a real design. The other files are random bytes.\r\n" * 20)
            parts = ["drawing_01.bin", "drawing_02.bin", "tolerances.bin", "test_results.bin"]
            left = f["size"] - 2600
            for i, name in enumerate(parts):
                size = left // len(parts)
                z.writestr(zipfile.ZipInfo(name, stamp), self.noise[i * 1000003:i * 1000003 + size])
        return out.getvalue()

    def port(self, host):
        value = self.ports.get(host.ip, 49152 + self.rng.randrange(9000)) + 1
        self.ports[host.ip] = value if value < 65500 else 49152
        return self.ports[host.ip]

    def outside(self, ip):
        """An outside server as the company's inside sees it: behind the gateway's hardware address."""
        return Host(ip, self.gw.mac, ttl=52)

    def routed(self, server):
        """A company server as the workstation side sees it."""
        return Host(server.ip, self.gw.mac, server.name, 63)

    def present(self, host, t):
        return host is not self.laptop or not (self.away[0] <= t <= self.away[1])

    def lookup(self, t, host, name, answers, tag=None, qtype="A", rcode=0, recurse=None, cap=None, resolver=None):
        """One DNS question and answer, and sometimes the resolver's own question outside."""
        cap = cap or self.A
        resolver = resolver or self.routed(self.dns)
        ident, sport = self.rng.getrandbits(16), self.port(host)
        cap.udp(t, host, resolver, sport, 53, n.dns_query(ident, name, qtype), tag)
        wait = 900_000
        if recurse:
            outer, oport = self.rng.getrandbits(16), self.port(self.dns)
            upstream = self.outside(recurse)
            wait = 24_000_000 + self.rng.randrange(9_000_000)
            cap.udp(t + 600_000, self.dns, upstream, oport, 53, n.dns_query(outer, name, qtype), tag and tag + ":resolver")
            cap.udp(t + wait - 300_000, upstream, self.dns, 53, oport,
                    n.dns_answer(outer, name, answers, qtype, rcode=rcode), tag and tag + ":resolver")
        cap.udp(t + wait, resolver, host, 53, sport, n.dns_answer(ident, name, answers, qtype, rcode=rcode), tag)
        return t + wait + 400_000

    def tcp(self, cap, t, client, server, dport, script, tag=None, **kw):
        kw.setdefault("loss", 0.0015)
        segments = n.tcp_session(self.rng, t, script, **kw)
        cap.play(0, client, server, self.port(client), dport, segments, tag)
        return segments

    def note(self, key, text, item, tag, t, serious=True, **more):
        self.truth.append({"key": key, "text": text, "item": item, "tag": tag, "time": iso(t), "serious": serious, **more})

    # -- ordinary company traffic ----------------------------------------------------------

    def workdays(self):
        for d in range(self.c["days"]):
            midnight = when(self.c["start"][:10] + "T00:00:00") + d * DAY
            yield d, midnight, dt.datetime.fromtimestamp(midnight / 1e9, dt.UTC).weekday() not in self.c["weekend"]

    def hours(self, host, midnight):
        """Working hours of one machine on one day."""
        r = random.Random(f"{self.c['seed']}{host.ip}{midnight}")
        return midnight + (7 * 3600 + r.randrange(5400)) * SECOND, midnight + (16 * 3600 + r.randrange(7200)) * SECOND

    def office_day(self):
        c, r = self.c, self.rng
        updater = self.outside(c["updater_ip"])
        for d, midnight, work in self.workdays():
            for host in self.stations:
                if not work:
                    continue
                on, off = self.hours(host, midnight)
                if self.present(host, on):
                    self.dhcp_lease(self.A, on, host, self.gw)
                    self.A.arp(on + 40_000_000, 1, host.mac, host.ip, b"\0" * 6, self.gw.ip)
                    self.A.arp(on + 40_400_000, 2, self.gw.mac, self.gw.ip, host.mac, host.ip)
                    self.lookup(on + SECOND, host, c["updater_name"], [c["updater_ip"]])
                t = on + r.randrange(c["updater"]) * SECOND
                while t < off:
                    if self.present(host, t) and t < self.end:
                        ask = n.http_request("GET", c["updater_name"], f"/v2/check?build=8841&id={host.name}", "BrightDesk-Updater/8.8")
                        reply = n.http_response(t, status="304 Not Modified", server="BrightDesk")
                        self.tcp(self.A, t, host, updater, 80, [(C2S, ask, 0), (S2C, reply, 0.004)], "harmless-updater", rtt=0.022)
                    t += (c["updater"] + r.randint(-3, 3)) * SECOND
                for h in range(int((off - on) / (3600 * SECOND))):
                    t = on + h * 3600 * SECOND + r.randrange(60) * SECOND
                    if self.present(host, t):
                        port = self.port(host)
                        self.A.udp(t, host, self.routed(self.dns), port, 123, n.ntp(3, t))
                        self.A.udp(t + 700_000, self.routed(self.dns), host, 123, port, n.ntp(4, t + 300_000, t))
        count = int(c["browse_sessions"] * self.scale)
        workdays = [m for _, m, work in self.workdays() if work]
        for i in range(count):
            host = r.choice(self.stations)
            on, off = self.hours(host, r.choice(workdays))
            t = on + int((off - on) * r.random())
            if not self.present(host, t) or t > self.end - 600 * SECOND:
                continue
            self.browse(self.A, t, host, r.choice(self.agents) if host is not self.laptop else c["laptop"]["browser"])
        for d, midnight, work in self.workdays():       # company email, in the clear inside the building
            if not work:
                continue
            for i in range(int(70 * self.scale) + 3):
                host = r.choice(self.stations)
                on, off = self.hours(host, midnight)
                t = on + int((off - on) * r.random())
                if self.present(host, t) and t < self.end:
                    self.send_mail(t, host)
        for host in self.stations[:12]:                 # plain web visits, with their own cookies
            for d, midnight, work in self.workdays():
                on, off = self.hours(host, midnight)
                t = on + int((off - on) * r.random())
                if work and host is not self.laptop and t < self.end:
                    self.news_visit(self.A, t, host, r.choice(self.agents), f"{c['news']['cookie'].split('=')[0]}={r.getrandbits(64):016x}")

    def dhcp_lease(self, cap, t, host, server, tag=None):
        xid = self.rng.getrandbits(32)
        nobody, everyone = Host("0.0.0.0", host.mac), Host("255.255.255.255", b"\xff" * 6)
        cap.udp(t, nobody, everyone, 68, 67, n.dhcp(1, 3, xid, host.mac, host.name, asked=host.ip), tag)
        cap.udp(t + 6_000_000, server, Host(host.ip, host.mac), 67, 68, n.dhcp(2, 5, xid, host.mac, yours=host.ip, server=server.ip), tag)

    def browse(self, cap, t, host, agent, resolver=None, outside=None):
        r = self.rng
        site = r.choice(SITES)
        ip = self.site_ip[site]
        server = (outside or self.outside)(ip)
        t = self.lookup(t, host, site, [ip], recurse=None if resolver or r.random() > .12 else "192.0.2.53", cap=cap, resolver=resolver)
        exchange = []
        for _ in range(r.randint(1, 5)):
            size = int(min(r.lognormvariate(9.2, 1.1), 120_000))
            start = r.randrange(60_000_000)
            exchange += [(C2S, self.noise[start:start + r.randint(300, 1400)], r.random() * 2),
                         (S2C, self.noise[start:start + size], 0.02 + r.random() * 0.08)]
        profile = "browser-b" if "Tide" in agent else "browser-a"
        self.tcp(cap, t, host, server, 443, self.tls.session(profile, site, exchange), rtt=0.01 + r.random() * 0.05)

    def news_visit(self, cap, t, host, agent, cookie, tag=None, resolver=None, outside=None):
        news = self.c["news"]
        t = self.lookup(t, host, news["host"], [news["ip"]], cap=cap, resolver=resolver)
        page = ("<html><title>Today</title><body>" + "Synthetic demonstration page. " * 180 + "</body></html>").encode()
        script = []
        for path in ("/", "/local", "/tides"):
            script += [(C2S, n.http_request("GET", news["host"], path, agent, cookie), 0.8), (S2C, n.http_response(t, page), 0.03)]
        self.tcp(cap, t, host, (outside or self.outside)(news["ip"]), 80, script, tag)

    def send_mail(self, t, host):
        c, r = self.c, self.rng
        sender = f"{host.name.lower()}@{c['domain']}"
        to = f"{r.choice(self.stations).name.lower()}@{c['domain']}"
        subject = r.choice(["Parts order", "Lunch on Thursday", "Meeting notes", "Test bench booking", "Invoice question", "Shift plan"])
        body = (f"From: <{sender}>\r\nTo: <{to}>\r\nSubject: {subject}\r\nMessage-ID: <{r.getrandbits(60):x}@{c['domain']}>\r\n"
                f"Date: {n.http_date(t)}\r\n\r\n" + "This is a synthetic message for a demonstration.\r\n" * r.randint(3, 30) + ".\r\n").encode()
        script = [(S2C, f"220 {self.mail.name} ESMTP\r\n".encode(), 0.01), (C2S, f"EHLO {host.name}\r\n".encode(), 0),
                  (S2C, b"250 OK\r\n", 0), (C2S, f"MAIL FROM:<{sender}>\r\n".encode(), 0), (S2C, b"250 OK\r\n", 0),
                  (C2S, f"RCPT TO:<{to}>\r\n".encode(), 0), (S2C, b"250 OK\r\n", 0), (C2S, b"DATA\r\n", 0),
                  (S2C, b"354 Go ahead\r\n", 0), (C2S, body, 0), (S2C, b"250 Queued\r\n", 0), (C2S, b"QUIT\r\n", 0), (S2C, b"221 Bye\r\n", 0)]
        self.tcp(self.A, t, host, self.routed(self.mail), 25, script, rtt=0.001)

    def nightly(self):
        c, r = self.c, self.rng
        vault = self.outside(c["backup"]["ip"])
        for d, midnight, _ in self.workdays():
            t = midnight + clock(c["backup"]["at"]) + r.randrange(40) * SECOND
            if t < self.end and self.start < t:
                size = int(c["backup"]["mb"] * 1e6 * self.scale * (0.97 + r.random() * 0.06))
                size = max(size, 4_000_000)
                t = self.lookup(t, self.dns, c["backup"]["name"], [c["backup"]["ip"]], resolver=self.outside("192.0.2.53"))
                data = self.noise[:size]
                script = self.tls.session("service", c["backup"]["name"], [(C2S, data, 0.02), (S2C, b"ok" * 40, 0.05)])
                self.tcp(self.A, t, self.backup, vault, 443, script, "harmless-backup", rtt=0.02, rate=9e6)
            t = midnight + clock(c["it_scan"]["at"])
            if self.start < t < self.end:
                self.port_scan(t, self.scanner, [h.at(hw=self.gw.mac) for h in self.stations],
                               [20 + 7 * i for i in range(c["it_scan"]["ports"])], "harmless-it-scan", gap=0.02)
        self.note("lookalike-updater", "A software updater on many machines checks in at a fixed interval", "A", "harmless-updater", self.start, False)
        self.note("lookalike-backup", "A nightly backup sends the same amount at the same hour", "A", "harmless-backup", self.start, False)
        self.note("lookalike-scanner", "The IT team's scanner runs every night", "A", "harmless-it-scan", self.start, False)

    def port_scan(self, t, source, targets, ports, tag, gap=0.05, alive=None):
        for target in targets:
            for port in ports:
                sport, seq = self.port(source), self.rng.getrandbits(32)
                self.A.tcp(t, source, target, sport, port, SYN, seq, 0, tag=tag)
                state = "closed" if alive is None else alive.get(target.ip, {}).get(port, "closed" if target.ip in alive else "gone")
                if state == "gone":                     # nobody answers, so the scanner asks once more
                    self.A.tcp(t + SECOND, source, target, sport, port, SYN, seq, 0, tag=tag)
                if state == "closed":
                    self.A.tcp(t + 700_000, target, source, port, sport, RST | ACK, 0, seq + 1, tag=tag)
                elif state == "open":
                    answer = self.rng.getrandbits(32)
                    self.A.tcp(t + 700_000, target, source, port, sport, SYN | ACK, answer, seq + 1, tag=tag)
                    self.A.tcp(t + 1_100_000, source, target, sport, port, RST, seq + 1, 0, tag=tag)
                t += int(gap * SECOND * (0.5 + self.rng.random()))
        return t

    # -- what really happened ----------------------------------------------------------------

    def story(self):
        c, r, lap = self.c, self.rng, self.laptop
        cookie = c["news"]["cookie"]
        for offset in (0, 1, 3, 7):                     # the laptop's own web visits at work
            t = when(c["start"][:10] + "T09:12:00") + offset * DAY + r.randrange(3000) * SECOND
            if self.present(lap, t) and t < self.end:
                self.news_visit(self.A, t, lap, c["laptop"]["browser"], cookie, "laptop-cookie")

        # 1. The fake update
        d = c["download"]
        t = when(d["at"])
        at = self.lookup(t, lap, d["host"], [d["ip"]], "download", recurse="192.0.2.53")
        body = (b"MZ" + b"SYNTHETIC DEMONSTRATION FILE. NOT A PROGRAM. ").ljust(512, b"\0") + self.noise[:d["size"] - 512]
        script = [(C2S, n.http_request("GET", d["host"], d["path"], c["laptop"]["browser"]), 0.02),
                  (S2C, n.http_response(at, body, "application/octet-stream"), 0.05)]
        self.tcp(self.A, at, lap, self.outside(d["ip"]), 80, script, "download", rtt=0.06, rate=1.4e6)
        self.note("download", f"{lap.name} downloads a program from {d['host']}", "A", "download", t, sha256=hashlib.sha256(body).hexdigest())

        # 2. The check-ins, wherever the laptop is
        k = c["checkin"]
        t = when(k["from"])
        self.lookup(t - SECOND, lap, k["host"], [k["ip"]], "checkin", recurse="192.0.2.53")
        visit = c["office_visit"]
        office_lap, office_gw = lap.at(c["laptop"]["office_ip"], n.mac(c["laptop"]["office_mac"])), Host(c["office"] + "1", "00:00:5e:00:53:f0")
        self.office_lap, self.office_gw = office_lap, office_gw
        beat = 0
        while t < self.end:
            in_office = when(visit["join"]) + 60 * SECOND < t < when(visit["to"])
            if self.present(lap, t) or in_office:
                status = json.dumps({"id": lap.name, "n": beat, "state": "idle"}).encode()
                script = self.tls.session(c["laptop"]["agent"], k["host"],
                                          [(C2S, n.http_request("POST", k["host"], "/v1/hello", "sync/2.1", body=status), 0.002),
                                           (S2C, n.http_response(t, b'{"next":%d}' % k["every"], "application/json"), 0.01)])
                if in_office:
                    self.tcp(self.B, t, office_lap, Host(k["ip"], office_gw.mac, ttl=50), 443, script, "office-checkin", rtt=0.05)
                else:
                    self.tcp(self.A, t, lap, self.outside(k["ip"]), 443, script, "checkin", rtt=0.045)
            beat += 1
            t = when(k["from"]) + int(beat * k["every"] * SECOND + r.uniform(-k["jitter"], k["jitter"]) * SECOND)
        self.note("checkin", f"{lap.name} contacts {k['host']} every {k['every']} seconds, give or take {k['jitter']}", "A", "checkin", when(k["from"]))

        # 3. The scan and the file server
        s = c["scan"]
        t = when(s["at"])
        base = c["servers"]
        alive = {h.ip: {} for h in (self.dns, self.mail, self.backup, self.scanner, self.ftp)}
        for h, ports in ((self.ftp, [21, 445]), (self.mail, [80]), (self.dns, [445, 139])):
            alive[h.ip] = {p: "open" for p in ports}
        targets = [Host(f"{base}{i}", self.gw.mac, ttl=63) for i in range(1, s["hosts"] + 1)]
        done = self.port_scan(t, lap, targets, s["ports"], "scan", 0.12, alive)
        self.note("scan", f"{lap.name} scans the server network", "A", "scan", t)
        f, name = c["ftp"], c["file"]["name"]
        t = done + 95 * SECOND
        server = self.routed(self.ftp)
        p1, p2 = 50021, 50022
        listing = f"-rw-r--r-- 1 eng eng {len(self.file)} Nov 14 09:30 {name}\r\n-rw-r--r-- 1 eng eng 18211 Oct 02 11:02 readme.txt\r\n".encode()
        octets = self.ftp.ip.replace(".", ",")

        def pasv(port):
            return f"227 Entering Passive Mode ({octets},{port >> 8},{port & 255})\r\n".encode()
        rate = 12e6
        transfer = len(self.file) / rate + 1
        script = [(S2C, f"220 {self.ftp.name} FTP ready\r\n".encode(), 0.01), (C2S, f"USER {f['user']}\r\n".encode(), 0.4),
                  (S2C, b"331 Password required\r\n", 0), (C2S, f"PASS {f['password']}\r\n".encode(), 0.3), (S2C, b"230 Logged in\r\n", 0),
                  (C2S, b"TYPE I\r\n", 0.2), (S2C, b"200 Type set\r\n", 0), (C2S, b"CWD /engineering/designs\r\n", 0.2), (S2C, b"250 OK\r\n", 0),
                  (C2S, b"PASV\r\n", 0.2), (S2C, pasv(p1), 0), (C2S, b"LIST\r\n", 0.1), (S2C, b"150 Here it comes\r\n", 0),
                  (S2C, b"226 Done\r\n", 0.4), (C2S, b"PASV\r\n", 2.0), (S2C, pasv(p2), 0), (C2S, f"RETR {name}\r\n".encode(), 0.1),
                  (S2C, b"150 Opening data connection\r\n", 0), (S2C, b"226 Transfer complete\r\n", transfer), (C2S, b"QUIT\r\n", 1), (S2C, b"221 Bye\r\n", 0)]
        control = self.tcp(self.A, t, lap, server, 21, script, "ftp-login", rtt=0.002)
        starts = {bytes(s[5][:4]): s[0] for s in control if s[5][:4] in (b"LIST", b"RETR")}
        self.tcp(self.A, starts[b"LIST"] - 40_000_000, lap, server, p1, [(S2C, listing, 0.05)], "ftp-data", rtt=0.002)
        self.tcp(self.A, starts[b"RETR"] - 40_000_000, lap, server, p2, [(S2C, self.file, 0.05)], "ftp-data", rtt=0.002, rate=rate)
        self.note("password", f"{lap.name} logs in to {f['server']} over FTP with the password in the clear", "A", "ftp-login", t)
        self.note("ftp-file", f"{lap.name} copies {name} from the file server", "A", "ftp-data", starts[b"RETR"],
                  sha256=hashlib.sha256(self.file).hexdigest())

        # 4. The upload, and data hidden in DNS
        u = c["upload"]
        t = when(u["at"])
        at = self.lookup(t, lap, u["host"], [u["ip"]], "upload", recurse="192.0.2.53")
        ask = n.http_request("POST", u["host"], "/in/8c21", "sync/2.1", body=self.file, kind="application/zip",
                             extra=f"X-File-Name: {name}\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n")
        script = self.tls.session(c["laptop"]["agent"], u["host"], [(C2S, ask, 0.01), (S2C, n.http_response(at, b"stored\n", "text/plain"), 0.05)], log=True)
        segments = n.tcp_session(r, at, script, rtt=0.06, rate=u["rate"], loss=0.0004)
        sport = self.port(lap)
        self.A.play(0, lap, self.outside(u["ip"]), sport, 443, segments, "upload")
        relay = Host(u["ip"], "00:00:5e:00:53:80")
        relay_gw = n.mac("00:00:5e:00:53:81")
        self.relay, self.relay_gw = relay, relay_gw
        self.C.play(21_000_000, Host(c["wan"], relay_gw, ttl=115), relay, 40000 + sport % 20000, 443, segments, "relay-in")
        self.note("upload", f"{lap.name} uploads {len(self.file)} bytes to {u['host']}", "A", "upload", t, bytes=len(self.file))
        self.note("relay-in", "The relay receives the file", "C", "relay-in", t, sha256=hashlib.sha256(self.file).hexdigest())
        q = c["dns"]
        t = first = when(q["at"])
        for i in range(q["count"]):
            chunk = base64.b32encode(self.file[4000 + i * 34:4034 + i * 34]).decode().rstrip("=").lower()
            name32 = f"{chunk[:50]}.{i:04x}.{q['domain']}"
            self.lookup(t, lap, name32, ["ok"] if q["qtype"] == "TXT" else ["192.0.2.1"], "dns-hidden", q["qtype"], recurse=q["ns"])
            t += int(r.uniform(2.0, 6.5) * SECOND)
        self.note("dns-hidden", f"{lap.name} sends data inside lookups under {q['domain']}", "A", "dns-hidden", first)

        # 5. The relay passes the file on
        w = c["forward"]
        t = n.end_of(segments) + w["after"] * SECOND
        dest = Host(w["ip"], relay_gw, ttl=49)
        t = self.lookup(t, relay, w["host"], [w["ip"]], "relay-out", cap=self.C, resolver=Host("192.0.2.53", relay_gw, ttl=55))
        ask = n.http_request("POST", w["host"], "/d/41", "relayd/0.9", body=self.file, kind="application/zip",
                             extra=f"Content-Disposition: attachment; filename=\"{c['file']['name']}\"\r\n")
        script = self.tls.session("server-tool", w["host"], [(C2S, ask, 0.01), (S2C, n.http_response(t, b"ok\n", "text/plain"), 0.03)], log=True)
        self.tcp(self.C, t, relay, dest, 443, script, "relay-out", rtt=0.03, rate=8e6)
        self.note("relay-out", f"The relay passes the same file on to {w['host']}", "C", "relay-out", t, sha256=hashlib.sha256(self.file).hexdigest())

    def shared_office(self):
        c, r = self.c, self.rng
        v = c["office_visit"]
        start, end, gw, lap = when(v["from"]), when(v["to"]), self.office_gw, self.office_lap
        out = lambda ip: Host(ip, gw.mac, ttl=51)
        guests = [Host(f"{c['office']}{120 + i}" if f"{c['office']}{120 + i}" != lap.ip else f"{c['office']}250",
                       bytes([r.choice([0x2, 0x6, 0xA, 0xE]) | r.randrange(16) << 4]) + r.randbytes(5),
                       r.choice(["phone", "tablet", "laptop"]) + f"-{i:02d}", 64) for i in range(v["devices"])]
        for g in guests:
            on = start + r.randrange(int((end - start) * .6 / SECOND)) * SECOND
            self.dhcp_lease(self.B, on, g, gw)
            for _ in range(int(26 * self.scale) + 4):
                t = on + int((end - on) * r.random())
                self.browse(self.B, t, g, r.choice(self.agents), resolver=gw, outside=out)
            for _ in range(2):                          # other people's readable traffic: must stay hidden
                t = on + int((end - on) * r.random())
                self.news_visit(self.B, t, g, r.choice(self.agents), f"{c['news']['cookie'].split('=')[0]}={r.getrandbits(64):016x}",
                                "bystander", resolver=gw, outside=out)
        join = when(v["join"])
        self.dhcp_lease(self.B, join, lap, gw, "office-join")
        for i in range(4):                              # the laptop asks for the time; that gives the clock away
            t = join + (3 + i * 1800) * SECOND
            if t < end:
                port = self.port(lap)
                self.B.udp(t, lap, out("192.0.2.123"), port, 123, n.ntp(3, t), "office-ntp")
                self.B.udp(t + 31_000_000, out("192.0.2.123"), lap, 123, port, n.ntp(4, t + 16_000_000, t), "office-ntp")
        self.lookup(join + 5 * SECOND, lap, c["checkin"]["host"], [c["checkin"]["ip"]], "office-checkin", cap=self.B, resolver=gw)
        self.news_visit(self.B, join + 400 * SECOND, lap, c["laptop"]["browser"], c["news"]["cookie"], "office-cookie", resolver=gw, outside=out)
        for _ in range(9):
            self.browse(self.B, join + r.randrange(int((end - join) / SECOND)) * SECOND, lap, c["laptop"]["browser"], resolver=gw, outside=out)
        self.note("same-laptop", f"{lap.name} joins the shared office Wi-Fi with another hardware address", "B", "office-join", join,
                  macs=[c["laptop"]["mac"], c["laptop"]["office_mac"]])
        self.note("office-checkin", "The check-ins go on from the shared office", "B", "office-checkin", join)

        m = c["mail"]
        t = first = when(m["at"])
        t = self.lookup(t, lap, m["host"], [m["ip"]], "webmail", cap=self.B, resolver=gw)
        agent, session = c["laptop"]["browser"], f"sid={r.getrandbits(96):024x}"
        form = "application/x-www-form-urlencoded"
        border = "----form7d81c2"
        attach = (f"--{border}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{c['file']['name']}\"\r\n"
                  "Content-Type: application/zip\r\n\r\n").encode() + self.file + f"\r\n--{border}--\r\n".encode()
        page = b"<html><body>Synthetic demonstration mailbox.</body></html>"
        script = [(C2S, n.http_request("GET", m["host"], "/", agent), 0.1), (S2C, n.http_response(t, page), 0.03),
                  (C2S, n.http_request("POST", m["host"], "/login", agent, body=f"user={m['user']}&password={m['password']}".encode(), kind=form), 9),
                  (S2C, n.http_response(t + 9 * SECOND, page, extra=f"Set-Cookie: {session}\r\n"), 0.05),
                  (C2S, n.http_request("POST", m["host"], "/compose/attach", agent, session, attach, f"multipart/form-data; boundary={border}"), 31),
                  (S2C, n.http_response(t + 60 * SECOND, b"attached", "text/plain"), 0.1),
                  (C2S, n.http_request("POST", m["host"], "/compose/send", agent, session,
                                       f"to={m['to'].replace('@', '%40')}&subject=as+agreed&body=files+attached".encode(), form), 12),
                  (S2C, n.http_response(t + 80 * SECOND, b"sent", "text/plain"), 0.05)]
        segments = self.tcp(self.B, t, lap, out(m["ip"]), 80, script, "webmail", rtt=0.028, rate=4.2e6)
        self.note("webmail", f"Someone logs in to web mail as {m['user']} and sends the same file to {m['to']}", "B", "webmail", first,
                  sha256=hashlib.sha256(self.file).hexdigest())
        self.phone_call(n.end_of(segments) + c["call"]["after"] * SECOND, lap, out)

    def phone_call(self, t, lap, out):
        c = self.c["call"]
        r = self.rng
        server, media = out(c["server"]), out(c["media"])
        call_id = f"{r.getrandbits(80):020x}@{lap.ip}"
        a = f"<sip:{c['from']}@{c['domain']}>;tag={r.getrandbits(32):08x}"
        b, btag = f"<sip:{c['to']}@{c['domain']}>", f";tag={r.getrandbits(32):08x}"
        lport, rport = 16402, 28044

        def sdp(ip, port):
            return (f"v=0\r\no=- 3981 1 IN IP4 {ip}\r\ns=call\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
                    "a=rtpmap:0 PCMU/8000\r\na=ptime:20\r\na=sendrecv\r\n")

        def message(first, seq, method, body="", to=b + btag, sender=a):
            head = (f"{first}\r\nVia: SIP/2.0/UDP {lap.ip}:5060;branch=z9hG4bK{seq}{method}\r\nFrom: {sender}\r\nTo: {to}\r\nCall-ID: {call_id}\r\n"
                    f"CSeq: {seq} {method}\r\nContact: <sip:{c['from']}@{lap.ip}>\r\nMax-Forwards: 70\r\n")
            if body:
                head += "Content-Type: application/sdp\r\n"
            return (head + f"Content-Length: {len(body)}\r\n\r\n{body}").encode()
        uri = f"sip:{c['to']}@{c['domain']}"
        put = lambda at, up, data: self.B.udp(at, *((lap, server) if up else (server, lap)), 5060, 5060, data, "call")
        put(t, True, message(f"INVITE {uri} SIP/2.0", 1, "INVITE", sdp(lap.ip, lport), to=b))
        put(t + 40_000_000, False, message("SIP/2.0 100 Trying", 1, "INVITE", to=b))
        put(t + 300_000_000, False, message("SIP/2.0 180 Ringing", 1, "INVITE"))
        up = t + 6 * SECOND
        put(up, False, message("SIP/2.0 200 OK", 1, "INVITE", sdp(media.ip, rport)))
        put(up + 20_000_000, True, message(f"ACK {uri} SIP/2.0", 1, "ACK"))
        voice = speech(c.get("voice") or [("This is a demonstration recording. It is computer speech. Nobody is speaking on this line. "
                        "The names, the numbers and the companies in this case are made up."),
                        ("This is the other side of the demonstration call. This audio was generated by a computer "
                        "for a software demonstration. End of recording.")], c["seconds"])
        for way, (src, dst, sport, dport) in enumerate([(lap, media, lport, rport), (media, lap, rport, lport)]):
            seq, stamp, ssrc = r.getrandbits(15), r.getrandbits(31), r.getrandbits(32)
            for i in range(c["seconds"] * 50):
                head = n.struct.pack("!BBHII", 0x80, 0x80 if i == 0 else 0, seq + i & 0xFFFF, stamp + i * 160 & 0xFFFFFFFF, ssrc)
                self.B.udp(up + 60_000_000 + i * 20_000_000 + r.randrange(900_000) + way * 7_000_000, src, dst, sport, dport,
                           head + voice[way][i * 160:i * 160 + 160], "call")
        over = up + c["seconds"] * SECOND
        put(over, True, message(f"BYE {uri} SIP/2.0", 2, "BYE"))
        put(over + 30_000_000, False, message("SIP/2.0 200 OK", 2, "BYE"))
        self.note("call", f"A {c['seconds']}-second internet phone call from {c['from']} to {c['to']}", "B", "call", t, seconds=c["seconds"])

    def relay_and_home(self):
        c, r = self.c, self.rng
        relay, home = self.relay, Host(c["home"]["ip"], "00:00:5e:00:53:a0")
        home_gw = n.mac("00:00:5e:00:53:a1")
        out = lambda ip: Host(ip, home_gw, ttl=54)
        contact = when(c["upload"]["at"]) + int(c["home"]["delay"] * SECOND)
        visits = [contact] + [when(c["home"]["from"]) + int(h * 3600 * SECOND) for h in (14.2, 37.7, 40.1, 63.9, 88.4, 112.5)]
        c_from, c_to = when(c["relay"]["from"]), when(c["relay"]["to"])
        for t in visits:
            host = c["upload"]["host"]
            script = self.tls.session("browser-b", host, [(C2S, n.http_request("GET", host, "/status?last=1", self.agents[1]), 0.01),
                                                          (S2C, n.http_response(t, b'{"incoming":1,"stored":0}', "application/json"), 0.03)], log=True)
            segments = n.tcp_session(r, t, script, rtt=0.05)
            tag = "home-contact" if t == contact else "home-visit"
            sport = self.port(home)
            self.D.play(0, home, out(relay.ip), sport, 443, segments, tag)
            if c_from < t < c_to:
                self.C.play(18_000_000, home.at(hw=self.relay_gw, ttl=54), relay, sport, 443, segments, tag)
        self.note("home-contact", f"The home connection contacts the relay {c['home']['delay']} seconds after the upload starts", "D", "home-contact", contact)
        resolver = out("192.0.2.53")
        a, b = when(c["home"]["from"]), when(c["home"]["to"])
        for _ in range(int(700 * self.scale) + 60):
            self.browse(self.D, a + int((b - a) * r.random()), home, r.choice(self.agents), resolver=resolver, outside=out)
        self.D.udp(b - 2 * SECOND, home, resolver, 50111, 53, n.dns_query(7, SITES[0]), "home-last")
        # The relay's own background: probes from the internet and other people's files.
        for _ in range(int(2600 * self.scale) + 100):
            t = c_from + int((c_to - c_from) * r.random())
            other = Host(f"{r.choice(['192.0.2.', '198.51.100.', '203.0.113.'])}{r.randrange(1, 254)}", self.relay_gw, ttl=r.randrange(40, 60))
            if other.ip in self.known:
                continue
            port, sport, seq = r.choice([22, 23, 80, 8080, 3389, 5900]), r.randrange(1024, 65000), r.getrandbits(32)
            self.C.tcp(t, other, relay, sport, port, SYN, seq, 0)
            self.C.tcp(t + 60_000, relay, other, port, sport, RST | ACK, 0, seq + 1)
        for _ in range(int(260 * self.scale) + 20):
            t = c_from + int((c_to - c_from) * r.random())
            other = Host(f"198.51.100.{r.randrange(120, 190)}", self.relay_gw, ttl=57)
            if other.ip in self.known:
                continue
            size = int(min(r.lognormvariate(10, 1.2), 600_000))
            self.tcp(self.C, t, other, relay, 443, self.tls.session("browser-a", "files.tidewater-relay.example" if c["id"] == "silent-harbor" else c["upload"]["host"],
                     [(C2S, self.noise[:size], 0.05), (S2C, self.noise[:400], 0.05)]))
        t = c_to - 10 * SECOND                          # the capture stops in the middle of this packet
        self.C.udp(t, relay, Host("192.0.2.53", self.relay_gw), 40404, 53, n.dns_query(9, "status." + c["forward"]["host"].split(".", 1)[1]), "last-packet")


def speech(texts, seconds):
    """Computer speech from Windows or macOS, as 8 kHz mu-law. Falls back to tones on other systems."""
    out = []
    for i, text in enumerate(texts):
        rate, samples = 8000, None
        folder = tempfile.mkdtemp(prefix="wiretrail-tts-")
        try:
            path = os.path.join(folder, "s.wav")
            command = ("Add-Type -AssemblyName System.Speech; $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
                       "$f = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(8000,'Sixteen','Mono'); "
                       f"$s.Rate = -2; $s.SetOutputToWaveFile('{path}', $f); $s.Speak('{text}'); $s.Dispose()")
            if sys.platform == "darwin":
                subprocess.run(["say", "-o", path, "--data-format=LEI16@8000", text], check=True, capture_output=True, timeout=90)
            else:
                subprocess.run(["powershell", "-NoProfile", "-Command", command], check=True, capture_output=True, timeout=90)
            with wave.open(path) as w:
                samples = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16)
        except (OSError, subprocess.SubprocessError):
            t = np.arange(rate * 6) / rate
            samples = (np.sin(2 * np.pi * (440 + 110 * i) * t) * 6000).astype(np.int16)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        track = np.zeros(seconds * rate, dtype=np.int16)
        start = rate * (1 + 16 * i)                     # they take turns
        piece = samples[:max(0, len(track) - start)]
        track[start:start + len(piece)] = piece
        out.append(n.ulaw(track))
    return out


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 22):
            digest.update(block)
    return digest.hexdigest()


def build(case_id, out, scale=1.0, log=print):
    cfg = SCENARIOS[case_id]
    if cfg.get("script") == "heist":
        import heist
        return heist.build(cfg, out, scale, log)
    began = time.time()
    os.makedirs(out, exist_ok=True)
    case = Case(cfg, scale)
    for step in (case.office_day, case.nightly, case.story, case.shared_office, case.relay_and_home):
        step()
        log(f"  {step.__name__}: {time.time() - began:.0f} s")
    begin, end = case.start, case.end
    case.A.packets = [p for p in case.A.packets if begin <= p[0] <= end]
    names = {"A": "A_company-gateway.pcapng", "B": "B_shared-office-wifi.pcapng", "C": "C_relay-server.pcapng",
             "D": "D_home-connection.pcapng", "E": "E_company-gateway-copy.pcapng"}
    tags, stats = {}, {}
    slow = cfg["office_visit"]["clock_slow"]
    for key, cap, extra in (("A", case.A, {}), ("B", case.B, {"clock_error_ns": -slow * SECOND}),
                            ("C", case.C, {"secrets": case.tls.keys(), "cut_last": 38}), ("D", case.D, {})):
        tags[key] = cap.finish()
        path = os.path.join(out, names[key])
        cap.write(path, hardware="Wiretrail demo generator", comment="SYNTHETIC DEMONSTRATION DATA", **extra)
        stats[key] = {"file": names[key], "packets": len(cap.packets), "bytes": os.path.getsize(path),
                      "first": iso(cap.packets[0][0]), "last": iso(cap.packets[-1][0])}
        log(f"  {key}: {stats[key]['packets']:,} packets, {stats[key]['bytes'] / 1e6:.0f} MB, {time.time() - began:.0f} s")
    shutil.copyfile(os.path.join(out, names["A"]), os.path.join(out, names["E"]))
    stats["E"] = dict(stats["A"], file=names["E"])
    home_end = when(cfg["authority"]["home_end"])
    sealed = sum(1 for p in case.D.packets if p[0] >= home_end)
    for entry in case.truth:
        numbers = tags[entry["item"]].get(entry.pop("tag"), [])
        entry["count"] = len(numbers)
        entry["packets"] = numbers if len(numbers) <= 400 else numbers[:200] + numbers[-200:]
    truth = {"case": cfg["id"], "seed": cfg["seed"], "scale": scale, "items": stats, "events": case.truth,
             "laptop": cfg["laptop"]["name"], "clock_correction_seconds": {"B": slow}, "sealed": {"D": sealed},
             "bystander_packets": len(tags["B"].get("bystander", [])), "stolen_file_sha256": hashlib.sha256(case.file).hexdigest(),
             "cut_off": {"C": True}, "duplicates": {"E": "A"}}
    d = cfg["start"][:10]
    last = iso(end - SECOND)[:10]
    lap = cfg["laptop"]
    visit = cfg["office_visit"]["from"][:10]
    order_end = (dt.date.fromisoformat(visit) + dt.timedelta(days=29)).isoformat()
    sums = {k: file_sha256(os.path.join(out, names[k])) for k in "ABCD"}
    delivery = {"timeNote": "All places in this case keep UTC, so the times on screen are also local times.", "id": cfg["id"], "name": cfg["name"], "summary": cfg["summary"], "question": cfg["question"], "items": [
        {"letter": "A", "file": names["A"], "title": "Company gateway", "collectedBy": "Kowalski, field team" if case_id == "silent-harbor" else "Adeyemi, field team",
         "where": f"{cfg['company']}, main gateway", "how": "Mirror port on the gateway, provided by the company's IT team",
         "authority": {"type": "consent", "reference": "Consent form 1 (synthetic)", "start": d + "T00:00:00Z", "end": last + "T23:59:59Z", "content": True}},
        {"letter": "B", "file": names["B"], "title": "Shared office Wi-Fi", "collectedBy": "Ostrander, field team", "where": "Shared office, second floor",
         "how": "Access point's wired side", "authority": {"type": "wiretap", "reference": "Order 26-0117 (synthetic)", "start": visit + "T00:00:00Z",
         "end": order_end + "T00:00:00Z", "content": True, "devices": [lap["office_mac"]]}},
        {"letter": "C", "file": names["C"], "title": "Relay server", "collectedBy": "Ostrander, field team", "where": "Rented server at a hosting company",
         "how": "Capture files and TLS keys found on the server's disk", "authority": {"type": "warrant", "reference": "Warrant 26-0121 (synthetic)",
         "start": cfg["relay"]["from"] + "Z", "end": cfg["relay"]["to"] + "Z", "content": True}},
        {"letter": "D", "file": names["D"], "title": "Home connection", "collectedBy": "Provider delivery", "where": "Internet provider",
         "how": "Provider's collection device", "authority": {"type": "pen-register", "reference": "Order 26-0119 (synthetic)", "start": cfg["home"]["from"][:10] + "T00:00:00Z",
         "end": cfg["authority"]["home_end"] + "Z", "content": False}},
        {"letter": "E", "file": names["E"], "title": "Company gateway, second delivery", "collectedBy": "Kowalski, field team" if case_id == "silent-harbor" else "Adeyemi, field team",
         "where": f"{cfg['company']}, main gateway", "how": "Sent again by the company's IT team",
         "authority": {"type": "consent", "reference": "Consent form 1 (synthetic)", "start": d + "T00:00:00Z", "end": last + "T23:59:59Z", "content": True}}]}
    for item in delivery["items"]:                       # the hash the collector wrote down; the provider gave none for item D
        if item["letter"] in "ABC":
            item["sha256"] = sums[item["letter"]]
    for name, data in (("truth.json", truth), ("case.json", delivery)):
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
    case.tls.close()
    log(f"  done in {time.time() - began:.0f} s")
    return truth


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", default="silent-harbor", choices=sorted(SCENARIOS))
    parser.add_argument("--out", required=True)
    parser.add_argument("--scale", type=float, default=1.0, help="less ordinary traffic, for quick tests")
    options = parser.parse_args()
    build(options.case, options.out, options.scale)
