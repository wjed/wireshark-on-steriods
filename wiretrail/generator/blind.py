# Wiretrail: attacks of many strengths, to measure what the detectors miss. All of it is generated.
# Copyright 2026 the Wiretrail authors
# SPDX-License-Identifier: GPL-2.0-or-later
"""python blind.py <folder> [second]

Writes one small capture for each variant and blind.json with what is in it: which detector could have
seen it, and whether a person would expect that. The detectors were not adjusted to these files.
"""
import base64
import json
import os
import random
import sys

import netgen as n
from netgen import ACK, C2S, RST, S2C, SYN, Host

S = 10**9
T0 = 1_775_000_000 * S - (1_775_000_000 * S) % (86400 * S) + 8 * 3600 * S
GW = "00:00:5e:00:53:01"
BAD = Host("10.30.0.66", "00:00:5e:00:53:66", "OFFICE-66", 128)
EVIL = "198.51.100.66"
NOISE = random.Random(5).randbytes(24_000_000)


class Net:
    """A quiet office for some days: ten computers that browse, and one that does something else as well."""

    def __init__(self, seed, days=4):
        self.r, self.cap, self.days, self.ports = random.Random(seed), n.Capture("office"), days, {}
        self.gw, self.dns = Host("10.30.0.1", GW), Host("10.30.0.10", "00:00:5e:00:53:10", "OFFICE-DC")
        self.pcs = [Host(f"10.30.0.{100 + i}", f"00:00:5e:00:53:{0x80 + i:02x}", f"OFFICE-{100 + i}", 128) for i in range(10)] + [BAD]
        for d in range(days):
            for h in self.pcs:
                t = T0 + d * 86400 * S + self.r.randrange(3600) * S
                self.cap.udp(t, Host("0.0.0.0", h.mac), Host("255.255.255.255", b"\xff" * 6), 68, 67, n.dhcp(1, 3, self.r.getrandbits(32), h.mac, h.name, asked=h.ip))
                for _ in range(7):
                    u, site = t + self.r.randrange(60, 28800) * S, self.r.randrange(24)
                    self.look(u, h, f"www.site{site}.example", f"203.0.113.{20 + site}")
                    self.tls(u + 40_000_000, h, f"203.0.113.{20 + site}", f"www.site{site}.example", self.r.randrange(400, 2500), self.r.randrange(4000, 60000), "browser-a")

    def out(self, ip):
        return Host(ip, GW, ttl=52)

    def port(self, h):
        self.ports[h.ip] = self.ports.get(h.ip, 49151) + 1
        return self.ports[h.ip]

    def look(self, t, h, name, ip, qtype="A"):
        i, p = self.r.getrandbits(16), self.port(h)
        self.cap.udp(t, h, self.dns, p, 53, n.dns_query(i, name, qtype))
        self.cap.udp(t + 20_000_000, self.dns, h, 53, p, n.dns_answer(i, name, [ip] if qtype == "A" else ["ok"], qtype))

    def play(self, t, h, ip, dport, script, rtt=.03, rate=4e6):
        self.cap.play(0, h, self.out(ip) if not ip.startswith("10.") else Host(ip, "00:00:5e:00:53:20", ttl=64), self.port(h), dport, n.tcp_session(self.r, t, script, rtt=rtt, rate=rate))

    def tls(self, t, h, ip, name, up, down, who="agent-1", port=443):
        a = self.r.randrange(20_000_000 - up if up < 19_000_000 else 1)
        self.play(t, h, ip, port, TLS.session(who, name, [(C2S, NOISE[a:a + up], .01), (S2C, NOISE[a:a + down], .03)]))


TLS = n.Tls()
OUT, LIST = "", []


def variant(kind, name, detector, expect, seed, build, days=4):
    net = Net(seed, days)
    build(net)
    net.cap.finish()
    file = f"{kind}-{name}.pcapng".replace(" ", "-").replace("%", "").replace(",", "")
    net.cap.write(os.path.join(OUT, file), hardware="Wiretrail test generator", comment="SYNTHETIC TEST DATA")
    LIST.append({"file": file, "kind": kind, "name": name, "detector": detector, "expect": expect, "who": BAD.ip if detector else ""})


def beacon(every, jitter, hours=None, servers=(EVIL,), size=300):
    def build(net):
        t, end, k = T0 + 3700 * S, T0 + net.days * 86400 * S - 9 * 3600 * S, 0
        if hours:
            end = t + hours * 3600 * S
        while t < end:
            net.tls(t, BAD, servers[k % len(servers)], "sync.quietpine.example", size, 200)
            k += 1
            t += int(every * (1 + net.r.uniform(-jitter, jitter)) * S)
    return build


def upload(parts, size, servers=(EVIL,)):
    def build(net):
        for i in range(parts):
            net.tls(T0 + (i * net.days * 86400 // max(parts, net.days) + 7200 + i * 37) * S, BAD, servers[i % len(servers)], "box.quietpine.example", size, 400)
    return build


def tunnel(count, length, gap, hexed=False):
    def build(net):
        for i in range(count):
            raw = NOISE[i * 80:i * 80 + 80]
            text = (raw.hex() if hexed else base64.b32encode(raw).decode().lower())[:length]
            name = ".".join([text[k:k + 60] for k in range(0, length, 60)]) + ".cdn.quietpine.example"
            net.look(T0 + 9000 * S + int(i * gap * S), BAD, name, "192.0.2.1", "TXT")
    return build


def scan(hosts, ports, gap):
    def build(net):
        t = T0 + 9000 * S
        for h in range(hosts):
            for p in range(ports):
                target, q = Host(f"10.30.{1 + h // 250}.{1 + h % 250}", GW, ttl=63), net.r.getrandbits(32)
                sport, dport = net.port(BAD), 445 if ports == 1 else 20 + p
                net.cap.tcp(t, BAD, target, sport, dport, SYN, q, 0)
                if h % 3 == 0:
                    net.cap.tcp(t + 900_000, target, BAD, dport, sport, RST | ACK, 0, q + 1)
                t += int(gap * S)
    return build


def talk(port, lines, inside=True):
    """A conversation in readable text: [(from the client?, text)]."""
    return lambda net: net.play(T0 + 9100 * S, BAD, "10.30.0.20" if inside else EVIL, port, [(C2S if up else S2C, (x + "\r\n").encode(), .1) for up, x in lines])


def fetch(path, body, kind, extra=""):
    def build(net):
        net.look(T0 + 9000 * S, BAD, "files.quietpine.example", EVIL)
        net.play(T0 + 9001 * S, BAD, EVIL, 80, [(C2S, n.http_request("GET", "files.quietpine.example", path, "Mozilla/5.0"), .01), (S2C, n.http_response(T0, body, kind, extra=extra), .05)])
    return build


def form(fields, host="intranet.office.example"):
    def build(net):
        net.play(T0 + 9100 * S, BAD, "10.30.0.20", 80, [(C2S, n.http_request("POST", host, "/session", "Mozilla/5.0", body=fields.encode(), kind="application/x-www-form-urlencoded"), .01), (S2C, n.http_response(T0, b"<html>ok</html>"), .02)])
    return build


def second():
    """Written after the detectors had been improved with the first set, and never used to change them."""
    c, u, d, p, w, f = "checkin", "upload", "dns", "scan", "password", "program"
    for i, (name, e, args) in enumerate([("every 90 s, 35% jitter", "yes", (90, .35, 9)), ("every 17 min, 25% jitter", "yes", (1020, .25)), ("every 2 hours, 40% jitter", "yes", (7200, .4)), ("every 7 min, 3 servers in turn", "yes", (420, .1, None, ("198.51.100.90", "203.0.113.90", "192.0.2.90"))),
                                         ("every 10 min, 70% jitter", "hard", (600, .7)), ("every 45 s for 20 minutes", "hard", (45, .1, .34)), ("every 11 hours", "hard", (39600, .05))]):
        variant("check-in", name, c, e, 1100 + i, beacon(*args))
    for i, (name, e, args) in enumerate([("9 MB at once", "yes", (1, 9_000_000)), ("60 MB in 4 pieces, one a day", "yes", (4, 15_000_000)), ("16 MB to 8 servers", "yes", (8, 2_000_000, tuple(f"203.0.113.{x}" for x in range(200, 208)))), ("4 MB in 40 pieces", "hard", (40, 100_000))]):
        variant("upload", name, u, e, 1200 + i, upload(*args))
    for i, (name, e, args) in enumerate([("120 names of 36", "yes", (120, 36, 8)), ("500 names of 21, hex", "yes", (500, 21, 2, True)), ("80 names of 100", "yes", (80, 100, 30)), ("100 names of 20", "hard", (100, 20, 9))]):
        variant("dns", name, d, e, 1300 + i, tunnel(*args))
    for i, (name, e, args) in enumerate([("30 computers, 10 ports", "yes", (30, 10, .3)), ("one computer, 90 ports", "yes", (1, 90, .5)), ("150 computers, one a minute", "yes", (150, 1, 60)), ("25 computers, one port", "hard", (25, 1, 2))]):
        variant("scan", name, p, e, 1400 + i, scan(*args))
    b = lambda x: base64.b64encode(x.encode()).decode()
    for i, (name, e, build) in enumerate([
        ("SMTP, asked in two steps", "yes", talk(587, [(0, "220 mail"), (1, "EHLO pc"), (0, "250 AUTH LOGIN"), (1, "AUTH LOGIN"), (0, "334 " + b("Username:")), (1, b("mmuster")), (0, "334 " + b("Password:")), (1, b("Blue-Door-8")), (0, "235 ok")])),
        ("IMAP, in quotes", "yes", talk(143, [(0, "* OK"), (1, 'x7 login "m muster" "Blue Door 8"'), (0, "x7 OK")])), ("Telnet, letter by letter", "yes", letters("mmuster", "Blue-Door-8")),
        ("web form, password in a list of fields", "yes", form("csrf=a8&user%5Bemail%5D=m%40muster.example&user%5Bpassword%5D=Blue-Door-8&go=1")), ("web form sent as JSON", "yes", json_form()), ("database login (Redis)", "hard", talk(6379, [(1, "AUTH Blue-Door-8"), (0, "+OK")])),
        ("in the web address itself", "hard", lambda net: net.play(T0 + 9100 * S, BAD, "10.30.0.20", 80, [(C2S, n.http_request("GET", "cam.office.example", "/view?user=admin&password=Blue-Door-8", "Mozilla/5.0"), .01), (S2C, n.http_response(T0, b"<html>ok</html>"), .02)]))]):
        variant("password", name, w, e, 1500 + i, build)
    exe = b"MZ" + b"SYNTHETIC TEST FILE. NOT A PROGRAM. ".ljust(500, b"\0") + NOISE[:90_000]
    for i, (name, e, build) in enumerate([("an .msi", "yes", fetch("/dl/agent.msi", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + NOISE[:60_000], "application/x-msi")), ("an .exe without any name", "yes", fetch("/d/8812", exe, "application/octet-stream")), ("a .bat file", "yes", fetch("/x/run.bat", b"@echo SYNTHETIC TEST\r\n" * 30, "text/plain")), ("a program for Linux", "yes", fetch("/bin/agent", b"\x7fELF\x02\x01\x01" + b"\0" * 9 + NOISE[:90_000], "application/octet-stream"))]):
        variant("program", name, f, e, 1600 + i, build)
    for i in range(6):
        variant("nothing", f"ordinary office {i + 11}", "", "", 1900 + i, lambda net: None)


def letters(user, word):
    def build(net):
        script = [(S2C, b"\xff\xfd\x18login: ", .1)]
        for ch in user + "\r":
            script += [(C2S, ch.encode(), .2), (S2C, ch.encode() if ch != "\r" else b"\r\n", .01)]
        script.append((S2C, b"Password: ", .05))
        script += [(C2S, ch.encode(), .2) for ch in word + "\r"]
        net.play(T0 + 9100 * S, BAD, "10.30.0.20", 23, [*script, (S2C, b"\r\nWelcome\r\n$ ", .1)])
    return build


def json_form():
    return lambda net: net.play(T0 + 9100 * S, BAD, "10.30.0.20", 80, [(C2S, n.http_request("POST", "intranet.office.example", "/api/login", "Mozilla/5.0", body=b'{"username":"mmuster","password":"Blue-Door-8"}', kind="application/json"), .01), (S2C, n.http_response(T0, b'{"ok":true}', "application/json"), .02)])


def main():
    if len(sys.argv) > 2 and sys.argv[2] == "second":
        second()
        return finish()
    exe = b"MZ" + b"SYNTHETIC TEST FILE. NOT A PROGRAM. ".ljust(500, b"\0") + NOISE[:150_000]
    c = "checkin"
    for i, (name, e, args) in enumerate([
        ("every 30 s, exact", "yes", (30, 0, 6)), ("every 5 min, 10% jitter", "yes", (300, .1)), ("every 5 min, 20% jitter", "yes", (300, .2)), ("every 5 min, 30% jitter", "yes", (300, .3)),
        ("every 5 min, 50% jitter", "hard", (300, .5)), ("every hour, 10% jitter", "yes", (3600, .1)), ("every 4 hours", "yes", (14400, .05)), ("every 8 hours", "hard", (28800, .02)),
        ("every 10 min, 9 times only", "hard", (600, .05, 1.5)), ("every 5 min, 4 servers in turn", "yes", (300, .05, None, tuple(f"198.51.100.{x}" for x in (66, 67, 68, 69))))]):
        variant("check-in", name, c, e, 100 + i, beacon(*args))

    def one_line(net):
        net.play(T0 + 4000 * S, BAD, EVIL, 443, [(C2S if k % 2 == 0 else S2C, NOISE[k * 50:k * 50 + 120], 30 if k % 2 == 0 else .05) for k in range(1200)])
    variant("check-in", "every minute inside one open connection", c, "yes", 120, one_line)
    u = "upload"
    for i, (name, e, args) in enumerate([
        ("20 MB at once", "yes", (1, 20_000_000)), ("6 MB at once", "yes", (1, 6_000_000)), ("3 MB at once", "hard", (1, 3_000_000)), ("12 MB in 12 pieces, 3 a day", "hard", (12, 1_000_000)),
        ("20 MB to 5 servers", "yes", (5, 4_000_000, tuple(f"198.51.100.{x}" for x in (66, 67, 68, 69, 70))))]):
        variant("upload", name, u, e, 200 + i, upload(*args))
    d = "dns"
    for i, (name, e, args) in enumerate([
        ("400 names of 50 characters", "yes", (400, 50, 3)), ("60 names of 40", "yes", (60, 40, 20)), ("40 names of 50", "hard", (40, 50, 20)), ("300 names of 24", "yes", (300, 24, 5)),
        ("300 names of 16", "hard", (300, 16, 5)), ("400 names of 60, hex", "yes", (400, 60, 3, True)), ("200 names, one every 15 min", "yes", (200, 50, 900))]):
        variant("dns", name, d, e, 300 + i, tunnel(*args))
    p = "scan"
    for i, (name, e, args) in enumerate([
        ("250 computers, one port", "yes", (250, 1, .05)), ("one computer, 1,000 ports", "yes", (1, 1000, .02)), ("60 computers, one port", "hard", (60, 1, .1)), ("250 computers, one every 10 s", "yes", (250, 1, 10)),
        ("250 computers, one every 5 min", "hard", (250, 1, 300)), ("120 computers, one every 40 min", "hard", (120, 1, 2400))]):
        variant("scan", name, p, e, 400 + i, scan(*args))
    w = "password"
    plain = base64.b64encode(b"\0jdoe\0Winter-Coat-3").decode()
    for i, (name, e, build) in enumerate([
        ("FTP", "yes", talk(21, [(0, "220 ready"), (1, "USER jdoe"), (0, "331 password"), (1, "PASS Winter-Coat-3"), (0, "230 ok")])),
        ("POP3", "yes", talk(110, [(0, "+OK"), (1, "USER jdoe"), (0, "+OK"), (1, "PASS Winter-Coat-3"), (0, "+OK")])),
        ("IMAP", "yes", talk(143, [(0, "* OK ready"), (1, "a1 LOGIN jdoe Winter-Coat-3"), (0, "a1 OK done")])),
        ("SMTP", "yes", talk(25, [(0, "220 mail ESMTP"), (1, "EHLO pc"), (0, "250 AUTH PLAIN"), (1, f"AUTH PLAIN {plain}"), (0, "235 ok")])),
        ("Telnet", "yes", talk(23, [(0, "login: "), (1, "jdoe"), (0, "Password: "), (1, "Winter-Coat-3"), (0, "Welcome")])),
        ("web form", "yes", form("username=jdoe&password=Winter-Coat-3")), ("web form, unusual field names", "yes", form("log=jdoe&user_pwd=Winter-Coat-3")),
        ("web form in German", "hard", form("benutzer=jdoe&kennwort=Winter-Coat-3")),
        ("web login (Basic)", "yes", lambda net: net.play(T0 + 9100 * S, BAD, "10.30.0.20", 80, [(C2S, n.http_request("GET", "printer.office.example", "/", "Mozilla/5.0", extra="Authorization: Basic " + base64.b64encode(b"admin:Winter-Coat-3").decode() + "\r\n"), .01), (S2C, n.http_response(T0, b"<html>ok</html>"), .02)]))]):
        variant("password", name, w, e, 500 + i, build)
    f = "program"
    for i, (name, e, build) in enumerate([
        ("an .exe", "yes", fetch("/get/tool.exe", exe, "application/octet-stream")), ("an .exe that calls itself .jpg", "yes", fetch("/img/cat.jpg", exe, "image/jpeg")),
        ("a PowerShell script", "yes", fetch("/s/setup.ps1", b"# SYNTHETIC TEST\r\nWrite-Host 'demo'\r\n" * 40, "text/plain")), ("a script without a telling name", "hard", fetch("/u?id=7", b"# SYNTHETIC TEST\r\nWrite-Host 'demo'\r\n" * 40, "text/plain")),
        ("an .exe inside a zip", "hard", fetch("/get/tool.zip", zipped(exe), "application/zip"))]):
        variant("program", name, f, e, 600 + i, build)
    for i in range(6):
        variant("nothing", f"ordinary office {i + 1}", "", "", 900 + i, lambda net: None)
    finish()


def finish():
    with open(os.path.join(OUT, "blind.json"), "w", encoding="utf-8") as h:
        json.dump(LIST, h, indent=1)
    TLS.close()
    print(len(LIST), "captures")


def zipped(data):
    import io
    import zipfile
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("tool.exe", data)
    return out.getvalue()


if __name__ == "__main__":
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    main()
