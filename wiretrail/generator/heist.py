# Wiretrail demo case "Operation Amber Heron". Everything here is made up.
# Copyright 2026 the Wiretrail authors
# SPDX-License-Identifier: GPL-2.0-or-later
"""A museum theft in five recordings.

What really happened: an attachment to a maintenance program gives strangers a museum's facilities
computer. From it they learn the floor plan and the night guard's login. On the night, they switch
off three cameras and open two doors with the guard's account, so that the log names him, while
the guard is on his round and signs in from his own desk. Their chat ran over their own server.
"""
import base64
import io
import json
import os
import time
import zipfile

import netgen as n
from generate import DAY, SECOND, Case, file_sha256, iso, when
from netgen import ACK, C2S, FIN, PSH, RST, S2C, SYN, Host

ROOM = "#aviary"
# Who wrote what, and when. The night itself is timed to the packets around it.
CHAT = [
    [("2026-05-13T01:46:10", "tumbler", "files are up. floor plan of gallery 3, the alarm zones, and the night rota"),
     ("2026-05-13T01:46:55", "magpie", "opening it now"),
     ("2026-05-13T01:49:20", "magpie", "good. case 9 in the middle of the room. that is our bird"),
     ("2026-05-13T01:50:02", "tumbler", "cameras 5, 6 and 7 cover it. i can switch them off from the facilities computer"),
     ("2026-05-13T01:50:40", "tumbler", "rota says okafor is on nights, and his login is in the same folder. the log will say it was him"),
     ("2026-05-13T01:51:30", "ferry", "i go in as a visitor this afternoon and look at the glass"),
     ("2026-05-13T01:52:05", "magpie", "saturday, 02:11. he walks the east side then")],
    [("2026-05-13T15:10:20", "ferry", "went in. four screws and a felt base, no sensor on the lid. eight minutes is enough"),
     ("2026-05-13T15:12:02", "magpie", "then it is saturday")],
    [("2026-05-15T21:40:15", "magpie", "tonight. van behind the loading dock by 02:00"),
     ("2026-05-15T21:41:03", "ferry", "plates are changed"),
     ("2026-05-15T21:41:40", "tumbler", "i am in and waiting")],
    [("2026-05-16T02:03:12", "ferry", "behind the dock. engine off"),
     ("2026-05-16T02:09:05", "magpie", "last chance. anybody want out"),
     ("2026-05-16T02:09:20", "ferry", "no"),
     ("2026-05-16T02:09:31", "tumbler", "no"),
     ("2026-05-16T02:10:42", "tumbler", "cameras in fifteen seconds. you have eight minutes"),
     ("2026-05-16T02:11:29", "tumbler", "5, 6 and 7 are dark. dock and gallery door are open. go"),
     ("2026-05-16T02:13:50", "ferry", "inside"),
     ("2026-05-16T02:15:32", "ferry", "lid is off. heavier than i thought"),
     ("2026-05-16T02:17:41", "ferry", "bird is in the bag. walking"),
     ("2026-05-16T02:18:50", "ferry", "out"),
     ("2026-05-16T02:19:24", "tumbler", "doors locked, cameras are back. okafor did it, says the log"),
     ("2026-05-16T02:20:02", "magpie", "beautiful. motel. no calls until you are inside")],
    [("2026-05-16T03:09:15", "ferry", "room 12. she is on the bed looking at me"),
     ("2026-05-16T03:09:50", "magpie", "send him the picture. sunday, pier 14, 23:00"),
     ("2026-05-16T03:10:30", "magpie", "then nobody writes here again")],
]
# Door outputs of the controller. The first ten are on the guard's round. The other two are never used at night.
POSTS = ["front-hall", "cloakroom", "gallery-1", "gallery-2", "east-stairs", "east-wing", "gallery-4", "workshop", "library", "west-stairs"]
CAMERAS = ["FRONT-HALL", "SHOP", "GALLERY-1", "GALLERY-2", "GALLERY-3-NORTH", "GALLERY-3-SOUTH", "LOADING-DOCK", "EAST-STAIRS"]
# The commands of the night: seconds after 02:11:00, method, address, body, what the system then does.
NIGHT = [(-1.5, "PUT", "/api/cameras/5/stream", {"state": "off"}, ("camera", 5, False)), (0.9, "PUT", "/api/cameras/6/stream", {"state": "off"}, ("camera", 6, False)),
         (3.2, "PUT", "/api/cameras/7/stream", {"state": "off"}, ("camera", 7, False)), (17.4, "POST", "/api/doors/loading-dock/unlock", {}, ("door", 14, True)),
         (21.1, "POST", "/api/doors/gallery-3/unlock", {}, ("door", 12, True)), (482.3, "POST", "/api/doors/gallery-3/lock", {}, ("door", 12, False)),
         (485.0, "POST", "/api/doors/loading-dock/lock", {}, ("door", 14, False)), (490.2, "PUT", "/api/cameras/5/stream", {"state": "on"}, ("camera", 5, True)),
         (492.8, "PUT", "/api/cameras/6/stream", {"state": "on"}, ("camera", 6, True)), (495.1, "PUT", "/api/cameras/7/stream", {"state": "on"}, ("camera", 7, True))]


def timed(rng, t0, items, rtt=0.04, close=True):
    """TCP segments for messages that are sent at given moments: [(time in ns, direction, bytes)]."""
    seq, out, half = [rng.getrandbits(32), rng.getrandbits(32)], [], n.ns(rtt / 2)
    out.append((t0, C2S, SYN, seq[0], 0, b""))
    seq[0] += 1
    out.append((t0 + half * 2, S2C, SYN | ACK, seq[1], seq[0], b""))
    seq[1] += 1
    out.append((t0 + half * 2 + 90_000, C2S, ACK, seq[0], seq[1], b""))
    now = t0 + half * 2 + 200_000
    for (t, way, data) in items:
        now = max(now + 150_000, t)
        for at in range(0, len(data), 1460):
            piece = data[at:at + 1460]
            out.append((now, way, ACK | PSH, seq[way], seq[1 - way], piece))
            seq[way] += len(piece)
            now += 120_000
        out.append((now + half, 1 - way, ACK, seq[1 - way], seq[way], b""))
        now += half
    if close:
        now += 40_000_000
        out.append((now, C2S, FIN | ACK, seq[0], seq[1], b""))
        out.append((now + half, S2C, FIN | ACK, seq[1], seq[0] + 1, b""))
        out.append((now + half + 90_000, C2S, ACK, seq[0] + 1, seq[1] + 1, b""))
    return out


def picture():
    """A drawn bird on a motel bed, with a label that says what it is: made up."""
    from PIL import Image, ImageDraw, ImageFilter
    im = Image.new("RGB", (1200, 900), (52, 44, 40))
    d = ImageDraw.Draw(im)
    for y in range(900):
        d.line([(0, y), (1200, y)], fill=(60 + y // 30, 50 + y // 40, 44 + y // 60))
    d.polygon([(0, 560), (1200, 500), (1200, 900), (0, 900)], fill=(176, 160, 138))
    for i in range(14):
        d.line([(0, 590 + i * 26), (1200, 530 + i * 28)], fill=(160, 144, 122), width=3)
    glow = Image.new("RGB", im.size)
    ImageDraw.Draw(glow).ellipse([360, 180, 860, 760], fill=(90, 58, 12))
    im = Image.blend(im, Image.composite(glow, im, glow.convert("L").filter(ImageFilter.GaussianBlur(70))), .6)
    d = ImageDraw.Draw(im)
    gold, amber, dark = (214, 158, 46), (242, 176, 38), (120, 72, 12)
    d.polygon([(470, 560), (560, 420), (700, 400), (800, 470), (900, 610), (760, 590), (620, 620)], fill=gold, outline=dark)
    for i in range(7):
        d.polygon([(580 + i * 34, 450 + i * 14), (690 + i * 30, 470 + i * 20), (610 + i * 34, 540 + i * 8)], fill=amber if i % 2 else (196, 128, 24), outline=dark)
    d.line([(520, 480), (470, 380), (520, 300), (500, 230)], fill=gold, width=34, joint="curve")
    d.ellipse([460, 190, 545, 262], fill=gold, outline=dark)
    d.polygon([(468, 214), (468, 236), (330, 246)], fill=(90, 60, 20))
    d.ellipse([482, 212, 502, 232], fill=(190, 24, 40), outline=(255, 220, 160))
    d.line([(540, 200), (640, 160)], fill=amber, width=8)
    for x in (620, 690):
        d.line([(x, 600), (x - 8, 740)], fill=dark, width=12)
        d.line([(x - 50, 744), (x + 40, 738)], fill=dark, width=10)
    d.rectangle([40, 820, 700, 868], fill=(20, 20, 20))
    d.text((54, 832), "SYNTHETIC DEMONSTRATION IMAGE. THIS OBJECT DOES NOT EXIST.", fill=(230, 230, 230), font_size=20)
    out = io.BytesIO()
    im.save(out, "JPEG", quality=84)
    return out.getvalue()


def floor_plan():
    """The plan inside the stolen archive: gallery 3 with its cameras, doors and the case in the middle."""
    from PIL import Image, ImageDraw
    im = Image.new("RGB", (1400, 900), (250, 250, 246))
    d = ImageDraw.Draw(im)
    for x, y, w, h, name in ((60, 90, 380, 300, "GALLERY 1"), (460, 90, 380, 300, "GALLERY 2"), (460, 410, 520, 400, "GALLERY 3"), (1000, 410, 330, 400, "LOADING DOCK"), (60, 410, 380, 400, "EAST WING")):
        d.rectangle([x, y, x + w, y + h], outline=(40, 40, 60), width=5)
        d.text((x + 16, y + 12), name, fill=(40, 40, 60), font_size=22)
    d.rectangle([690, 580, 760, 650], outline=(180, 30, 30), width=5)
    d.text((640, 660), "CASE 9: AMBER HERON", fill=(180, 30, 30), font_size=18)
    for x, y, c in ((480, 440, "CAM 5"), (900, 780, "CAM 6"), (1290, 440, "CAM 7")):
        d.ellipse([x, y, x + 18, y + 18], fill=(30, 90, 200))
        d.text((x - 30, y + 20), c, fill=(30, 90, 200), font_size=16)
    d.line([(980, 560), (980, 660)], fill=(20, 150, 80), width=12)
    d.text((880, 540), "DOOR G3", fill=(20, 150, 80), font_size=16)
    d.text((60, 850), "SYNTHETIC DEMONSTRATION DATA. THIS BUILDING DOES NOT EXIST.", fill=(90, 90, 90), font_size=20)
    out = io.BytesIO()
    im.save(out, "PNG")
    return out.getvalue()


class Heist(Case):
    """Item A: the museum's gateway. B: its cameras and doors. C: the crew's server. D: a motel. E: a home."""

    def __init__(self, cfg, scale, compact):
        self.compact = compact
        self.rota = ("SYNTHETIC DEMONSTRATION DATA\r\n\r\nNight rota, week of May 11\r\nMon to Sat  20:00 to 06:00  R. Okafor, one guard, round every two hours, east side first\r\n"
                     f"\r\nVideo and door system: http://10.60.20.5\r\nLogin for the night desk: {cfg['guard']['user']} / {cfg['guard']['password']}\r\n"
                     "Please do not keep this list in the shared folder.\r\n").encode()
        super().__init__(cfg, scale)
        self.A, self.B, self.C, self.D, self.E = (n.Capture(x) for x in ("museum-gateway", "building-switch", "eth0", "motel-ap", "home-wan"))
        self.known |= set(cfg["crew"].values()) | {cfg["motel"]["wan"]}
        b = cfg["building"]
        self.building_gw = n.mac("00:00:5e:00:53:02")
        self.vms = Host(b + "5", "00:00:5e:00:53:41", "MHM-VMS-01")
        self.plc = Host(b + "100", "00:00:5e:00:53:42", "DOOR-CONTROL-1")
        self.log = Host(cfg["servers"] + "61", "00:00:5e:00:53:43", "MHM-LOG-01")
        self.cams = [Host(f"{b}{20 + i}", f"00:00:5e:00:53:{0x50 + i:02x}", f"CAM-{i}-{name}") for i, name in enumerate(CAMERAS, 1)]
        g = cfg["guard"]
        self.guard = Host(g["ip"], g["mac"], g["name"], 128)
        self.relay, self.relay_gw = Host(cfg["upload"]["ip"], "00:00:5e:00:53:80"), n.mac("00:00:5e:00:53:81")
        self.b0, self.b1 = (when(x) for x in cfg["building_window"])
        self.modbus, self.log_port = 0, 40514

    def make_file(self):
        out, stamp = io.BytesIO(), (2026, 4, 20, 9, 30, 0)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
            z.writestr(zipfile.ZipInfo("README.txt", stamp), "SYNTHETIC DEMONSTRATION DATA. This museum does not exist.\r\n" * 10)
            z.writestr(zipfile.ZipInfo("gallery_3_plan.png", stamp), floor_plan())
            z.writestr(zipfile.ZipInfo("alarm_zones.csv", stamp), "zone,room,camera,door output\r\n9,Gallery 3 north,5,12\r\n9,Gallery 3 south,6,12\r\n11,Loading dock,7,14\r\n")
            left = self.c["file"]["size"] - out.tell() - 900
            z.writestr(zipfile.ZipInfo("scans.bin", stamp), self.noise[:left])
        return out.getvalue()

    # -- the building network: item B, and the part of it that crosses the gateway: item A --------

    def both(self, t, client, segments, sport, tag):
        """A computer of the office talks to the video and door system: before the router, and after it."""
        self.A.play(0, client, Host(self.vms.ip, self.gw.mac, ttl=63), sport, 80, segments, tag)
        if self.b0 <= t < self.b1:
            self.B.play(310_000, Host(client.ip, self.building_gw, client.name, client.ttl - 1), self.vms, sport, 80, segments, tag)

    def ask(self, t, client, user, password, method, path, body, tag, agent):
        """One request to the video and door system. Its login travels with every request, unencrypted."""
        login = base64.b64encode(f"{user}:{password}".encode()).decode()
        data = json.dumps(body).encode()
        script = [(C2S, n.http_request(method, self.vms.ip, path, agent, body=data, kind="application/json", extra=f"Authorization: Basic {login}\r\n"), 0.001),
                  (S2C, n.http_response(t, b'{"result":"ok"}', "application/json", server="GalleryGuard/5.2"), 0.02)]
        self.both(t, client, n.tcp_session(self.rng, t, script, rtt=0.0012), self.port(client), tag)

    def write_log(self, t, user, action, tag):
        """The system's own log names the account, and nothing else."""
        stamp = time.strftime("%b %d %H:%M:%S", time.gmtime(t // SECOND))
        line = f"<134>{stamp} {self.vms.name} galleryguard: user={user} action={action} result=ok".encode()
        if self.b0 <= t < self.b1:
            self.B.udp(t, self.vms, Host(self.log.ip, self.building_gw, ttl=64), self.log_port, 514, line, tag)

    def switch(self, t, output, on, tag):
        """Modbus: write one output of the door controller. The controller repeats the command as its answer."""
        if not self.b0 <= t < self.b1:
            return
        self.modbus += 1
        data = n.struct.pack("!HHHBBHH", self.modbus & 0xFFFF, 0, 6, 1, 5, output, 0xFF00 if on else 0)
        segments = timed(self.rng, t, [(t + 1_000_000, C2S, data), (t + 5_000_000, S2C, data)], rtt=0.0008)
        self.B.play(0, self.vms, self.plc, self.port(self.vms), 502, segments, tag)

    def building(self):
        c, r = self.c, self.rng
        gw = Host(c["building"] + "1", self.building_gw)
        for i, h in enumerate([self.vms, self.plc, *self.cams]):
            for t in range(self.b0 + (60 + i * 7) * SECOND, self.b1, DAY):
                self.dhcp_lease(self.B, t, h, gw)
        off = when("2026-05-16T02:11:00")
        pauses = {i: [] for i in range(1, 9)}
        for d in range(4):                              # the system restarts all streams every evening
            t = when("2026-05-13T21:40:00") + d * DAY
            if self.b0 < t < self.b1:
                for i in pauses:
                    pauses[i].append((t + i * 400_000_000, t + 78 * SECOND + i * 900_000_000, "harmless-restart"))
        stop = {what[1]: at for at, _, _, _, what in NIGHT if what[0] == "camera" and not what[2]}
        back = {what[1]: at for at, _, _, _, what in NIGHT if what[0] == "camera" and what[2]}
        for i in stop:
            pauses[i].append((off + n.ns(stop[i] + .08), off + n.ns(back[i] + 1.1), "cameras-dark"))
        gap = 4.0 if self.compact else 2.0 if self.scale >= 1 else 6.0
        for i, cam in enumerate(self.cams, 1):
            seq, stamp, ssrc, port = r.getrandbits(15), r.getrandbits(31), r.getrandbits(32), 40000 + i * 2
            self.rtsp(self.b0 + (300 + i) * SECOND, cam, port, True)
            for a, b, tag in pauses[i]:
                self.rtsp(a - 30_000_000, cam, port, False, tag)
                self.rtsp(b - 600_000_000, cam, port, True, tag)
            t, k = self.b0 + (301 + i) * SECOND + r.randrange(SECOND), 0
            while t < self.b1:
                if not any(a <= t < b for a, b, _ in pauses[i]):
                    head = n.struct.pack("!BBHII", 0x80, 96, seq + k & 0xFFFF, stamp + int((t - self.b0) / SECOND * 90000) & 0xFFFFFFFF, ssrc)
                    at = r.randrange(70_000_000)
                    self.B.udp(t, cam, self.vms, 5004, port, head + self.noise[at:at + (48 if self.compact else 300)])
                    k += 1
                t += n.ns(gap) + r.randrange(-9_000_000, 9_000_000)
        self.note("lookalike-restart", "The video system restarts all cameras every evening at 21:40", "B", "harmless-restart", self.b0, False)
        self.note("cameras", "Cameras 5, 6 and 7 send nothing for eight minutes", "B", "cameras-dark", off)
        # The guards' rounds, day and night. Each post is signed for at the desk, and its door is tried.
        g, agent = c["guard"], "GalleryGuard-Desk/5.2"
        for d, midnight, _ in self.workdays():
            self.dhcp_lease(self.A, midnight + 5 * 3600 * SECOND + 1800 * SECOND, self.guard, self.gw)
            for hour in range(0, 24, 2):
                night = hour >= 20 or hour < 6
                user, password = (g["user"], g["password"]) if night else (g["day"], "Morning-Tea-7")
                for k, post in enumerate(POSTS):
                    t = midnight + hour * 3600 * SECOND + (70 + k * 118 + r.randrange(40)) * SECOND + r.randrange(SECOND)
                    if hour == 2 and midnight == when("2026-05-16T00:00:00"):   # on the night, he is on his round and signs in on time
                        t = when("2026-05-16T02:02:20") + k * 124 * SECOND + r.randrange(SECOND)
                    if not self.start < t < self.end or (self.compact and not self.b0 <= t < self.b1):
                        continue
                    self.ask(t, self.guard, user, password, "POST", f"/api/rounds/checkpoint?post={post}", {"seen": "ok"}, "guard-round", agent)
                    self.switch(t + 60_000_000, k + 1, True, "harmless-round")
                    self.switch(t + 4 * SECOND, k + 1, False, "harmless-round")
                    self.write_log(t + 50_000_000, user, f"round.checkpoint post={post}", "guard-log")
        self.note("lookalike-round", "The guards try ten doors on every round", "B", "harmless-round", self.b0, False)
        self.note("guard", f"{g['user']} signs in from {g['name']} during the theft", "A", "guard-round", when("2026-05-16T02:02:20"), False)

    def rtsp(self, t, cam, port, on, tag=None):
        url, name = f"rtsp://{cam.ip}/live", "GalleryGuard/5.2"
        if on:
            sdp = f"v=0\r\no=- 1 1 IN IP4 {cam.ip}\r\ns={cam.name}\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 X-STILL/90000\r\na=control:track1\r\n"
            items = [f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: {name}\r\nAccept: application/sdp\r\n\r\n",
                     f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}",
                     f"SETUP {url}/track1 RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP;unicast;client_port={port}-{port + 1}\r\n\r\n",
                     f"RTSP/1.0 200 OK\r\nCSeq: 2\r\nTransport: RTP/AVP;unicast;client_port={port}-{port + 1};server_port=5004-5005\r\nSession: 77{port}\r\n\r\n",
                     f"PLAY {url} RTSP/1.0\r\nCSeq: 3\r\nSession: 77{port}\r\n\r\n", f"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 77{port}\r\n\r\n"]
        else:
            items = [f"TEARDOWN {url} RTSP/1.0\r\nCSeq: 9\r\nSession: 77{port}\r\n\r\n", f"RTSP/1.0 200 OK\r\nCSeq: 9\r\nSession: 77{port}\r\n\r\n"]
        segments = timed(self.rng, t, [(t + (i + 1) * 5_000_000, i % 2, x.encode()) for i, x in enumerate(items)], rtt=0.001)
        self.B.play(0, self.vms, cam, self.port(self.vms), 554, segments, tag)

    # -- the facilities computer --------------------------------------------------------------------

    def intrusion(self):
        c, r, pc = self.c, self.rng, self.laptop
        d = c["download"]
        t = when(d["at"])
        at = self.lookup(t, pc, d["host"], [d["ip"]], "download", recurse="192.0.2.53")
        body = (b"MZ" + b"SYNTHETIC DEMONSTRATION FILE. NOT A PROGRAM. ").ljust(512, b"\0") + self.noise[:d["size"] - 512]
        self.tcp(self.A, at, pc, self.outside(d["ip"]), 80, [(C2S, n.http_request("GET", d["host"], d["path"], c["laptop"]["browser"]), 0.02),
                 (S2C, n.http_response(at, body, "application/octet-stream"), 0.05)], "download", rtt=0.05, rate=1.6e6)
        self.note("download", f"{pc.name} downloads a program from {d['host']}", "A", "download", t)
        k = c["checkin"]
        first = when(k["from"])
        self.lookup(first - SECOND, pc, k["host"], [k["ip"]], "checkin", recurse="192.0.2.53")
        beat, t = 0, first
        while t < self.end:
            status = json.dumps({"id": pc.name, "n": beat, "state": "idle"}).encode()
            script = self.tls.session(c["laptop"]["agent"], k["host"], [(C2S, n.http_request("POST", k["host"], "/v2/beat", "tvsync/3.1", body=status), 0.002),
                                      (S2C, n.http_response(t, b'{"next":240}', "application/json"), 0.01)])
            self.tcp(self.A, t, pc, self.outside(k["ip"]), 443, script, "checkin", rtt=0.045)
            beat += 1
            t = first + int(beat * k["every"] * SECOND + r.uniform(-k["jitter"], k["jitter"]) * SECOND)
        self.note("checkin", f"{pc.name} contacts {k['host']} every {k['every']} seconds", "A", "checkin", first)

        s = c["scan"]
        t = when(s["at"])
        alive = {h.ip: {} for h in (self.dns, self.mail, self.backup, self.scanner, self.ftp)}
        alive[self.ftp.ip] = {21: "open", 445: "open"}
        alive[self.dns.ip] = {445: "open"}
        done = self.port_scan(t, pc, [Host(f"{c['servers']}{i}", self.gw.mac, ttl=63) for i in range(1, s["hosts"] + 1)], s["ports"], "scan", 0.12, alive)
        alive = {h.ip: {80: "open", 554: "open"} for h in self.cams} | {self.vms.ip: {80: "open"}, self.plc.ip: {502: "open"}}
        done = self.port_scan(done, pc, [Host(f"{c['building']}{i}", self.gw.mac, ttl=63) for i in range(1, s["hosts"] + 1)], s["ports"], "scan", 0.12, alive)
        self.note("scan", f"{pc.name} looks for servers, cameras and door controllers", "A", "scan", t)

        f, name, server = c["ftp"], c["file"]["name"], self.routed(self.ftp)
        t, rate, octets = done + 140 * SECOND, 11e6, self.ftp.ip.replace(".", ",")
        listing = (f"-rw-r--r-- 1 fac fac {len(self.file)} Apr 20 09:30 {name}\r\n-rw-r--r-- 1 fac fac {len(self.rota)} May 10 17:02 night_rota_and_codes.txt\r\n").encode()

        def pasv(port):
            return f"227 Entering Passive Mode ({octets},{port >> 8},{port & 255})\r\n".encode()
        script = [(S2C, f"220 {self.ftp.name} FTP ready\r\n".encode(), 0.01), (C2S, f"USER {f['user']}\r\n".encode(), 0.4), (S2C, b"331 Password required\r\n", 0),
                  (C2S, f"PASS {f['password']}\r\n".encode(), 0.3), (S2C, b"230 Logged in\r\n", 0), (C2S, b"TYPE I\r\n", 0.2), (S2C, b"200 Type set\r\n", 0),
                  (C2S, b"CWD /facilities/shared\r\n", 0.2), (S2C, b"250 OK\r\n", 0)]
        for port, command, wait in ((50031, "LIST", 0.4), (50032, "RETR night_rota_and_codes.txt", 0.3), (50033, f"RETR {name}", len(self.file) / rate + 1)):
            script += [(C2S, b"PASV\r\n", 2.0), (S2C, pasv(port), 0), (C2S, f"{command}\r\n".encode(), 0.1), (S2C, b"150 Opening data connection\r\n", 0), (S2C, b"226 Transfer complete\r\n", wait)]
        script += [(C2S, b"QUIT\r\n", 1), (S2C, b"221 Bye\r\n", 0)]
        control = self.tcp(self.A, t, pc, server, 21, script, "ftp-login", rtt=0.002, loss=0)
        starts = [x[0] for x in control if x[5][:4] in (b"LIST", b"RETR")]
        for begin, port, data in zip(starts, (50031, 50032, 50033), (listing, self.rota, self.file)):
            self.tcp(self.A, begin - 40_000_000, pc, server, port, [(S2C, data, 0.05)], "ftp-data", rtt=0.002, rate=rate)
        self.note("password", f"{pc.name} logs in to {f['server']} with a password anyone could read", "A", "ftp-login", t)
        self.note("ftp-file", f"{pc.name} copies {name} and the guard's login", "A", "ftp-data", starts[2])

        u = c["upload"]
        t = when(u["at"])
        at = self.lookup(t, pc, u["host"], [u["ip"]], "upload", recurse="192.0.2.53")
        ask = n.http_request("POST", u["host"], "/in/aviary", "tvsync/3.1", body=self.file, kind="application/zip",
                             extra=f"Content-Disposition: attachment; filename=\"{name}\"\r\n")
        script = self.tls.session(c["laptop"]["agent"], u["host"], [(C2S, ask, 0.01), (S2C, n.http_response(at, b"stored\n", "text/plain"), 0.05)], log=True)
        segments = n.tcp_session(r, at, script, rtt=0.05, rate=u["rate"], loss=0.0004)
        sport = self.port(pc)
        self.A.play(0, pc, self.outside(u["ip"]), sport, 443, segments, "upload")
        self.C.play(19_000_000, Host(c["wan"], self.relay_gw, ttl=116), self.relay, 40000 + sport % 20000, 443, segments, "relay-in")
        self.note("upload", f"{pc.name} sends the plan to {u['host']}", "A", "upload", t)
        self.note("relay-in", "The crew's server receives the plan", "C", "relay-in", t)

        # The night. Somebody types at the far end, and the facilities computer obeys about a second later.
        zero, g = when("2026-05-16T02:11:00"), c["guard"]
        moments = [zero + n.ns(x[0] - 0.55 - r.random() * 0.6) for x in NIGHT]
        exchange = []
        for x in NIGHT:
            exchange += [(S2C, json.dumps({"do": x[1], "at": x[2]}).encode(), 0), (C2S, b'{"done":true}', 0)]
        script = self.tls.session(c["laptop"]["agent"], k["host"], exchange)
        opening, rest = script[:len(script) - len(exchange) - 1], script[len(script) - len(exchange) - 1:]
        begin = when("2026-05-16T02:09:52")
        items = [(begin + (i + 3) * 24_000_000, way, data) for i, (way, data, _) in enumerate(opening)]
        for i, (way, data, _) in enumerate(rest[:-1]):
            items.append((moments[i // 2] if way == S2C else zero + n.ns(NIGHT[i // 2][0] + 0.2), way, data))
        items.append((zero + 560 * SECOND, rest[-1][0], rest[-1][1]))
        self.A.play(0, pc, self.outside(k["ip"]), self.port(pc), 443, timed(r, begin, items, rtt=0.045), "steering")
        for at, method, path, body, (kind, number, on) in NIGHT:
            t = zero + n.ns(at)
            self.ask(t, pc, g["user"], g["password"], method, path, body, "commands", "curl/8.4.0")
            if kind == "door":
                self.switch(t + 45_000_000, number, on, "doors")
                self.write_log(t + 40_000_000, g["user"], f"door.{'unlock' if on else 'lock'} door={path.split('/')[3]}", "false-log")
            else:
                self.write_log(t + 40_000_000, g["user"], f"camera.{'start' if on else 'stop'} camera={number}", "false-log")
        self.note("commands", f"{pc.name} uses the guard's login to stop cameras and open doors", "A", "commands", zero)
        self.note("doors", "The gallery door and the loading dock are opened for eight minutes", "B", "doors", zero + 17 * SECOND)
        self.note("false-log", f"The system's log names {g['user']} for every command", "B", "false-log", zero)
        self.note("steering", f"The commands follow the words of {k['host']}", "A", "steering", begin)

    # -- the crew ---------------------------------------------------------------------------------------

    def crew(self):
        c, r = self.c, self.rng
        home, home_gw = Host(c["home"]["ip"], "00:00:5e:00:53:a0"), n.mac("00:00:5e:00:53:a1")
        relay_out = Host(self.relay.ip, home_gw, ttl=54)
        self.home, self.home_gw = home, home_gw
        m = c["motel"]
        self.finch = Host(m["ip"], m["mac"], m["name"])
        self.motel_gw = Host(c["office"] + "1", "00:00:5e:00:53:f0")
        for number, talk in enumerate(CHAT):
            begin = when(talk[0][0]) - 100 * SECOND
            end = when(talk[-1][0]) + 50 * SECOND
            names = ["magpie", "tumbler", "ferry"]
            for who in names:
                items, t0 = [], begin + names.index(who) * 9 * SECOND + r.randrange(SECOND)
                say = lambda t, way, text: items.append((t, way, text.encode() + b"\r\n"))
                say(t0 + 100_000_000, C2S, f"NICK {who}")
                say(t0 + 101_000_000, C2S, f"USER {who} 0 * :{who}")
                say(t0 + 180_000_000, S2C, f":irc.paperlantern.example 001 {who} :SYNTHETIC DEMONSTRATION. Welcome {who}")
                say(t0 + 300_000_000, C2S, f"JOIN {ROOM}")
                say(t0 + 380_000_000, S2C, f":{who}!{who}@crew JOIN {ROOM}")
                for text_at, nick, text in talk:
                    t = when(text_at) + (hash_ms(text) * 1_000_000)
                    if nick == who:
                        say(t, C2S, f"PRIVMSG {ROOM} :{text}")
                    else:
                        say(t + 42_000_000, S2C, f":{nick}!{nick}@crew PRIVMSG {ROOM} :{text}")
                for t in range(t0 + 90 * SECOND, end, 90 * SECOND):
                    say(t, S2C, "PING :irc.paperlantern.example")
                    say(t + 60_000_000, C2S, "PONG :irc.paperlantern.example")
                items.sort(key=lambda x: x[0])
                say(end, C2S, "QUIT :bye")
                segments, sport, tag = timed(r, t0, items, rtt=0.05), 41000 + number * 40 + names.index(who), f"chat-{who}"
                if who == "magpie":
                    self.E.play(-9_000_000, home, relay_out, sport, 6667, segments, tag)
                    outside = home.at(hw=self.relay_gw, ttl=54)
                elif who == "ferry" and number == 4:
                    self.D.play(-12_000_000, self.finch, Host(self.relay.ip, self.motel_gw.mac, ttl=51), sport, 6667, segments, tag)
                    outside = Host(m["wan"], self.relay_gw, ttl=52)
                else:
                    outside = Host(c["crew"][who], self.relay_gw, ttl=49)
                self.C.play(0, outside, self.relay, sport, 6667, segments, tag)
        self.note("chat", "Three people plan the theft and talk through it", "C", "chat-tumbler", when(CHAT[0][0][0]))
        self.note("chat-home", "Magpie writes from the home connection", "E", "chat-magpie", when(CHAT[0][0][0]))
        self.note("chat-motel", "Ferry writes from the motel", "D", "chat-ferry", when(CHAT[4][0][0]))
        # Magpie looks at what came in, 7.4 seconds after the upload began, and takes the plan a little later.
        contact = when(c["upload"]["at"]) + int(c["home"]["delay"] * SECOND)
        host = c["upload"]["host"]
        visits = [(contact, "home-contact", None), (when("2026-05-13T01:47:02"), "home-plan", self.file)]
        visits += [(when(c["home"]["from"]) + int(h * 3600 * SECOND), "home-visit", None) for h in (33.4, 61.8, 86.1, 109.7)]
        for t, tag, data in visits:
            if data and self.compact:
                continue
            reply = n.http_response(t, data or b'{"incoming":1,"stored":1}', "application/zip" if data else "application/json",
                                    extra=f"Content-Disposition: attachment; filename=\"{c['file']['name']}\"\r\n" if data else "")
            path = "/out/aviary/plan" if data else "/status"
            script = self.tls.session("browser-b", host, [(C2S, n.http_request("GET", host, path, self.agents[1]), 0.01), (S2C, reply, 0.03)], log=True)
            segments, sport = n.tcp_session(r, t, script, rtt=0.05, rate=3e6), self.port(home)
            self.E.play(-9_000_000, home, relay_out, sport, 443, segments, tag)
            if when(c["relay"]["from"]) < t < when(c["relay"]["to"]):
                self.C.play(0, home.at(hw=self.relay_gw, ttl=54), self.relay, sport, 443, segments, tag)
        self.note("home-contact", f"The home connection looks at the server {c['home']['delay']} seconds after the upload began", "E", "home-contact", contact)
        if not self.compact:
            self.note("home-plan", "The home connection fetches the plan", "C", "home-plan", when("2026-05-13T01:47:02"))

    def scout(self):
        """Ferry visits the museum as a guest, two and a half days before, and uses its Wi-Fi."""
        c, r, m, s = self.c, self.rng, self.c["motel"], self.c["scout"]
        gw = Host(c["guests"] + "1", self.gw.mac)
        me = Host(s["ip"], s["mac"], m["name"])
        t = when(s["from"])
        guests = [Host(f"{c['guests']}{60 + i}", bytes([0x2 | r.randrange(16) << 4]) + r.randbytes(5), f"phone-{i:02d}") for i in range(3 if self.compact else 9)]
        for g in guests:
            on = t - 5400 * SECOND + r.randrange(9000) * SECOND
            self.dhcp_lease(self.A, on, g, gw)
            for _ in range(8):
                self.browse(self.A, on + r.randrange(5400) * SECOND, g, r.choice(self.agents), resolver=gw, outside=lambda ip: Host(ip, self.gw.mac, ttl=52))
        self.dhcp_lease(self.A, t, me, gw, "scout")
        out = lambda ip: Host(ip, self.gw.mac, ttl=52)
        self.news_visit(self.A, t + 45 * SECOND, me, m["browser"], c["news"]["cookie"], "scout", resolver=gw, outside=out)
        site = self.outside("192.0.2.80")
        at = self.lookup(t + 200 * SECOND, me, "www.marlowhouse.example", ["192.0.2.80"], "scout", resolver=gw)
        page = ("<html><title>Marlow House Museum</title><body>" + "Synthetic demonstration page. " * 120 + "</body></html>").encode()
        script = []
        for path in ("/", "/exhibitions/the-amber-heron", "/visit/gallery-3", "/visit/opening-hours"):
            script += [(C2S, n.http_request("GET", "www.marlowhouse.example", path, m["browser"]), 9.0), (S2C, n.http_response(at, page), 0.03)]
        self.tcp(self.A, at, me, site, 80, script, "scout")
        for _ in range(5):
            self.odd(self.A, t + r.randrange(300, 4000) * SECOND, me, gw, out, "scout")
        self.note("scout", f"{m['name']} is a guest in the museum's Wi-Fi", "A", "scout", t)

    def odd(self, cap, t, host, resolver, outside, tag=None):
        """An ordinary page, opened with a browser that few people use."""
        name = self.rng.choice(["www.lanternweekly.example", "maps.northroute.example", "weather.skyline.example"])
        t = self.lookup(t, host, name, [self.site_ip[name]], tag, cap=cap, resolver=resolver)
        at = self.rng.randrange(60_000_000)
        self.tcp(cap, t, host, outside(self.site_ip[name]), 443, self.tls.session("agent-2", name, [(C2S, self.noise[at:at + 700], .1), (S2C, self.noise[at:at + 21000], .05)]), tag)

    def motel(self):
        c, r, m, me, gw = self.c, self.rng, self.c["motel"], self.finch, self.motel_gw
        start, end, join = when(m["from"]), when(m["to"]), when(m["join"])
        out = lambda ip: Host(ip, gw.mac, ttl=51)
        for i in range(4 if self.compact else m["devices"]):
            g = Host(f"{c['office']}{120 + i}", bytes([r.choice([0x2, 0x6, 0xA, 0xE]) | r.randrange(16) << 4]) + r.randbytes(5), r.choice(["phone", "tablet", "laptop"]) + f"-{i:02d}")
            on = start + r.randrange(int((end - start) * .6 / SECOND)) * SECOND
            self.dhcp_lease(self.D, on, g, gw)
            for _ in range(4 if self.compact else int(22 * self.scale) + 4):
                self.browse(self.D, on + int((end - on) * r.random()), g, r.choice(self.agents), resolver=gw, outside=out)
            self.news_visit(self.D, on + int((end - on) * r.random()), g, r.choice(self.agents), f"hl_reader={r.getrandbits(72):018x}", "bystander", resolver=gw, outside=out)
        self.dhcp_lease(self.D, join, me, gw, "motel-join")
        for i in range(4):
            t, port = join + (3 + i * 1800) * SECOND, self.port(me)
            self.D.udp(t, me, out("192.0.2.123"), port, 123, n.ntp(3, t), "motel-ntp")
            self.D.udp(t + 31_000_000, out("192.0.2.123"), me, 123, port, n.ntp(4, t + 16_000_000, t), "motel-ntp")
        self.news_visit(self.D, join + 70 * SECOND, me, m["browser"], c["news"]["cookie"], "motel-cookie", resolver=gw, outside=out)
        for _ in range(6):
            self.odd(self.D, join + r.randrange(400, 20000) * SECOND, me, gw, out)
        self.note("same-laptop", f"{m['name']} joins the motel's Wi-Fi with another hardware address", "D", "motel-join", join)

        q, agent, photo = c["mail"], m["browser"], picture()
        t = first = when(q["at"])
        t = self.lookup(t, me, q["host"], [q["ip"]], "webmail", cap=self.D, resolver=gw)
        session, form, border = f"sid={r.getrandbits(96):024x}", "application/x-www-form-urlencoded", "----form5e0b77"
        attach = (f"--{border}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"heron_room_12.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n").encode() + photo + f"\r\n--{border}--\r\n".encode()
        page = b"<html><body>Synthetic demonstration mailbox.</body></html>"
        text = q["body"].replace(" ", "+").replace(":", "%3A").replace(",", "%2C")
        script = [(C2S, n.http_request("GET", q["host"], "/", agent), 0.1), (S2C, n.http_response(t, page), 0.03),
                  (C2S, n.http_request("POST", q["host"], "/login", agent, body=f"user={q['user']}&password={q['password']}".encode(), kind=form), 9),
                  (S2C, n.http_response(t + 9 * SECOND, page, extra=f"Set-Cookie: {session}\r\n"), 0.05),
                  (C2S, n.http_request("POST", q["host"], "/compose/attach", agent, session, attach, f"multipart/form-data; boundary={border}"), 31),
                  (S2C, n.http_response(t + 60 * SECOND, b"attached", "text/plain"), 0.1),
                  (C2S, n.http_request("POST", q["host"], "/compose/send", agent, session, f"to={q['to'].replace('@', '%40')}&subject={q['subject'].replace(' ', '+')}&body={text}".encode(), form), 24),
                  (S2C, n.http_response(t + 90 * SECOND, b"sent", "text/plain"), 0.05)]
        segments = self.tcp(self.D, t, me, out(q["ip"]), 80, script, "webmail", rtt=0.028, rate=2.2e6)
        self.note("webmail", f"A picture of the Heron and a meeting place go to {q['to']}", "D", "webmail", first)
        building, self.B = self.B, self.D               # the phone call belongs to this capture
        self.phone_call(n.end_of(segments) + c["call"]["after"] * SECOND, me, out)
        self.B = building
        self.truth[-1]["item"] = "D"

    def surroundings(self):
        """What else the crew's server and the home connection saw."""
        c, r, relay = self.c, self.rng, self.relay
        out = lambda ip: Host(ip, self.home_gw, ttl=54)
        a, b = when(c["home"]["from"]), when(c["home"]["to"])
        for _ in range(40 if self.compact else int(620 * self.scale) + 60):
            self.browse(self.E, a + int((b - a) * r.random()), self.home, r.choice(self.agents[:1] + self.agents[2:]), resolver=out("192.0.2.53"), outside=out)
        self.E.udp(b - 2 * SECOND, self.home, out("192.0.2.53"), 50111, 53, n.dns_query(7, "www.lanternweekly.example"), "home-last")
        a, b = when(c["relay"]["from"]), when(c["relay"]["to"])
        for _ in range(150 if self.compact else int(2600 * self.scale) + 100):
            t = a + int((b - a) * r.random())
            other = Host(f"{r.choice(['192.0.2.', '198.51.100.', '203.0.113.'])}{r.randrange(1, 254)}", self.relay_gw, ttl=r.randrange(40, 60))
            if other.ip in self.known or other.ip == relay.ip:
                continue
            port, sport, seq = r.choice([22, 23, 80, 8080, 3389, 5900]), r.randrange(1024, 65000), r.getrandbits(32)
            self.C.tcp(t, other, relay, sport, port, SYN, seq, 0)
            self.C.tcp(t + 60_000, relay, other, port, sport, RST | ACK, 0, seq + 1)

    def quiet_office(self):
        """For the small edition: a few computers and a few page views, instead of a whole week of work."""
        for host in self.stations[:5]:
            for d, midnight, work in self.workdays():
                if work:
                    on, off = self.hours(host, midnight)
                    self.dhcp_lease(self.A, on, host, self.gw)
                    for _ in range(3):
                        self.browse(self.A, on + int((off - on) * self.rng.random()), host, self.agents[0] if host is not self.laptop else self.c["laptop"]["browser"])


def hash_ms(text):
    return sum(text.encode()) * 37 % 700


def build(cfg, out, scale, log):
    """scale 0 makes the small edition that ships with the program."""
    compact = scale == 0
    if compact:
        cfg = {**cfg, "file": {**cfg["file"], "size": 5_150_000}, "download": {**cfg["download"], "size": 180_000}, "checkin": {**cfg["checkin"], "every": 600}, "building_window": ["2026-05-15T21:55:00", "2026-05-16T03:30:00"]}
    began = time.time()
    os.makedirs(out, exist_ok=True)
    case = Heist(cfg, scale or 0.01, compact)
    for step in ([case.quiet_office] if compact else [case.office_day, case.nightly]) + [case.building, case.intrusion, case.scout, case.crew, case.motel, case.surroundings]:
        step()
        log(f"  {step.__name__}: {time.time() - began:.0f} s")
    case.A.packets = [p for p in case.A.packets if case.start <= p[0] <= case.end]
    case.B.packets = [p for p in case.B.packets if case.b0 <= p[0] < case.b1]
    a, b = when(cfg["relay"]["from"]), when(cfg["relay"]["to"])
    case.C.packets = [p for p in case.C.packets if a <= p[0] < b]
    names = {"A": "A_museum-gateway.pcapng", "B": "B_cameras-and-doors.pcapng", "C": "C_crew-server.pcapng", "D": "D_motel-wifi.pcapng", "E": "E_home-connection.pcapng"}
    slow, tags, stats = cfg["motel"]["clock_slow"], {}, {}
    for key, cap, extra in (("A", case.A, {}), ("B", case.B, {}), ("C", case.C, {"secrets": case.tls.keys()}), ("D", case.D, {"clock_error_ns": -slow * SECOND}), ("E", case.E, {})):
        tags[key] = cap.finish()
        path = os.path.join(out, names[key])
        cap.write(path, hardware="Wiretrail demo generator", comment="SYNTHETIC DEMONSTRATION DATA", **extra)
        stats[key] = {"file": names[key], "packets": len(cap.packets), "bytes": os.path.getsize(path), "first": iso(cap.packets[0][0]), "last": iso(cap.packets[-1][0])}
        log(f"  {key}: {stats[key]['packets']:,} packets, {stats[key]['bytes'] / 1e6:.0f} MB, {time.time() - began:.0f} s")
    sealed = sum(1 for p in case.E.packets if p[0] >= when(cfg["authority"]["home_end"]))
    import hashlib
    for entry in case.truth:
        numbers = tags[entry["item"]].get(entry.pop("tag"), [])
        entry["count"] = len(numbers)
        entry["packets"] = numbers if len(numbers) <= 400 else numbers[:200] + numbers[-200:]
    truth = {"case": cfg["id"], "seed": cfg["seed"], "scale": scale, "items": stats, "events": case.truth, "computer": cfg["laptop"]["name"], "guard": cfg["guard"]["name"],
             "clock_correction_seconds": {"D": slow}, "sealed": {"E": sealed}, "bystander_packets": len(tags["D"].get("bystander", [])),
             "plan_sha256": hashlib.sha256(case.file).hexdigest(), "picture_sha256": hashlib.sha256(picture()).hexdigest(),
             "chat": [[who, text] for talk in CHAT for _, who, text in talk]}

    def item(letter, title, by, where, how, authority, reference, start, end, content=True, **more):
        return {"letter": letter, "file": names[letter], "title": title, "collectedBy": by, "where": where, "how": how,
                "authority": {"type": authority, "reference": reference, "start": start, "end": end, "content": content, **more}}
    team = "Halvorsen, field team"
    delivery = {"timeNote": "All places in this case keep UTC, so the times on screen are also local times.", "id": cfg["id"], "name": cfg["name"], "summary": cfg["summary"], "question": cfg["question"], "items": [
        item("A", "Museum gateway", team, "Marlow House Museum, main gateway", "Mirror port on the gateway, provided by the museum", "consent", "Consent form 4 (synthetic)", "2026-05-11T00:00:00Z", "2026-05-16T23:59:59Z"),
        item("B", "Cameras and doors", team, "Marlow House Museum, building network", "Mirror port of the video and door system", "consent", "Consent form 4 (synthetic)", "2026-05-11T00:00:00Z", "2026-05-16T23:59:59Z"),
        item("C", "Crew's server", "Brandt, field team", "Rented server at a hosting company", "Capture files and TLS keys found on the server's disk", "warrant", "Warrant 26-0207 (synthetic)", cfg["relay"]["from"] + "Z", cfg["relay"]["to"] + "Z"),
        item("D", "Motel Wi-Fi", "Brandt, field team", "Motel on the coast road", "Access point's wired side", "wiretap", "Order 26-0211 (synthetic)", "2026-05-16T00:00:00Z", "2026-06-14T00:00:00Z", devices=[cfg["motel"]["mac"]]),
        item("E", "Home connection", "Provider delivery", "Internet provider", "Provider's collection device", "pen-register", "Order 26-0209 (synthetic)", "2026-05-11T00:00:00Z", cfg["authority"]["home_end"] + "Z", False)]}
    for x in delivery["items"]:
        if x["letter"] in "ABCD":
            x["sha256"] = file_sha256(os.path.join(out, names[x["letter"]]))
    for name, data in (("truth.json", truth), ("case.json", delivery)):
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
    case.tls.close()
    log(f"  done in {time.time() - began:.0f} s")
    return truth
