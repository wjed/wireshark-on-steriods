# Wiretrail demo traffic generator: packet building blocks.
# Copyright 2026 the Wiretrail authors
# SPDX-License-Identifier: GPL-2.0-or-later
"""Builds believable packets without touching a network.

Nothing here opens a socket or reads an interface. TLS sessions are real: client and
server run in this process and talk through memory buffers, so the bytes decrypt with the
key log this module collects.
"""
import ipaddress
import os
import shutil
import ssl
import struct
import subprocess
import tempfile

SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04
C2S, S2C = 0, 1


def ns(seconds):
    return round(seconds * 1e9)


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


_ip_cache = {}


def ip4(text):
    raw = _ip_cache.get(text)
    if raw is None:
        raw = _ip_cache[text] = ipaddress.IPv4Address(text).packed
    return raw


def checksum(data):
    """Internet checksum. 2**16 is 1 modulo 65535, so one big division adds all words."""
    if len(data) & 1:
        data += b"\0"
    total = int.from_bytes(data, "big") % 0xFFFF
    return (~total & 0xFFFF) if total else 0xFFFF


class Capture:
    """Packets as one vantage point sees them."""

    def __init__(self, name):
        self.name = name
        self.packets = []       # (time in ns, order, bytes, tag)
        self._ids = {}

    def add(self, t_ns, frame, tag=None):
        self.packets.append((t_ns, len(self.packets), frame, tag))

    def ip_id(self, src):
        value = (self._ids.get(src, struct.unpack("!H", ip4(src)[2:])[0]) + 1) & 0xFFFF
        self._ids[src] = value
        return value

    def ipv4(self, t_ns, smac, dmac, src, dst, proto, body, ttl=64, tag=None):
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), self.ip_id(src),
                           0x4000, ttl, proto, 0, ip4(src), ip4(dst))
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
        self.add(t_ns, dmac + smac + b"\x08\x00" + head + body, tag)

    def udp(self, t_ns, a, b, sport, dport, data, tag=None):
        length = 8 + len(data)
        pseudo = ip4(a.ip) + ip4(b.ip) + struct.pack("!HH", 17, length)
        head = struct.pack("!HHH", sport, dport, length)
        value = checksum(pseudo + head + b"\0\0" + data)
        self.ipv4(t_ns, a.mac, b.mac, a.ip, b.ip, 17,
                  head + struct.pack("!H", value or 0xFFFF) + data, a.ttl, tag)

    def tcp(self, t_ns, a, b, sport, dport, flags, seq, ack, data=b"", tag=None):
        options = b""
        if flags & SYN:
            options = b"\x02\x04\x05\xb4\x01\x03\x03\x08\x01\x01\x04\x02"
        offset = (20 + len(options)) // 4
        window = 64240 if flags & SYN else 1026
        head = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                           offset << 4, flags, window, 0, 0) + options
        pseudo = ip4(a.ip) + ip4(b.ip) + struct.pack("!HH", 6, len(head) + len(data))
        value = checksum(pseudo + head + data)
        head = head[:16] + struct.pack("!H", value) + head[18:]
        self.ipv4(t_ns, a.mac, b.mac, a.ip, b.ip, 6, head + data, a.ttl, tag)

    def arp(self, t_ns, op, smac, sip, tmac, tip, tag=None):
        dst = b"\xff" * 6 if op == 1 else tmac
        body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + smac + ip4(sip) + \
            (b"\0" * 6 if op == 1 else tmac) + ip4(tip)
        self.add(t_ns, dst + smac + b"\x08\x06" + body + b"\0" * 18, tag)

    def play(self, t_offset_ns, a, b, sport, dport, segments, tag=None):
        """Write one TCP session as this vantage point sees it (a: client, b: server)."""
        for (t, way, flags, seq, ack, data) in segments:
            if way == C2S:
                self.tcp(t + t_offset_ns, a, b, sport, dport, flags, seq, ack, data, tag)
            else:
                self.tcp(t + t_offset_ns, b, a, dport, sport, flags, seq, ack, data, tag)

    def finish(self):
        """Sort by time. Returns {tag: [packet numbers]} with numbers starting at 1."""
        self.packets.sort(key=lambda p: (p[0], p[1]))
        tags = {}
        for number, packet in enumerate(self.packets, 1):
            if packet[3] is not None:
                tags.setdefault(packet[3], []).append(number)
        return tags

    def write(self, path, clock_error_ns=0, secrets=None, cut_last=0, hardware="", comment=""):
        """Write pcapng. clock_error_ns moves every timestamp, like a badly set clock."""
        def option(code, data):
            return struct.pack("<HH", code, len(data)) + data + b"\0" * (-len(data) % 4)

        def block(kind, body):
            size = 12 + len(body)
            return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

        with open(path, "wb", buffering=1 << 20) as out:
            options = option(2, hardware.encode()) + option(4, b"Wiretrail demo generator")
            if comment:
                options = option(1, comment.encode()) + options
            out.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
                            + options + option(0, b"")))
            out.write(block(1, struct.pack("<HHI", 1, 0, 262144)
                            + option(2, self.name.encode()) + option(9, b"\x09") + option(0, b"")))
            if secrets:
                data = secrets.encode()
                out.write(block(0x0A, struct.pack("<II", 0x544C534B, len(data))
                                + data + b"\0" * (-len(data) % 4)))
            for (t, _, frame, _) in self.packets:
                t += clock_error_ns
                size = len(frame)
                pad = -size % 4
                total = 32 + size + pad
                out.write(struct.pack("<IIIIIII", 6, total, 0, t >> 32, t & 0xFFFFFFFF, size, size))
                out.write(frame)
                out.write(b"\0" * pad + struct.pack("<I", total))
        if cut_last:
            with open(path, "r+b") as out:
                out.truncate(os.path.getsize(path) - cut_last)


class Host:
    def __init__(self, ip, hw, name="", ttl=64):
        self.ip, self.mac, self.name, self.ttl = ip, hw if isinstance(hw, bytes) else mac(hw), name, ttl

    def at(self, ip=None, hw=None, ttl=None):
        """The same machine as another vantage point sees it (address translation, routing)."""
        return Host(ip or self.ip, hw or self.mac, self.name, ttl or self.ttl)


def tcp_session(rng, t0_ns, script, rtt=0.03, rate=4e6, mss=1460, close=True, loss=0.0):
    """Turn [(direction, bytes, delay seconds)] into timed TCP segments."""
    seq = [rng.getrandbits(32), rng.getrandbits(32)]
    out = []
    half = rtt / 2
    base = t0_ns
    clock = 0.0             # seconds after t0, kept small so that floats stay exact

    def put(at, way, flags, data=b""):
        out.append((base + ns(at), way, flags, seq[way], seq[1 - way] if flags & ACK else 0, data))

    put(0, C2S, SYN)
    seq[0] += 1
    put(half * 1.9, S2C, SYN | ACK)
    seq[1] += 1
    put(half * 1.95, C2S, ACK)
    clock = half * 2
    last_way = C2S
    for (way, data, delay) in script:
        clock += delay + (half if way != last_way else 0) + rng.random() * 0.0004
        last_way = way
        count = 0
        size = len(data)
        for start in range(0, size, mss):
            chunk = data[start:start + mss]
            final = start + mss >= size
            put(clock, way, ACK | (PSH if final else 0), chunk)
            if loss and rng.random() < loss:        # lost further on, so the sender sends it again
                out.append((base + ns(clock + rtt * 0.3 + 0.2), way, ACK | (PSH if final else 0), seq[way], seq[1 - way], chunk))
            seq[way] += len(chunk)
            count += 1
            if count % 2 == 0 or final:
                out.append((base + ns(clock + rtt * 0.4), 1 - way, ACK, seq[1 - way], seq[way], b""))
            clock += len(chunk) / rate
        clock += rtt * 0.41
    if close:
        clock += 0.002
        put(clock, C2S, FIN | ACK)
        seq[0] += 1
        put(clock + half, S2C, FIN | ACK)
        seq[1] += 1
        put(clock + half * 1.1, C2S, ACK)
    return out


def end_of(segments):
    return max(s[0] for s in segments)


def find_openssl():
    path = shutil.which("openssl")
    if path:
        return path
    for guess in (r"C:\Program Files\Git\mingw64\bin\openssl.exe", r"C:\Program Files\Git\usr\bin\openssl.exe"):
        if os.path.exists(guess):
            return guess
    raise SystemExit("openssl.exe was not found. It comes with Git for Windows.")


class Tls:
    """Runs real TLS sessions in memory and keeps the keys."""

    PROFILES = {
        # name: (TLS 1.2 ciphers, ALPN, curve). Different sets give different fingerprints.
        "browser-a": (("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                      "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"), ["h2", "http/1.1"]),
        "browser-b": (("ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                      "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"), ["h2", "http/1.1"]),
        "service": ("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384", None),
        "agent-1": ("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-CCM8:ECDHE-ECDSA-AES128-GCM-SHA256", None),
        "agent-2": ("ECDHE-ECDSA-AES256-CCM:ECDHE-ECDSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256", ["http/1.1"]),
        "server-tool": ("ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305", ["http/1.1"]),
    }

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="wiretrail-tls-")
        self.keylog = os.path.join(self.dir, "keys.log")
        self.clients, self.servers = {}, {}
        cert, key = os.path.join(self.dir, "c.pem"), os.path.join(self.dir, "k.pem")
        env = dict(os.environ, MSYS_NO_PATHCONV="1")
        subprocess.run([find_openssl(), "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650",
                        "-subj", "/CN=demo.example", "-keyout", key, "-out", cert],
                       check=True, capture_output=True, env=env)
        for log in (False, True):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            context.set_alpn_protocols(["http/1.1"])
            context.num_tickets = 1
            if log:
                context.keylog_filename = self.keylog
            self.servers[log] = context

    def client(self, profile):
        if profile not in self.clients:
            ciphers, alpn = self.PROFILES[profile]
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_ciphers(ciphers)
            if alpn:
                context.set_alpn_protocols(alpn)
            self.clients[profile] = context
        return self.clients[profile]

    def session(self, profile, name, exchange, log=False):
        """Encrypt [(direction, bytes, delay)] and return the script of bytes on the wire."""
        c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
        client = self.client(profile).wrap_bio(c_in, c_out, server_hostname=name)
        server = self.servers[log].wrap_bio(s_in, s_out, server_side=True)
        script = []

        def flush(way, delay=0.0):
            source, sink = (c_out, s_in) if way == C2S else (s_out, c_in)
            data = source.read()
            if data:
                sink.write(data)
                script.append((way, data, delay))

        done_c = done_s = False
        for _ in range(8):
            if not done_c:
                try:
                    client.do_handshake()
                    done_c = True
                except ssl.SSLWantReadError:
                    pass
            flush(C2S, 0.0006)
            if not done_s:
                try:
                    server.do_handshake()
                    done_s = True
                except ssl.SSLWantReadError:
                    pass
            flush(S2C, 0.0009)
            if done_c and done_s:
                break
        for (way, data, delay) in exchange:
            sender, receiver = (client, server) if way == C2S else (server, client)
            sender.write(data)
            flush(way, delay)
            left = len(data)
            while left > 0:         # the receiver has to read, or the buffers only grow
                left -= len(receiver.read(1 << 20))
        try:
            client.unwrap()
        except ssl.SSLError:
            pass
        flush(C2S, 0.0003)
        return script

    def keys(self):
        with open(self.keylog, encoding="ascii") as f:
            return "".join(line for line in f if not line.startswith("#"))

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


# Small protocol helpers ---------------------------------------------------------------

def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


QTYPE = {"A": 1, "TXT": 16, "PTR": 12}


def dns_query(ident, name, qtype="A"):
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", QTYPE[qtype], 1)


def dns_answer(ident, name, answers, qtype="A", ttl=300, rcode=0):
    head = struct.pack("!HHHHHH", ident, 0x8180 | rcode, 1, len(answers), 0, 0)
    body = dns_name(name) + struct.pack("!HH", QTYPE[qtype], 1)
    for value in answers:
        if qtype == "A":
            data = ip4(value)
        elif qtype == "TXT":
            data = bytes([len(value)]) + value.encode()
        else:
            data = dns_name(value)
        body += b"\xc0\x0c" + struct.pack("!HHIH", QTYPE[qtype], 1, ttl, len(data)) + data
    return head + body


def dhcp(op, kind, xid, hw, name="", yours="0.0.0.0", server="0.0.0.0", asked=""):
    head = struct.pack("!BBBBIHH4s4s4s4s", op, 1, 6, 0, xid, 0, 0, ip4("0.0.0.0"), ip4(yours),
                       ip4(server), ip4("0.0.0.0")) + hw + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63"
    options = bytes([53, 1, kind])
    if op == 1:
        options += bytes([61, 7, 1]) + hw
        if name:
            options += bytes([12, len(name)]) + name.encode()
        if asked:
            options += b"\x32\x04" + ip4(asked)
        options += bytes([60, 8]) + b"MSFT 5.0" + bytes([55, 4, 1, 3, 6, 15])
    else:
        options += b"\x36\x04" + ip4(server) + b"\x33\x04" + struct.pack("!I", 86400) + \
            b"\x01\x04\xff\xff\xff\x00" + b"\x03\x04" + ip4(server) + b"\x06\x04" + ip4(server)
    return head + options + b"\xff"


NTP_EPOCH = 2208988800


def ntp(mode, t_ns, originate_ns=0):
    def stamp(value):
        if not value:
            return b"\0" * 8
        return struct.pack("!II", value // 10**9 + NTP_EPOCH, ((value % 10**9) << 32) // 10**9)
    stratum = 2 if mode == 4 else 0
    return struct.pack("!BBbb", 0x20 | mode, stratum, 6, -23) + b"\0\0\1\0" * 2 + \
        (ip4("192.0.2.123") if mode == 4 else b"\0" * 4) + stamp(t_ns if mode == 4 else 0) + \
        stamp(originate_ns) + stamp(t_ns if mode == 4 else 0) + stamp(t_ns)


def http_request(method, host, path, agent, cookie="", body=b"", kind="", extra=""):
    head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nAccept: */*\r\n"
    if cookie:
        head += f"Cookie: {cookie}\r\n"
    if kind:
        head += f"Content-Type: {kind}\r\n"
    if body or method == "POST":
        head += f"Content-Length: {len(body)}\r\n"
    return (head + extra + "\r\n").encode() + body


def http_date(t_ns):
    from email.utils import formatdate
    return formatdate(t_ns / 1e9, usegmt=True)


def http_response(t_ns, body=b"", kind="text/html", status="200 OK", extra="", server="nginx"):
    head = f"HTTP/1.1 {status}\r\nDate: {http_date(t_ns)}\r\nServer: {server}\r\n"
    if body or status.startswith("200"):
        head += f"Content-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
    return (head + extra + "\r\n").encode() + body


def ulaw(samples):
    """16-bit PCM (numpy array) to G.711 mu-law bytes."""
    import numpy as np
    x = np.clip(samples.astype(np.int32), -32635, 32635)
    sign = np.where(x < 0, 0x80, 0)
    x = np.abs(x) + 132
    exponent = np.floor(np.log2(x)).astype(np.int32) - 7
    mantissa = (x >> (exponent + 3)) & 0x0F
    return (~(sign | (exponent << 4) | mantissa) & 0xFF).astype(np.uint8).tobytes()
