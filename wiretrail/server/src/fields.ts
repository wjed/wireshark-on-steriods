// The facts kept for every packet: which decoder field goes into which column.
// SPDX-License-Identifier: GPL-2.0-or-later

export interface FieldSpec {
  column: string;
  field: string;
  /** ip and mac: addresses. num: whole number. big: a whole number beyond 2 billion. real: with a fraction. */
  type: "text" | "num" | "big" | "real" | "ip" | "mac" | "flag";
}
const f = (field: string, type: FieldSpec["type"] = "text", column = field.replace(/^_ws\.col\./, "col_").replace(/[.-]/g, "_").toLowerCase()): FieldSpec => ({ column, field, type });

export const FIELDS: FieldSpec[] = [
  // What Wireshark shows as source and destination, for links that are neither Ethernet nor IP: Wi-Fi, USB, Bluetooth.
  f("_ws.col.def_src"), f("_ws.col.def_dst"),
  f("frame.protocols"), f("_ws.col.protocol"), f("_ws.col.info"), f("_ws.malformed"),
  f("eth.src", "mac"), f("eth.dst", "mac"),
  f("ip.src", "ip"), f("ip.dst", "ip"), f("ip.proto", "num"), f("ipv6.src", "ip"), f("ipv6.dst", "ip"),
  f("tcp.srcport", "num"), f("tcp.dstport", "num"), f("tcp.flags", "num"), f("tcp.len", "num"), f("tcp.stream", "num"),
  f("tcp.analysis.retransmission"),
  f("udp.srcport", "num"), f("udp.dstport", "num"), f("udp.length", "num"), f("udp.stream", "num"),
  f("icmp.type", "num"),
  f("arp.opcode", "num"), f("arp.src.hw_mac", "mac"), f("arp.src.proto_ipv4", "ip"), f("arp.dst.proto_ipv4", "ip"),
  f("dns.flags.response", "num"), f("dns.qry.name"), f("dns.qry.type", "num"), f("dns.flags.rcode", "num"), f("dns.a", "ip"), f("dns.aaaa", "ip"), f("dns.cname"),
  f("http.request.method"), f("http.host"), f("http.request.uri"), f("http.user_agent"), f("http.cookie"), f("http.set_cookie"),
  f("http.response.code", "num"), f("http.content_type"), f("http.content_length_header"), f("http.referer"), f("http.authbasic"), f("http.date"),
  f("urlencoded-form.key"), f("urlencoded-form.value"), f("mime_multipart.header.content-disposition"),
  f("tls.handshake.type"), f("tls.handshake.extensions_server_name"), f("tls.handshake.ja4"), f("tls.handshake.ja3"), f("tls.record.content_type"),
  f("dhcp.option.dhcp", "num"), f("dhcp.option.hostname"), f("dhcp.hw.mac_addr", "mac"), f("dhcp.ip.your", "ip"), f("dhcp.option.requested_ip_address", "ip"),
  f("ftp.request.command"), f("ftp.request.arg"), f("ftp.response.code", "num"), f("ftp-data.command"),
  f("smtp.req.command"), f("smtp.auth.username"), f("imf.from"), f("imf.to"), f("imf.subject"),
  f("pop.request.command"), f("pop.request.parameter"), f("imap.request.command"),
  f("sip.Method"), f("sip.Status-Code", "num"), f("sip.from.user"), f("sip.to.user"), f("sip.Call-ID"),
  f("rtp.ssrc"), f("rtp.p_type", "num"),
  // Whether a protocol appears in the decoded tree. frame.protocols misses packets that only carry the
  // middle of a longer message, so protocols that run over TCP are asked for by name.
  ...["tls", "http", "dns", "smtp", "imf", "ftp", "ftp-data", "sip", "sdp", "ssh", "smb2", "kerberos", "pop", "imap", "telnet", "urlencoded-form"].map((p) => f(p, "flag", `has_${p.replace("-", "_")}`)),
  f("ntp.xmt"), f("nbns.name"), f("kerberos.CNameString"), f("telnet.data"), f("smb2.filename"),
  // What Wireshark's own window shows: which coloring rule applied, expert notes, and the course of a TCP stream.
  f("frame.coloring_rule.name", "text", "color_rule"), f("_ws.expert.message", "text", "expert"), f("_ws.expert.severity", "text", "expert_level"), f("_ws.expert.group", "text", "expert_group"),
  f("tcp.seq", "big"), f("tcp.ack", "big"), f("tcp.window_size", "num"), f("tcp.analysis.ack_rtt", "real"), f("tcp.analysis.bytes_in_flight", "num"), f("ip.ttl", "num"), f("vlan.id", "num"),
];

/** Joins several values of one field in one packet. It cannot appear in decoded text. */
export const SEP = "\x1f";

/** Fields that stand for two columns, like Wireshark's ip.addr. */
export const PAIRS: Record<string, string[]> = {
  "eth.addr": ["eth.src", "eth.dst"], "ip.addr": ["ip.src", "ip.dst"], "ip.host": ["ip.src", "ip.dst"], "ipv6.addr": ["ipv6.src", "ipv6.dst"],
  "tcp.port": ["tcp.srcport", "tcp.dstport"], "udp.port": ["udp.srcport", "udp.dstport"],
};
export const BY_FIELD = new Map(FIELDS.map((x) => [x.field, x]));
