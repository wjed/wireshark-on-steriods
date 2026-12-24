// What one packet does, in a sentence. Built only from what the decoder says about it. Unknown things get no sentence.
// SPDX-License-Identifier: GPL-2.0-or-later
export interface PlainRow { sn: string; dn: string; proto: string; info: string; tf: number | null; code: number | null; decoded: boolean; flag?: number }
const SERVICES: Record<string, string> = { 20: "file transfer", 21: "file transfer", 22: "SSH", 23: "Telnet", 25: "mail", 53: "names", 80: "web", 110: "mail", 139: "Windows shares", 143: "mail", 443: "encrypted web", 445: "Windows shares", 587: "mail", 993: "mail", 995: "mail", 1433: "a database", 3306: "a database", 3389: "remote desktop", 5060: "phone calls", 8080: "web" };
const door = (p: string) => `port ${p}${SERVICES[p] ? ` (${SERVICES[p]})` : ""}`;

export function plain(r: PlainRow): string {
  const { sn: a, dn: b, proto: p } = r, i = r.info ?? "";
  let m: RegExpExecArray | null;
  if (!r.decoded) return "";
  if (p === "ARP") {
    if ((m = /^Who has (\S+)\? Tell (\S+)/.exec(i))) return `${m[2].replace(/\?$/, "")} asks everyone on this network: which device has the address ${m[1]}?`;
    if ((m = /^(\S+) is at (\S+)/.exec(i))) return `The device ${m[2]} answers: ${m[1]} is me.`;
    return "";
  }
  if (/^(DNS|MDNS|LLMNR)$/.test(p)) {
    if ((m = /^Standard query response 0x\w+ No such name \w+ (\S+)/.exec(i))) return `${a} tells ${b}: there is no such name as ${m[1]}.`;
    if ((m = /^Standard query response 0x\w+ (\w+) (\S+)(?:.*?\bA+ ([\d.]+|[0-9a-f:]{6,}))?/.exec(i))) return m[3] && /^A/.test(m[1]) ? `${a} answers ${b}: ${m[2]} has the address ${m[3]}.` : `${a} answers ${b}'s question about ${m[2]}.`;
    if ((m = /^Standard query 0x\w+ (\w+) (\S+)/.exec(i))) return /^A+$/.test(m[1]) ? `${a} asks ${b}: what is the address of ${m[2]}?` : `${a} asks ${b} about ${m[2]} (${m[1]} record).`;
    return "";
  }
  if (p === "DHCP") {
    if (/^DHCP Discover/.test(i)) return "A device has just joined and asks for an address."; if (/^DHCP Offer/.test(i)) return `${a} offers an address.`;
    if (/^DHCP Request/.test(i)) return "A device asks to use an address on this network."; if (/^DHCP ACK/.test(i)) return `${a} confirms: ${b} may use its address.`; return "";
  }
  if (/^HTTP/.test(p)) {
    if ((m = /^(GET|HEAD) (\S+) HTTP/.exec(i))) return `${a} asks the web server ${b} for ${m[2].length > 70 ? `${m[2].slice(0, 70)}...` : m[2]}. This can be read by anyone on the way.`;
    if ((m = /^(POST|PUT) (\S+) HTTP/.exec(i))) return `${a} sends data to ${m[2].length > 70 ? `${m[2].slice(0, 70)}...` : m[2]} on the web server ${b}. This can be read by anyone on the way.`;
    if ((m = /^HTTP\/[\d.]+ (\d+)/.exec(i))) { const c = +m[1]; return `The web server ${a} answers ${b}: ${c < 300 ? "here it is" : c === 304 ? "you already have the newest version" : c < 400 ? "look somewhere else" : c === 401 || c === 403 ? "you may not" : c === 404 ? "there is no such page" : c < 500 ? "that request was wrong" : "something broke here"} (${c}).`; }
  }
  if (/^(TLS|SSL)/.test(p)) {
    if (/Client Hello/.test(i)) { m = /SNI=([^)\s]+)/.exec(i); return `${a} starts an encrypted connection to ${m ? `${m[1]} (${b})` : b}. The name is the last thing that can be read.`; }
    if (/Server Hello/.test(i)) return `${a} agrees on the encryption with ${b}.`;
    if (/Application Data/.test(i)) return `Encrypted data from ${a} to ${b}. Its size and time can be seen, its content cannot.`;
    if (/Alert/.test(i)) return `${a} sends ${b} a notice about their encrypted connection, often that it ends.`;
    return "";
  }
  if (p === "TCP" && r.tf !== null) {
    if ((m = /^(?:\[[^\]]*\] )?(\d+) \u2192 (\d+)/.exec(i))) {
      if (/^\[TCP Retransmission|^\[TCP Fast Retransmission|^\[TCP Spurious/.test(i)) return `${a} sends something to ${b} a second time, because no confirmation came.`;
      if (/^\[TCP Dup ACK/.test(i)) return `${a} tells ${b} again how far it has got. A piece may be missing.`;
      if ((r.tf & 0x12) === 0x12) return `${a} answers on ${door(m[1])}: yes, come in.`;
      if (r.tf & 2) return `${a} knocks at ${door(m[2])} of ${b}.`;
      if (r.tf & 4) return `${a} refuses or breaks off the connection with ${b}.`;
      if (r.tf & 1) return `${a} tells ${b} that it has nothing more to send.`;
      const len = /\bLen=(\d+)/.exec(i)?.[1];
      if (len === "0") return `${a} confirms to ${b} what it has received. It carries no data itself.`;
      if (len) return `${a} sends ${b} ${(+len).toLocaleString("en-US")} bytes, a piece of something longer.`;
    }
    return "";
  }
  if (p === "ICMP") { if (/^Echo \(ping\) request/.test(i)) return `${a} asks ${b}: are you there?`; if (/^Echo \(ping\) reply/.test(i)) return `${a} answers ${b}: I am here.`; if (/^Destination unreachable/.test(i)) return `${a} tells ${b} that something could not be delivered.`; return ""; }
  if (p === "NTP") return /client/.test(i) ? `${a} asks ${b} what time it is.` : /server/.test(i) ? `${a} tells ${b} the time.` : "";
  if (p === "FTP") {
    if ((m = /^Request: USER (\S+)/.exec(i))) return `${a} logs in to the file server ${b} as ${m[1]}.`;
    if (/^Request: PASS/.test(i)) return `${a} sends its password to the file server ${b}, unencrypted.`;
    if ((m = /^Request: RETR (.+)/.exec(i))) return `${a} fetches the file ${m[1]} from ${b}.`; if ((m = /^Request: STOR (.+)/.exec(i))) return `${a} puts the file ${m[1]} on ${b}.`; return "";
  }
  if (/^SIP/.test(p)) { if ((m = /INVITE sip:([^@\s]+)/.exec(i))) return `${a} calls ${m[1]}.`; if (/180 Ringing/.test(i)) return "The phone at the other end rings."; if (/^Request: BYE/.test(i)) return `${a} hangs up.`; return ""; }
  if (p === "RTP") return `A fraction of a second of sound or picture from ${a} to ${b}.`;
  return "";
}
