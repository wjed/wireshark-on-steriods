# Does splitting change what the decoder says?

Decoding on all cores means splitting a capture first. Packets between the same two hosts stay together, in their order. Anything that involves more than two hosts can then decode differently, so this was measured on Wireshark's own sample captures: every packet, every stored field, whole against split into 4 parts.

| | |
|---|---|
| Sample files up to 3 MB | 2,533 |
| Compared (more than one pair of hosts, and the decoder does not crash on them) | 502 |
| Identical in every field, stream numbers included | 444 |
| Different | 58 |
| Packets compared | 79,455 |
| Packets identical | 78,592 (98.9%) |

Every difference is explained. 30 files are listed one by one in `tests/split-known.json`. In the others only stream numbers differ, because one conversation appears both directly and inside a tunnel and so ends up in two parts. The test checks that this really is the cause. Any other difference fails the test.

## What is kept together on purpose

- ARP, DHCP, broadcast, multicast and everything without two clear hosts goes to part 0, in its order.
- Phone calls: the splitter reads where a call's audio will go and sends that audio to the part with the call setup, whichever host it comes from.
- Error reports (ICMP) go with the traffic they are about.
- A pair with more than 40,000 packets, a nightly backup for example, may have its later web connections in other parts. Connections that are already open stay where they are.

## What can still differ

1. **A third host is announced.** One host tells another where a third will connect (FTP between two servers, some call proxies). The third connection is a different pair, so the decoder shows it as plain data.
2. **A question to everyone, an answer to one.** Some discovery protocols use a port that the decoder only learns from the broadcast.
3. **One connection over several addresses** (SCTP). Relative counters restart.
4. **Two devices agree over IP, then talk without it** (PROFINET). The plain Ethernet frames stay in part 0.
5. **Notes of the expert that compare hosts.** The check of IPsec sequence numbers, for example, looks only at the key number, even across different hosts.
6. **Files that mix network packets with exported data** that has no addresses.

In all of these the bytes, addresses, ports, sizes and times are right. What is missing is the name of an inner protocol or part of the summary line.

## Stream numbers

The decoder counts streams from 0 in each part. Wiretrail counts them again over the whole item, in order of appearance. Streams inside tunnels are counted too. The test compares the result with Wireshark's own numbers.

## Numbers in the decoder's own text

The decoder writes things like "request in 29" with the packet numbers of the part. Wiretrail replaces these with the original numbers, in the list, in the notes of the expert and in the decoded tree.
