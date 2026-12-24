# Wiretrail

This is the detailed page. The introduction, with pictures and downloads, is the [front page](../.github/README.md). See also [how it works](docs/HOW-IT-WORKS.md), [for government teams](docs/FOR-GOVERNMENT.md) and [the AI behind it](docs/HOW-AI-HELPED.md).

Wireshark, and what comes after it. The window works like Wireshark, with its menus, keys and colors, over all captures of a case at once. From there the packets go through Zeek and through a pipeline that reshapes the records, and every step shows what went in, what came out and what changed. At the end stands an explanation in which every statement leads back to the packets that prove it.

**Demonstration software. Not affiliated with or endorsed by any government agency. Synthetic data.** Built on the Wireshark engine. Not affiliated with the Wireshark Foundation.

## Start

**The program:** download the zip file from the [releases](https://github.com/wjed/wireshark-on-steriods/releases), unpack it, double-click `Wiretrail.exe`. It needs Windows 10 or 11 and nothing else: Wireshark's decoder and Zeek are inside. The first start offers a short tour, and **Help**, **Take the Tour** repeats it. If Wireshark itself is installed too, any selection can be handed over to it. Windows may warn that it does not know the program, because it is not signed.

**From the source:** double-click `Wiretrail.cmd`. The first start builds the app, generates the demonstration evidence and works through it. That takes a few minutes and needs a network once, for the npm packages. After that it works with the cable pulled.

For the source you need Windows 10 or 11, Wireshark 4.6 or later, Node.js 22 or later, Python 3 with numpy and pillow, Git for Windows (its `openssl` is used once) and Microsoft Edge (for the PDF).

The demonstration script is in [docs/DEMO.md](docs/DEMO.md).

## Something to look at

**File, Open Sample** has eleven practice captures, from a museum theft in five recordings to an ordinary office morning. They are in [samples](samples). **File, Make a Huge Test Capture** makes one of up to 50 million packets out of them. All of it is generated, no real network is in it.

On the PC it was written on, a capture of 6 million packets (3.3 GB) could be searched after 3 minutes on six cores. After that, common filters took less than 0.1 seconds, statistics less than a second, and Zeek 3.6 minutes.

## What it does

The window is Wireshark's: the same menus, toolbar, colors and keys. What Wireshark does not have opens as a window over the packets, and Esc closes it. It is in one added menu, **Insights**, with a red number for serious alerts. Zeek, the pipeline and the trace are in **Tools**, the case is in **File, Case**. A packet that belongs to an alert says so above its details. **Theme**, at the bottom right, offers Midnight and Deep Blue.

| | |
|---|---|
| **Case board** | Where each piece of evidence is, who has it, what was found in plain words, and questions to the analyst |
| **Intake** | Hashes each file before anything else, stores a checked read-only copy, keeps a custody log in which every entry contains the hash of the one before. Catches duplicates, cut-off files and wrong clocks |
| **Authority lock** | Packets outside the authorized dates are sealed. If only addressing may be read, content is removed before decoding. If an order covers certain devices, everyone else's content stays hidden. The rules are in [policy/authority-rules.json](policy/authority-rules.json). They are demonstration rules, not legal advice |
| **What happened** | The few events that matter, in time order, each with its proof |
| **First look** | The questions everyone asks first: what is it, is it complete, how much can be read, whose devices, where did the data go, what is unusual, what can it not tell, and which records others may hold, with exact times |
| **Indicators** | Every address, name, file hash, account and fingerprint in the case, to export as CSV or STIX 2.1. Paste a list of your own and see what of it is in the case |
| **3D** | Through time: devices in the middle, servers around them, time going up, and what repeats becomes a ladder. Play shows the traffic moving. Choose an address, and everything else steps back. Landscape: one row for each device, as high as what it sent. Ports: every connection as a point, where a port scan draws a line across the network |
| **Find anywhere** | Ctrl+Shift+F: one word, looked for in devices, names, files, accounts, alerts, Zeek lines and packets |
| **Overview** | Charts that build themselves. Every bar is a filter |
| **What people and machines did** | Steady streams that stop, such as cameras. Commands to door and machine controllers (Modbus) that are outside of all routine, and which computer asked for them. One account used on two computers at once. Chats (IRC) as a transcript, each line with its packet. And whether orders came from outside just before |
| **Compare Captures** | File, Merge puts several captures into one list, in order of time. If they recorded the same event, the same packets are recognized, also behind a router that changed the addresses. Then Statistics, Compare Captures shows when each one recorded, whose clock is wrong and by how much, which packets one recorder missed, and what changed between two days. Clocks are lined up on request, in the results only, and it can be taken back |
| **Packets** | Wireshark's window over the whole case: packet list, details and bytes, display filters with completion, right-click menus, follow stream, coloring rules, any field as a column, Statistics, I/O graphs, stream graphs, expert information. Drop any capture on it to open it |
| **Zeek logs** | The real Zeek reads the released packets. Every line of every log opens the packets it came from, and shows which packet field each value stands for |
| **Pipeline** | Records go through routes and steps: rename, mask, drop, sample, sum up, look up. Before and after for every step, on real records. Whole runs write JSON, CSV, Splunk or Elastic files on this PC. This is Wiretrail's own engine. It is not Cribl and is not made by Cribl |
| **Trace** | One conversation through all stages side by side: bytes, packets, Zeek's lines, the record that leaves the pipeline |
| **Alerts** | Each says what it saw, what its limit was, and which innocent explanation could fit |
| **Link graph** | Devices, servers, accounts and files across all captures, with a replay |
| **Who and what** | A page for each device, address, name, account and file, and evidence for and against two devices being the same |
| **Case file** | Pins, review, a report as web page and PDF, and "Check again" |

## How it works

```
captures -> intake     hash, copy, custody log
         -> splitter   authority lock, by pair of hosts, keeps the original packet numbers
         -> tshark     one per part, on all cores -> facts in DuckDB

questions, charts, graph, detectors  <- DuckDB
packet detail, streams, files        <- sharkd, on a small slice cut for that click

parts -> Zeek, one per part -> log lines, each tied to its conversation and packet
packets, conversations or Zeek lines -> pipeline -> files, each record tied to what it was made of
```

The splitter is the only code that reads an evidence file after it has been stored, apart from hashing. Everything else works on the parts it writes. That is why nothing sealed or removed can be reached from a screen, the service or an export.

Wiretrail adds a few filter fields of its own: `wr.item` (evidence item), `wr.conv` (conversation), `wr.addr`, `wr.src`, `wr.dst` (shown address), `wr.proto` (protocol column) `wr.app` (protocol of the whole conversation), `wr.layer` (a protocol in the list of layers), `wr.line` (the packets behind one line of Zeek), `wr.expert` (one expert message) and `wr.out` (the packets behind one record of a pipeline run). `frame.number`, `tcp.stream` and `udp.stream` are the numbers Wireshark gives for the original file.

Evidence and results are in `wiretrail-data`, next to the repository folder. Everything under a case's `derived` folder can be deleted and rebuilt.

## Tests

```
node tools/build.mjs
node dist/tests.mjs unit     seconds
node dist/tests.mjs case     a small case end to end: filters by both routes, sealing, tampering, the service
node dist/tests.mjs blind    a measurement: which attacks of which strength are missed, see docs/WHAT-IT-MISSES.md
node dist/tests.mjs heist    the museum case in its small edition, every finding against what really happened
node dist/tests.mjs full     the finished demonstration cases against their truth files, and the speed limits
node dist/tests.mjs native <case>      coloring, hierarchy, conversations, endpoints and expert notes against tshark
node dist/tests.mjs merge              one event from three recorders with known clock errors and losses
node dist/tests.mjs transform <case>   Zeek against Wireshark, the lock, and every pipeline
node dist/tests.mjs any 40/0     every 40th of Wireshark's sample captures through every screen
node dist/tests.mjs volume <file>    one huge capture, with times
node dist/tests.mjs split    split against unsplit on Wireshark's own samples
```

What splitting changes is in [docs/SPLIT.md](docs/SPLIT.md). Changes to Wireshark's own files are in [UPSTREAM-CHANGES.md](UPSTREAM-CHANGES.md).

## The program

`node tools/desktop.mjs` builds `Wiretrail.exe` from [desktop/main.cpp](desktop/main.cpp): a small Windows program that starts the local service, shows its page in a window (Microsoft Edge WebView2) and ends the service with the window. `node tools/package.mjs` puts it into a folder and a zip file with everything it needs. A file `settings.ini` next to the program can set `WIRETRAIL_DATA`, `WIRETRAIL_ENGINE`, `WIRETRAIL_ZEEK` and `WIRETRAIL_CORES`.

## Zeek

Zeek is optional and not part of this repository. Without it the Zeek screen is not there, and pipelines work on packets and conversations. How to build it on Windows is in [docs/ZEEK.md](docs/ZEEK.md).

## The optional local model

Wiretrail is complete without it. With a model on the same PC you can ask in plain words, and have findings drafted. The model proposes a filter, the engine checks it, and code works out the answer. In a draft, code compares every number, time and name with the facts the model cites and drops what does not match. A person has to accept a draft before it can reach a report.

Put an `ai.json` in `wiretrail-data`. Either name a program to start:

```json
{ "name": "...", "maker": "...", "license": "...", "program": "C:/path/llama-server.exe", "port": 4782, "args": ["--model", "C:/path/model.gguf", "--ctx-size", "12288", "--jinja"] }
```

or a server that is already running on this PC, with an OpenAI-style API: `{ "name": "...", "maker": "...", "url": "http://127.0.0.1:8080" }`. Addresses on other machines are refused.

## What real use would still need

This is a demonstration. Before anyone uses something like it on real evidence, at least this is missing:

- Logins, roles tied to people, and access control. The role switch here is for showing, not for security
- Security accreditation and an independent security test
- Approved encryption for evidence at rest, and key management
- Backups, retention and disposal rules
- Legal review of the authority rules, and of every sentence a report can contain
- A custody log that is countersigned or stored somewhere its keeper cannot rewrite
- Validation of the detectors on real traffic with a known attack in it. What was tried so far is in [docs/REAL-TRAFFIC.md](docs/REAL-TRAFFIC.md)
- Work by several people on several PCs

## Known limits

- The authority lock knows devices by hardware or network address. It cannot tell accounts apart on a shared device.
- Removing content also removes names in DNS, TLS and DHCP. Some authorities may allow more.
- The confidence in a device match is a rule of thumb, not a probability. Both sides of the evidence are always shown.
- Names given by devices and servers can be wrong or faked. The app shows where each name came from.
- Encrypted content is readable only with keys that came with the evidence. There is no password cracking and no live capture.
- The Statistics menu has the parts of Wireshark's that this kind of work uses, not all of them. "Open Displayed Packets in Wireshark" hands the packets over for the rest.
- One Zeek runs for each part of a capture, so scripts that compare many hosts see only one part at a time.
- Hardware address vendors, locations and reputations are not looked up, because the app has no network.

## License

GPL-2.0-or-later, like Wireshark. See `COPYING` in the main folder. The page also contains Apache ECharts (Apache 2.0), which can be combined with this code under version 3 of the GPL. React, DuckDB Graphology, three.js and Node.js are MIT. The window uses Microsoft's WebView2 loader (BSD). The fonts Rajdhani, Inter and IBM Plex Mono are under the SIL Open Font License. "Wireshark" is a registered trademark of the Wireshark Foundation.
