# How it works

Wiretrail is a local program. A small window shows a page, the page talks to a service on the same computer, and the service runs Wireshark's tools. Nothing listens on the network: the service accepts connections from this computer only, and only from its own page.

## From a file to a finding

```mermaid
flowchart TD
  F[Recording] -->|hash, read-only copy, custody log| I[Intake]
  I --> S[Splitter: seals, removes or hides what the authority does not cover]
  S -->|parts, by pair of hosts| T[tshark, one per core]
  S -->|the same parts| Z[Zeek]
  T --> D[(DuckDB: one row per packet)]
  Z --> D
  D --> A[Devices, files, calls, accounts, chats]
  A --> M[Same packet in several recordings, clocks]
  M --> X[Detectors]
  X --> W[What happened]
```

**1. Intake.** The file is hashed first. A second copy, a cut-off file or a clock that is off is noticed here.

**2. The splitter** ([splitter.ts](../server/src/splitter.ts)) reads the file once and writes parts, keeping each conversation in one piece and each packet's original number. It is the only code that sees the stored evidence, and it applies the authority rules. That is why nothing sealed can be reached later. What splitting changes, and what not, is measured in [SPLIT.md](SPLIT.md).

**3. Decoding.** Each part goes through `tshark`, unchanged, at the same time as the others. About a hundred fields of every packet go into a [DuckDB](https://duckdb.org) table.

**4. Questions.** A display filter is translated into a database query if the table can answer it exactly. Otherwise Wireshark's engine answers. Both give the same packets, and the tests check that. This is why a filter over two million packets takes a fraction of a second.

**5. One packet.** A click cuts a small file with that conversation and gives it to `sharkd`, Wireshark's service. The fields and bytes you see are Wireshark's own.

**6. Findings.** Files are recovered from web, FTP, Windows share and TFTP traffic and hashed. Calls are rebuilt. Devices are compared over all recordings. The detectors look for patterns such as regular check-ins, unusual uploads, scans, data hidden in name lookups, cameras that stop, doors that are switched outside of all routine, and one account on two computers.

**7. The story** takes the strongest findings, joins what belongs together, and puts them in order. Nothing is written that has no proof attached.

## The same packet, seen twice

Two recorders on one path see the same packet, but a router changes its addresses, ports and hop counter. Wiretrail makes a fingerprint of what a router leaves alone, such as TCP's sequence numbers. Pairs of fingerprints give the difference between two clocks. The hop counter tells the direction, which separates a wrong clock from the time the packet was on its way. Details are in [merge.ts](../server/src/merge.ts).

## Where things are

| Folder | What |
|---|---|
| [server/src](../server/src) | The service: intake, splitter, filters, detectors, story, report |
| [web/src](../web/src) | The window's contents |
| [desktop](../desktop) | The programs for Windows (C++, WebView2) and Mac (Swift, WebKit) that show it |
| [generator](../generator) | Writes the practice cases. No real traffic is used |
| [tests](../tests) | Tests, most of them against Wireshark's own tools |
| [policy](../policy) | The authority rules |

## Building it

Node.js 22 and Wireshark 4.6 are enough for the service and the page:

```
cd wiretrail
npm ci
node tools/build.mjs
node dist/server.mjs --open
```

The programs are made by `tools/desktop.mjs` and `tools/package.mjs` on Windows, and by `tools/package-mac.mjs` on a Mac.
