<p align="center"><img src="../wiretrail/brand/emblem.svg" width="96" alt=""></p>
<h1 align="center">Wiretrail</h1>
<p align="center"><b>Wireshark shows you every packet. Wiretrail tells you what happened, and proves it with those packets.</b></p>
<p align="center">
<a href="https://github.com/wjed/wireshark-on-steriods/releases/latest"><b>Download</b></a> ·
<a href="#try-it-in-two-minutes">Try it</a> ·
<a href="#why-a-government-team-might-want-it">For government teams</a> ·
<a href="../wiretrail/docs/HOW-IT-WORKS.md">How it works</a> ·
<a href="../wiretrail/docs/HOW-AI-HELPED.md">The AI behind it</a> ·
<a href="#credit">Credit</a>
</p>

![What happened: the night of a museum theft, beside the packets that prove it](../wiretrail/docs/images/story.png)

Wiretrail is a program for people who have to explain network traffic to somebody else. It opens like [Wireshark](https://www.wireshark.org), with the same menus, colors, keys and filter language, because it is built on Wireshark's engine. Then it goes further: it puts all recordings of a case into one list, works out which events matter, says so in plain words, and links every sentence to the packets behind it.

It runs on your own computer. It never sends anything anywhere, and it does not record traffic. It only reads recordings that you already have.

> **Demonstration software.** Not affiliated with or endorsed by any government agency, or by the Wireshark Foundation. Every case and sample in it is invented and generated.

## Download

| | | |
|---|---|---|
| **Windows** 10 or 11 | [Latest release](https://github.com/wjed/wireshark-on-steriods/releases/latest), the file ending in `windows-x64.zip` | Unpack it, double-click `Wiretrail.exe` |
| **Mac** with an Intel chip | The file ending in `mac-intel.zip` | Unpack it, move **Wiretrail** to Applications, open it |
| **Mac** with an Apple chip (M1 or later) | The file ending in `mac-apple-silicon.zip` | The same. Not yet tried on such a Mac. If it does not start, use the Intel version |

Nothing else has to be installed. Wireshark's decoder is inside.

The programs are not signed with a paid certificate, so the first start needs one more step:
- **Windows** may show a warning: choose **More info**, **Run anyway**.
- **Mac** (macOS 12 or later, tested on 15) refuses at first: open **System Settings**, **Privacy & Security**, scroll down, and choose **Open Anyway**.

The SHA-256 of each download is in its release notes.

## Try it in two minutes

1. Start the program and click **Take the tour**. It lights up each part of the window and says what it is for. **Help**, **Take the Tour** starts it again at any time.
2. Open the first sample, **The night the cameras went dark**. At 02:11 three cameras in a museum stop, a door opens, and a jeweled bird is gone. The system's log names the night guard.
3. Choose **Insights**, **What happened**, and find out whether he did it.

## What it does

| | |
|---|---|
| ![The packet list with three recordings](../wiretrail/docs/images/packets.png) | **It is Wireshark, for a whole case.** Several recordings in one list, in order of time. Two million packets answer a filter in a fraction of a second. |
| ![Traffic in three dimensions](../wiretrail/docs/images/space.png) | **See the shape of it.** Devices in the middle, the internet around them, time going up. A computer that reports to somebody every four minutes becomes a golden ladder. |
| ![Comparing recordings](../wiretrail/docs/images/compare.png) | **Merge recordings of the same event.** It recognizes the same packet in two recordings, even behind a router, finds out whose clock is wrong, and shows who saw what. |
| ![An alert with its reasons](../wiretrail/docs/images/alert.png) | **Alerts that explain themselves.** Each says what it saw, what its limit was, how to check it, and which innocent explanation could fit. |

Also inside: the real [Zeek](https://zeek.org) (Windows version), pipelines that reshape records before they are exported, a link graph, a page for every device, name, account and file, indicators as CSV or STIX, phone calls that can be played, and a report as web page and PDF. The full list is in the [Wiretrail README](../wiretrail/README.md).

## Why a government team might want it

Investigators, auditors, public prosecutors and incident responders share a problem: the evidence is in millions of packets, and the people who decide are not network engineers.

- **Every statement can be checked.** A sentence in the report leads to a filter. Anyone can run that filter again, in Wiretrail or in Wireshark, and gets the same packets.
- **Evidence stays evidence.** Files are hashed before anything else happens, kept as read-only copies, and every step goes into a log in which each entry contains the hash of the one before.
- **It respects the limits of an order.** Packets outside the authorized dates are sealed. If only addressing may be read, content is removed before decoding. If an order covers one device, everyone else's content stays hidden. A second role has to decide on exceptions, with a written reason.
- **It works offline.** No cloud, no account, no telemetry. It can run on a computer that has never been connected.
- **It says what it does not know.** Alerts name innocent explanations. [What the detectors miss](../wiretrail/docs/WHAT-IT-MISSES.md) was measured and is written down. A device is not called a person. "Probably the same device" shows the evidence for and against.
- **It can be inspected.** The source is open, free of charge, and people who know Wireshark can use it on the first day.

More on this, and on what is still missing before real use, is in [For government teams](../wiretrail/docs/FOR-GOVERNMENT.md). In short: it is a demonstration. It has no logins, no accreditation, and no independent security test yet.

## How it works

```mermaid
flowchart LR
  A[Recordings<br>pcap, pcapng] --> B[Intake<br>hash, copy, log]
  B --> C[Splitter<br>applies the authority rules]
  C --> D[Wireshark's decoder<br>on all cores]
  C --> Z[Zeek]
  D --> E[(Facts<br>one row per packet)]
  Z --> E
  E --> F[Detectors and<br>comparisons]
  F --> G[What happened<br>alerts, graph, 3D, report]
  G -. every sentence links back .-> A
```

The decoding is Wireshark's. What is new is around it: splitting the work over all cores, a database with one row for each packet, detectors that say what they saw, and links from each result back to the original packet numbers. The long version is in [How it works](../wiretrail/docs/HOW-IT-WORKS.md).

## The AI behind it

Two different things:

- **Building it.** Most of the code, the tests and these texts were written with [Claude Code](https://claude.com/claude-code), Anthropic's AI for programming, directed by the owner of this repository.
- **Inside it.** The program works without any AI. The findings come from rules that you can read. If you want, it can use a language model that runs on your own computer, to ask questions in plain words. That model may propose, never decide.

What was checked by whom, and what that means for trusting it, is in [The AI behind it](../wiretrail/docs/HOW-AI-HELPED.md).

## Credit

**Wiretrail exists because of Wireshark.** Gerald Combs began it in 1998, and since then more than two thousand people have taught it to read thousands of protocols. Their names are in [AUTHORS](../AUTHORS). This repository is a fork of [their project](https://gitlab.com/wireshark/wireshark): everything outside the folder [`wiretrail`](../wiretrail) is theirs, apart from the [few files listed here](../wiretrail/UPSTREAM-CHANGES.md). Wireshark's own introduction is in [README.md](../README.md). If you need to record or study traffic, get [Wireshark itself](https://www.wireshark.org).

Also inside, with thanks: [Zeek](https://zeek.org), [DuckDB](https://duckdb.org), [Node.js](https://nodejs.org), [React](https://react.dev), [Apache ECharts](https://echarts.apache.org), [three.js](https://threejs.org), [Graphology](https://graphology.github.io) and [Driver.js](https://driverjs.com). "Wireshark" and its logo are registered trademarks of the Wireshark Foundation. Wiretrail is not affiliated with it.

## License

[GPL-2.0-or-later](../COPYING), like Wireshark. The licenses of everything inside are in the folder `licenses` of each download.
