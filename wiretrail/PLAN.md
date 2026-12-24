# Plan and decisions

Kept current so that the work can be picked up from here.

## Round two: Wireshark, and what comes after it

The goal: someone who knows Wireshark sits down and is at home. Same menus, same keys, same three panes, same colors. Then the capture goes further than Wireshark takes it: through Zeek, through a pipeline that reshapes the records, and out to a file. At every step the screen shows what went in, what came out and what changed, and every record still leads back to its packets.

Steps, in order. Each one ends with something that runs and a test that proves it.

| Step | What | Done when | State |
|---|---|---|---|
| A1 | More facts per packet: coloring rule, expert notes, TCP sequence, acknowledgment, window, round trip time. The engine works them out, not Wiretrail | Colors and expert counts equal tshark's on the demonstration case | done |
| A2 | Wireshark's window: menu bar, toolbar, filter bar with completion, list, tree and bytes, status bar. Screens move from the side to tabs, so the list gets the full width | Every menu entry does something. Nothing is grayed out "for later" | done |
| A3 | Its habits: right-click menu, apply and prepare as filter, conversation filter, follow, mark, time reference, colorize conversation, find, go to, history, sort by column, field as column, time formats, name resolution, zoom | All keys from Wireshark's own menu file work, checked in a real window | done |
| A4 | File, Open: any capture straight from disk, without a delivery sheet. The authority question stays: "sample or own traffic" is an answer, silence is not | A sample capture is open and searchable in under 10 seconds | done, about 1 second for a small file |
| A5 | Statistics: file properties, protocol hierarchy, conversations, endpoints, packet lengths, I/O graph, flow graph, TCP stream graphs, DNS, HTTP, resolved addresses, expert information | Hierarchy, conversations and endpoints equal `tshark -z` on the same packets | done |
| B1 | Zeek itself, built from its official source, run on the parts behind the lock. Never a stand-in with Zeek's name | `zeek.exe -r` writes conn.log on this PC | done, Zeek 9.0.0, see docs/ZEEK.md |
| B2 | Every log line tied to its packets: item and part are known, then address, port and time | At least 99 % of conn.log lines find their packets, and the rest say so | done, every line on both cases |
| B3 | Zeek screen: how many packets became how many lines, log by log. Click a line: the packets behind it, and which packet field each value came from | | done |
| C1 | Pipeline engine: source, routes, functions, destinations. Expressions have a small language of their own, no JavaScript is run. Work happens in a separate thread with a time limit | Unit tests for every function | done |
| C2 | Pipeline editor: steps on the left, records on the right, before and after, added, changed, removed and dropped marked by color and sign, events and bytes per step, play through the steps | | done |
| C3 | Whole run over all records, output to files on this PC, entry in the custody log, and the flow drawn from source to destination | Every output record leads back to its packets, also after grouping | done |
| D | Trace one conversation through everything: bytes, packets, Zeek lines, pipeline, output, side by side on one screen | | done |
| E | Tests, a rehearsal in a real window, README and demo script, second opinion on every number shown | All tests pass, no page errors | done |

Last rehearsal of this round: December 23, 2026, late evening. 29 steps with real key presses and clicks, no page errors, at 1440x900 and 1920x1080.

Rules for this round:

- **Names.** Only output of the real Zeek is called Zeek. The pipeline borrows ideas that Cribl Stream made popular, but it is Wiretrail's own and says so. Cribl runs on Linux only and its free license sends usage data, so it cannot be part of this.
- **The lock comes first.** Zeek and the pipeline read what the lock lets through, never the evidence file.
- **Offline.** Destinations are files on this PC. Nothing is sent anywhere.
- **Without Zeek,** the Zeek screen is not shown, the pipeline works on packets and conversations, and the README says how to add Zeek.

## Round three: a program, and what an analyst needs

| What | Done when | State |
|---|---|---|
| Name and colors in one file, `brand/brand.json` | Changing the name there and building is enough | done |
| `Wiretrail.exe` with a window of its own, packaged with runtime and Zeek | A copy in an empty folder opens a sample and runs Zeek | done |
| First look, records others may hold, indicators with CSV and STIX, list check, find anywhere, local time, ATT&CK numbers | Every line opens packets, counts equal the packets behind them | done |
| 3D: through time, and landscape | The beams add up to all conversations, each opens its own | done |
| Samples, and huge captures on demand | 6 million packets work | done |
| Any capture through every screen | `tests any` finds nothing new | done in round four, see below |

Known and not ours: sharkd 4.6.0 crashes when it follows some SIP streams with audio, and takes too long or too much memory on single packets of a few rare protocols. The app says so and goes on.

## Round one

| Slice | State |
|---|---|
| 1. Thin line from capture to decoded packet | done |
| 2. Demonstration case with truth file, and a second case | done |
| 3. Custody log, authority lock, duplicates, clocks, damaged files | done |
| 4. Explore at full speed on 1.5 million packets | done |
| 5. Overview, What happened, entity pages, detectors, link graph with replay | done |
| 6. Case board, pins, review, report | done |
| 7. Keyboard, one-click start, README, demo script | done |
| 8. Theme, shardcap, sharkd `values` | done |
| 9. Local model | done, optional |

Last full rehearsal: December 23, 2026, evening, with the five files dropped onto the page. No errors. All tests passed.

## Next after that

- More of Wireshark's Statistics menu, in the order people miss it. RTP streams and service response times first.
- A pipeline as a standing order: run it whenever an item is added.
- Zeek scripts of a person's own, checked and hashed into the custody log.

- Use the fork's own build as the engine once it has been released or validated, and then `values` instead of tshark text.
- Try the detectors on real, labeled traffic. Both cases here come from one generator.
- Let an order name accounts, not only devices.

## Decisions

- **Colors and expert notes come from the engine,** one value per packet, stored with the facts. Wiretrail does not work out a coloring rule itself.
- **Statistics are SQL over the whole case, checked against tshark.** The test compares hierarchy, conversations, endpoints, expert notes and colors.
- **The packet list stays loaded behind the other tabs,** so that coming back finds everything as it was.
- **Zeek runs once per part.** The two sides of a conversation are always in one part, so connections are complete, and all cores work. Scripts that compare many hosts lose sight of the others. Wiretrail's detectors cover that.
- **Pipeline expressions are parsed, never evaluated as JavaScript.** A flow can come from a file that somebody else wrote.
- **Each record that leaves a pipeline remembers its source records,** also after grouping. `wr.out` turns that into a display filter.
- **Runs, Zeek lines and links are thrown away when an item is processed again,** because conversations get new numbers. They can be made again.

- **The lock sits in the splitter.** One place reads evidence. What it does not write does not exist for the rest of the app. The cost: a decision about sealed packets or a clock means processing that item again.
- **Clock corrections go into the results, never into the evidence.** The parts carry corrected times, so filters, charts and exports agree.
- **The splitter is TypeScript, not shardcap.** Splitting and the lock have to happen in one pass. shardcap stands alone for anyone who only wants to split.
- **Heavy pairs.** One nightly backup held a third of the capture and kept one core busy for 17 seconds. After 40,000 packets, new web connections of a pair may go to other parts.
- **DuckDB answers a filter only when it can do so exactly.** Everything else goes to the engine. A test runs 75 filters both ways. It found that `frame.protocols` misses packets that carry only the middle of a longer TLS message, so protocol presence is now asked for by name.
- **sharkd gets slices.** The whole conversation if it is small, otherwise its start and the packets around the click. The view says which.
- **Canvas instead of Sigma.js for the link graph.** Kinds of nodes need shapes, because color alone is not enough. ForceAtlas2 from Graphology does the layout.
- **SQLite (built into Node) for decisions, DuckDB for facts.** Decisions cannot be rebuilt, facts can.
- **Edge prints the PDF.** It is on every Windows 11 PC and works offline.
- **All times are UTC**, everywhere, and marked.
- **Engines run below normal priority**, with limits on time and memory, so that the PC stays usable.
- **TLS in the demonstration case is real.** Structure and sizes come from the seed, but the keys are fresh on each run, so file hashes differ between runs.
- **Stream direction comes from the packets.** sharkd's `follow` answer lists each side's bytes under the other side's name (seen in 4.6.0). Wiretrail works out client, server and amounts itself.
- **One connection seen in two captures** is recognized by equal byte counts, server, port and start time. It ties the encrypted upload to the readable copy, and compares two clocks.
- **A usual day needs three other days.** Without them an upload ranks lower and says why.
- **An analyst asks, Review opens.** Nobody opens bystanders' traffic alone.
- **The model never sees packets.** It sees computed facts, returns separate claims, and code checks each one.

## Where things are

- `generator/` the demonstration cases. `policy/` the authority rules. `brand/` name, emblem, colors, marking
- `server/src/splitter.ts` the lock. `case.ts` the pipeline. `facts.ts` the database. `filter.ts` display filters. `detect.ts` detectors and their limits. `story.ts` What happened. `report.ts` the report. `ai.ts` the model
- `web/src/screens/` one file per screen. `tests/` all tests
- `node dist/cli.mjs demo` rebuilds the finished case. `npm run measure` times old way against new way

## Round four: trust, speed, setup

| What | Done when | State |
|---|---|---|
| Alerts on real traffic | Public captures tried, mistakes corrected, three days kept aside give no false serious alert | done, see docs/REAL-TRAFFIC.md |
| Packets before decoding ends | The list opens as soon as a capture is split, and its rows equal the final ones | done, 14 s instead of 55 s for 1.7 million packets |
| Nothing else to install | The decoder comes along, without the programs that record traffic, and decodes the same as the full installation | done, `tools/engine.mjs` |
| A signed program | Windows no longer warns | open, needs a certificate that somebody pays for |
| Any capture through every screen | All 2,773 sample captures of Wireshark under 3 MB; 232 of them hold no usable packet | done. It found eight more flaws, all fixed and tried again |
| One packet cannot stop the program | A packet that sends the decoder into an endless loop or crashes it is skipped alone, named in Intake, and exported with its bytes | done. `ncp_robust.pcap.gz` does this to Wireshark 4.6.0 itself |

## Round five: midnight

| What | Done when | State |
|---|---|---|
| Midnight theme | One set of colors in `style.css` and `brand/brand.json`. Packet rows keep the hue of Wireshark's coloring rules (`midnight()` in explore.tsx), and Profile in the status bar switches to the classic ones | done |
| Case name in the middle | Exactly under the marking, for every case and window width | done, measured at 11 widths from 1000 to 2560 |
| Logo | An original drawing: fin, moon and signal. Not the Wireshark logo, which is a registered trademark of the Wireshark Foundation | done, `brand/emblem.svg` and `desktop/wiretrail.ico` |
| Closer to Wireshark | Its fonts, toolbar order, filter bar with bookmark, clear and apply inside, status bar with file and profile, Resize Columns | done |
| Plain words | One sentence above the details says what the packet does, built only from what the decoder reports | done, `web/src/plain.ts` |
| 3D | Glow, camera flights, moving traffic, focus on one address, search, color by item, and the Ports view | done |

## Round six: Wireshark first

| What | Done when | State |
|---|---|---|
| No tabs | The packet window is the app. Every other screen is a window over it (`.sheet` in main.tsx), Esc returns, and the list behind it stays as it was | done |
| One added menu | **Insights**. Everything else went into Wireshark's own menus: Tools, and File, Case | done |
| Insights in ordinary places | The packet details name the alert a packet belongs to (`alertsOf` in leads.ts). Right-click, Insights: who is it? | done |
| Wireshark's colors are the default | Taken from `resources/themes/wireshark/theme.jsonc`. Toolbar pictures from `doc/wsug_src/images/toolbar`, without the fin | done |
| Themes | All colors are variables in `style.css`, one block for each theme. `theme.ts` lists them. Midnight is black and charcoal now | done |

## Round seven: several recorders, and a pass over everything

| What | Done when | State |
|---|---|---|
| Merge | File, Merge adds captures to an open case. An evidence case takes them in through Intake, with their authority | done |
| The same packet twice | A fingerprint from what a router leaves alone (`prints.ts`): TCP numbers, or the content for UDP, ICMP and ARP. `merge.ts` pairs them by nearest time after the clock error is known | done. Not possible: packets recorded before the network card cut them up, and UDP that was cut off by a snapshot length |
| Clock error and travel time | Told apart by the hop counter, which shows the direction. A clock that runs too fast is measured as a slope | done, exact to 0.1 ms on the test event |
| Told once | An alert whose connections another recorder has too becomes one line, "Also recorded in item B" | done |
| Bytes in packets | `frame contains` and Find by bytes no longer decode anything (`search-worker.ts`) | done, 13 s became under 1 s for 2 million packets |
| Opening faster | Tried and dropped, because measured slower: taking decoded parts in while others decode (58 s instead of 47 s), and writing packet references in one join instead of an update (59 s) | stays as it was |
| Roles | A role counts only in the case windows, where it can be seen. Elsewhere the person at the screen is the analyst | done |
| 3D | Follow a finding: its connections light up, everything else steps back | done |

## Round eight: windows that move, and a case worth telling

| What | Done when | State |
|---|---|---|
| Windows | Every window over the packets, every Statistics window and every dialog can be pulled by its title. The first two also resize from all edges, and views remember their place (`frame.tsx`) | done, tested with a real mouse pointer |
| Beside the list | A view that was put aside stays open while its links change the list | done |
| Operation Amber Heron | A museum theft in five recordings (`generator/heist.py`). The log of the door system names the night guard. The packets show another computer, steered from outside, using his account while he signs in from his own desk | done |
| New detectors | `actions.ts`: steady streams that stop, controllers switched outside of all routine, one account on two computers, chats that can be read. They know nothing of the case. Limits are in `ACTION_LIMITS` | done. The two older cases bring no new alert from them |
| Small edition | The same case as samples 14 to 18, for everyone who has the program | done |
| Pictures | A recovered picture can be shown, only on request, and the custody log keeps who did | done |

## Round nine: no blinking, a tour, a front page, the Mac

| What | Done when | State |
|---|---|---|
| Blinking | Two causes. Rows and the details pane were empty while the next ones loaded: the last complete picture now stays. And the browser engine pulled the whole page up at an edge: switched off in the page and in the program | done. 872 blinking frames before, none after, checked frame by frame in the program in three themes |
| Touchpad | Small movements are added up until they make a row (`wheelRows`) | done |
| Tour | `tour.ts`, with Driver.js (MIT). It points at the real window and opens the real views | done |
| Front page | `.github/README.md`, so that Wireshark's own README stays as it is | done |
| Mac | `desktop/mac/main.swift` and `tools/package-mac.mjs`. Built and tested on GitHub's Macs from the branch `mac-build`, which holds nothing but that workflow | done for Intel: 91 checks passed there. The version for Apple chips is built, and not yet tried. 3D is untested on the Mac, because the test machines have no graphics card |

## Round ten: does it do what it is for?

A reviewer who knew neither the code nor the case played a skeptical network analyst and solved the museum case with version 0.8.1. Nearly every number that was recounted with Wireshark was right. The report was not ready for a court.

| What | Done when | State |
|---|---|---|
| Wording | The sentence about the guard's account could be read as accusing the guard. It names every computer now | done |
| Both halves of a finding | What clears somebody is an exhibit too, not only a sentence (`support` in detect.ts) | done |
| Repeating in Wireshark | Times in repeat filters carry their zone, and go back to the clock of the evidence file if that clock was corrected | done |
| Addressing only | An alert spoke of a server name as if an addresses-only item had shown it. Nothing had been read there. It now says which item shows what | done |
| Custody log | Building a report no longer writes handovers that nobody made | done |
| Who did it | The report says when a title was typed by a person, when names are missing, when one person did both steps, and when no hash came with a delivery | done |
| Unanswered questions | "Nobody answered" and "it is complete" are said only if the recording can show it | done |
| Long lists | Thousands of addresses in one filter are one look-up | done |
| What detectors miss | Measured with attacks that were never used for tuning: docs/WHAT-IT-MISSES.md | done |
| Asking in plain words | Right for 6 of 12 new questions. The app says so above each answer | open: not good enough to rely on |
| Different counts on two screens | Overview counts all packets of a connection as TLS, Protocol Hierarchy only those with TLS in them. Nothing on screen explains it | open |
| Rare filters | A filter on a field that is not stored takes up to 25 seconds on 1.6 million packets, and other work waits | open |
| Export | It saves what is displayed. No choice of marked or selected packets | open |
| Back | Returning from a packet starts the story at the top again | open |
| Roles | Anyone can choose any role. There are no logins, so the four roles are a way of working, not a protection | open, needs a server and accounts |
