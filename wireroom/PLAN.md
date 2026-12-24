# Plan and decisions

Kept current so that the work can be picked up from here.

## State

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

## Next

- Split comparison: explain cipsafety, vsomeip and the two profinet samples, and count streams inside tunnels the way Wireshark does.
- One more rehearsal of the whole demo script after the last fixes (Review, report and the link graph were last seen before them).
- Use the fork's own build as the engine once it has been released or validated, and then `values` instead of tshark text.
- Try the detectors on real, labeled traffic. Both cases here come from one generator.
- Let an order name accounts, not only devices.

## Decisions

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
- **Stream direction comes from the packets.** sharkd's `follow` answer lists each side's bytes under the other side's name (seen in 4.6.0). WIREROOM works out client, server and amounts itself.
- **One connection seen in two captures** is recognized by equal byte counts, server, port and start time. It ties the encrypted upload to the readable copy, and compares two clocks.
- **A usual day needs three other days.** Without them an upload ranks lower and says why.
- **An analyst asks, Review opens.** Nobody opens bystanders' traffic alone.
- **The model never sees packets.** It sees computed facts, returns separate claims, and code checks each one.

## Where things are

- `generator/` the demonstration cases. `policy/` the authority rules. `brand/` name, emblem, colors, marking
- `server/src/splitter.ts` the lock. `case.ts` the pipeline. `facts.ts` the database. `filter.ts` display filters. `detect.ts` detectors and their limits. `story.ts` What happened. `report.ts` the report. `ai.ts` the model
- `web/src/screens/` one file per screen. `tests/` all tests
- `node dist/cli.mjs demo` rebuilds the finished case. `npm run measure` times old way against new way
