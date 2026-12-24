# The demonstration

Before: start Wiretrail. It opens on the museum case, on the packet list. Type a name at the top right if you want it in the custody log. Close games and other programs that use the graphics card.

Everything on screen is computed from the capture files. If someone asks "where does that come from?", click it.

## 0. The night the cameras went dark (4 minutes)

The case "Operation Amber Heron" opens first. The other parts below use "Operation Silent Harbor": **File**, **Open Recent**.

1. "A jeweled bird is gone from a museum. The door system's log says that the night guard, R. Okafor, switched off three cameras and opened two doors. Did he?"
2. **Insights**, **What happened**. Scroll to Saturday, May 16. Pull the window aside by its title: the packets stay in reach.
3. "Three cameras fall silent at 02:11, within a few seconds of each other. Five others go on, so the network was fine." Click the underlined line: those packets.
4. "Two doors that nobody touches at night open 20 seconds later. Every command was asked for by MHM-FAC-02. That is the facilities computer, not the guard's."
5. "And here is the guard. In the same eight minutes he signs in from his own desk, on his round, four times. The log cannot tell the two apart. The packets can."
6. "Who sat at the facilities computer? Nobody. Before each command, about a second earlier, a server outside had spoken to it." Scroll up to Monday: the program that let it in.
7. The chat, on the crew's own server: "bird is in the bag". Magpie writes from a home connection, and item E is that home. Ferry writes from a motel, and item D is that motel.
8. The motel laptop had been in the museum before: on Wednesday, as a guest on the Wi-Fi. Same browser cookie, another hardware address.
9. **Show the picture**, then play the call. "Pier 14, Sunday, 23:00." That is where to be next.
10. **First look**, on the right: which records to ask for, with address, port and time.

## 1. It is Wireshark (60 seconds)

1. "This is Wireshark's window. Same menus, same keys, same colors. (**Theme**, at the bottom right, has a dark one.) But this list is four captures at once, two million packets."
2. Type `tls.handshake.ext` in the filter, take the field with Tab, press Enter. Look at the time in the status bar.
3. Click a packet. Open **Transport Layer Security** in the details. Click a field, and its bytes light up. Right-click it, **Apply as Column**.
4. Right-click a packet, **Follow**, **TCP Stream**. Close it with Esc.
5. **Statistics**, **Conversations**, tab **TCP**. Sort by Bytes. Double-click a row: those are its packets. Also worth a look: **I/O Graphs**, **Expert Information**.
6. Drop any capture file on the window, or take one from **File**, **Open Sample**. **File**, **Open Recent** leads back.

## 2. Into Zeek (45 seconds)

1. **Zeek logs**. "Two million packets became 141,000 lines. This is the real Zeek, not an imitation."
2. Click **http.log**, then a line. On the right: which packet field each value stands for. In conn.log, "counted again" means that Wiretrail counted the same packets with Wireshark's engine and got the same number.
3. **Show packets**: back in the packet list, on exactly those.

## 3. Through a pipeline (90 seconds)

1. **Pipeline**, **Connection records, made small**. The bands are as wide as the data.
2. Click the route **Everything else**, then **Play**. Green is new, amber changed, red gone. The yellow bar under each step shows how much is left.
3. Click step 3 and delete a field name from **Remove fields**. Everything after it follows at once.
4. **Run on all records**. Below: every record that came out. Click one, and its packets open.
5. **Open or new**, **Name lookups that look made up**. Run it. What is left is the hidden channel of this story.

## 4. What to know first (45 seconds)

1. **First look**. Read the questions aloud. "Is it complete" comes before "what happened".
2. On the right: which records others may hold, with the exact time and port that a provider needs.
3. **Indicators**, **Check a list**. Paste `203.0.113[.]80` and any other address. "Two million packets, in a tenth of a second."

## 5. In three dimensions (45 seconds)

1. **3D**. "Devices in the middle, the internet around them, time goes up." The gold ladder is a computer that reports every five minutes, day and night. The thick beam is the theft. Then **Ports**: "The grey walls are the IT team's scan, every night at three. The slanted gold lines are somebody else."
2. Click the beam, **Show packets**.
3. **Landscape**: five working days, a weekend, and one row that never sleeps.

## 6. One conversation, all the way (20 seconds)

In the packet list, right-click a web request, **Trace This Conversation**. Bytes, packets, Zeek's lines and the final record, side by side.

## 7. What happened (60 seconds)

1. **What happened**: the events in plain words, each with its proof.
2. Wednesday, March 4, 02:14: 48 MB to a server it had never used. In the company's capture it is encrypted. The relay's capture recorded the same connection at the other end, and there it can be read: it is the design file.
3. Click the underlined "sent 48 MB..." link. The packet list opens on exactly those packets.
4. **Probably ordinary**: the updater on 40 machines, the nightly backup, the scheduled scanner. "It saw these too. It says why they are probably ordinary, and that nobody has confirmed it yet."
5. **Link graph**, then **Space**: nine days in thirty seconds. On March 5 a yellow dashed line appears: the same laptop in a second capture, with a different hardware address.

## 8. Evidence and authority (60 seconds)

1. **File**, **New Case**, **Start from empty** next to Operation Silent Harbor. **Show delivery folder**, drag the five files into the page.
2. Item **D**: blue is what the order allows, the striped part ran 26 hours past it. "Those packets are counted and nothing else. No screen, no Zeek, no pipeline can reach them."
3. Item **E**: the same file sent twice, caught by its hash. **C**: cut off in the middle. **B**: its clock was 7 minutes 12 seconds slow.

## 9. The report (60 seconds)

1. Back in the finished case, pin three events: the upload, the second capture, the web mail. For the second capture, first open **Show evidence for and against** and record the decision.
2. Switch the role to **Review**, open **Case file**, and press **A** three times.
3. **Build report**. Then **Check again**: every hash still matches and every query returns the same packets.

## Questions to expect

- **"Is this real data?"** No. All of it is generated, with addresses and names reserved for examples. The generator is in the repository.
- **"Is that really Zeek?"** Yes, version 9.0.0, built from its official source. `docs/ZEEK.md` says how. On the demonstration case both engines agree on the packets in more than 99.5 % of the connections, and a test checks that.
- **"Is that Cribl?"** No. The ideas are similar: routes, functions, before and after. Cribl does not run on Windows. This is Wiretrail's own, and it reads and writes no Cribl files.
- **"Could someone change the log?"** A change shows, because each entry contains the hash of the one before. Someone who controls the PC could rewrite all of it, so it is tamper-evident, not tamper-proof.
- **"Why not just use Malcolm, Arkime or Zui?"** They are good at searching traffic. Their documentation describes no case, custody log or legal authority. That is what this adds, on one PC.
- **"Who pressed the button?"** The log records the role and the name typed at the top. There are no logins. Real use would need them.
- **"Can an analyst read bystanders' traffic?"** No. An analyst can ask for one conversation. Review decides, and the log names both addresses.
- **"What did it get wrong?"** `docs/SPLIT.md` lists where splitting changes a decode. The detectors were tried on a second generated case without tuning, but it comes from the same generator, so it says little about real networks.

## If there are two minutes left: several recorders

1. **File**, **Open Sample**, **One event, recorded in three places**. A line above the list says that the clocks disagree. Click **Compare and line up**.
2. "The laptop, its router and the server recorded the same packets. The router's clock is seven minutes fast, the server's three hours slow, and it even runs too fast. Nobody told the program. It read that from the packets."
3. **Line up with item A**, then Esc. Click a packet: "Item B recorded it too, half a millisecond later." Click that, and you stand on the same packet at the router, with another address.
