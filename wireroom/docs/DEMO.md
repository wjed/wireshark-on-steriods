# The five-minute demonstration

Before: double-click `WIREROOM.cmd`. It opens on the finished case. Type a name in the field at the top if you want it in the custody log. Close games and other programs that use the graphics card. If you want to ask in plain words, open **What happened** and press **Start the model** (it takes a while to load).

Everything on screen is computed from the capture files. If someone asks "where does that come from?", click it.

## 1. Evidence arrives (60 seconds)

1. **New case**, then **Start from empty** next to Operation SILENT HARBOR. The role switches to Intake.
2. **Show delivery folder**. Drag the five capture files into the page. (Or press **Take in all 5 from the delivery folder**.)
3. While they arrive: "Each file is hashed before anything else. Then it is copied, and the copy is read back and compared."
4. Click item **D, Home connection**: blue is what the order allows, the striped part ran 26 hours past it. "Those packets are counted and nothing else. No screen, search or export can reach them."
5. Click **E**: the same file sent twice, caught by its hash. Click **C**: cut off in the middle.
6. Click **B**: its clock was 7 minutes 12 seconds slow. "A time server inside the capture gives it away." When everything has finished, press **Add 432 seconds to every time stamp**.

## 2. Eight cores (30 seconds)

Stay on Intake while item A is decoded. Point at the eight bars and the packets per second.

"This is one and a half million packets. In a desktop analyzer you wait for every new filter, one file at a time." The measured times are on **Old way, new way**.

## 3. What happened (60 seconds)

1. Press **3**. Nine events in plain words, each with its proof.
2. Read the one from Wednesday, March 4, 02:14: 48 MB to a server it had never used. In the company's capture it is encrypted. The relay's capture recorded the same connection at the other end, 21 ms apart, and there it can be read: it is the design file.
3. Click the underlined "sent 48 MB..." link. Explore opens on exactly those packets.
4. Click the packet marked TLS. "Those are the bytes."
5. Back on **What happened**, point at **Probably ordinary**: the updater on 40 machines, the nightly backup, the scheduled scanner. "It saw these too. It says why they are probably ordinary, and that nobody has confirmed it yet."

## 4. Nine days in thirty seconds (45 seconds)

1. Press **7**, then **Space**.
2. Let it run. On March 5 a yellow dashed line appears: the same laptop in a second capture, with a different hardware address.
3. Press **3**, go to that event and open **Show evidence for and against**. "It never merges two devices by itself." Press **Record as the same device**. Without that decision, Review cannot accept this finding later.

## 5. Ask (30 seconds)

On **What happened**, type *What did this laptop send on Tuesday night?*

The filter appears, already checked by Wireshark's engine. The answer below it is worked out by code, with links to the packets. Without a model on this PC, skip this step: the panel is not there.

## 6. The report (60 seconds)

1. Pin three events: the upload, the second capture, the web mail.
2. Switch to **Review**, press **9**, and press **A** three times. Each press accepts one finding and moves to the next.
3. **Build report**. The PDF opens: timeline, exhibits, the file's hash in every place it was seen, what else each finding could be, a filter that repeats each exhibit in plain Wireshark, custody log.
4. **Check again**: every hash still matches and every query returns the same packets.

## 7. Close (15 seconds)

**Old way, new way**: times measured on this PC.

## Questions to expect

- **"Is this real data?"** No. All of it is generated, with addresses and names reserved for examples. The generator is in the repository.
- **"Could someone change the log?"** A change shows, because each entry contains the hash of the one before. Someone who controls the PC could rewrite all of it, so it is tamper-evident, not tamper-proof.
- **"Why not just use Malcolm, Arkime or Zui?"** They are good at searching traffic. Their documentation describes no case, custody log or legal authority. That is what this adds, on one PC.
- **"Who pressed the button?"** The log records the role and the name typed at the top. There are no logins. Real use would need them.
- **"Can an analyst read bystanders' traffic?"** No. An analyst can ask for one conversation. Review decides, and the log names both addresses.
- **"What did it get wrong?"** `docs/SPLIT.md` lists where splitting changes a decode. The detectors were tried on a second generated case without tuning, but it comes from the same generator, so it says little about real networks.
