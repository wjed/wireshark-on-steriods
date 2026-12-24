# What the detectors miss

An alert list invites a dangerous thought: "nothing else is in there". So this was measured. `generator/blind.py` writes small captures of an ordinary office in which one computer does something, from obvious to sneaky. `node dist/tests.mjs blind` opens each one and compares.

## The numbers

| | A person would expect it to be found | Sneaky on purpose | False alarms |
|---|---|---|---|
| First set, before | 21 of 30 | 1 of 13 | 0 of 6 ordinary offices |
| First set, after the detectors were improved with it | 30 of 30 | 7 of 13 | 0 of 6 |
| **Second set, never used to change anything** | **19 of 22** | **2 of 8** | **0 of 6** |

| Second set, after further changes that knew it | 20 of 22 | 3 of 8 | 0 of 6 |

Only the row in bold says something about captures nobody has seen yet: everything after it was changed with that set in view. It is generated traffic. Real attackers and real offices are messier, so expect less.

## What was missed in the second set

- A login page that sends its password as JSON.
- A program for Linux. (Recognized since. The table shows the measurement as it was made.)
- An upload of 60 MB in four pieces, one a day at the same hour. It was noticed and ranked low, because it looks like a nightly backup. It would look like that to a person, too.
- Sneaky ones: check-ins every 11 hours, 4 MB in 40 pieces, 100 lookups with short names, 25 computers scanned on one port, a login to a Redis database, a password in the address of a page. (The last one is recognized since.)

## What it cannot see at all

- Anything inside encrypted connections, unless the keys came with the evidence. It sees that data moved, how much and when.
- An attack that uses the same servers in the same way as everybody else.
- Anything before, after or outside the recording.
- Things that no detector is there for. There are detectors for check-ins, uploads, data in name lookups, scans, readable passwords, programs, the same file in several places, web messages, phone calls, streams that stop, controllers, shared accounts and chats. That is all.

## On real recordings

Two public practice cases were tried again with the improved detectors: [REAL-TRAFFIC.md](REAL-TRAFFIC.md). Nitroba still gives four alerts, all correct. A day of a small real office gave four new ones: four people who signed in to their mailboxes with readable passwords. They are real, and the older version had missed them.

## False alarms do happen

"0 of 6" is a small sample. One improvement raised an alert for a harmless transfer in one of the demonstration cases, which the larger test caught. The rule was changed: the same amount to the same address at the same hour, on three days or more, ranks low as a likely backup. Data that is moved out exactly like that ranks low as well.

**No alert means that these detectors saw nothing. It does not mean that nothing happened.**
