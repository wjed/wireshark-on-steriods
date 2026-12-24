# The alerts on real traffic

The demonstration cases are generated, so finding their story proves little. These public practice captures were recorded on real networks. They come from [Digital Corpora](https://digitalcorpora.org) and are not part of this repository.

`node dist/tests.mjs look <file>` prints what Wiretrail says about a capture.

## Nitroba: who sent the message?

94,410 packets. A scenario for students: somebody sends harassing messages through two websites. The official solution is locked for teachers, so the result was compared with what Wireshark's own tools show in the packets. The answer is not given here, because classes still use the case.

| | Before | After |
|---|---|---|
| Alerts | 147 | 4 |
| Both messages found | no | yes, ranked first and second |
| Account that was open in the same browser at that time | not looked for | named, with its packets |
| Scripts of web pages reported as programs | 143 | 0 |

The other two alerts are two real phone calls.

## M57: ordinary days of a small office

Four computers and a router. Eight recordings of up to a day each were tried. Nobody has labeled every packet, so each alert was checked by hand.

The first five recordings (13, 16 and 21 November, 1 and 4 December 2009) showed three mistakes, all corrected:

- Updates of one antivirus program gave an alert for each file and each computer. Programs are now told once for each server, and rank low if three devices or more fetch them.
- The regular contacts of software that every computer has ranked as serious, because the rule wanted five devices. In a small network a third of it is enough now, at least three.
- A mail program that looks for mail every 30 minutes ranked as serious. Mail ports rank low now.

The last three recordings (16 November afternoon, 24 November, 11 December) were kept aside and tried only after these corrections. Result: no serious alert, 3 notable ones, 6 low ones. The three notable ones are real downloads of programs (Flash Player, Windows updates, antivirus updates fetched by one computer).

## What this does not show

- Nitroba was used to build the message rule, so it cannot also prove it. That needs a second case with messages.
- There was no attack in the days tried. How many real attacks the detectors miss is not known.
- Messages are found only in web forms that can be read. Today most websites are encrypted, and then only the name of the website is visible.
- Malware that reaches three devices or more looks like ordinary software to these rules. The alert says so, and stays in the list with a low rank.
