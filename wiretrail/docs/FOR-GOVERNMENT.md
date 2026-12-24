# For government teams

For investigators, auditors, prosecutors, regulators and incident responders. Nothing here is legal advice, and no agency has endorsed this software.

## The problem

Network recordings are strong evidence and hard to use. One computer produces hundreds of thousands of packets a day. Wireshark can show each of them, but it opens one file at a time, does not say which packets matter, and does not write the explanation. So a specialist spends days on it, and the people who have to decide get a document they cannot check.

## What Wiretrail changes

| Usually | With Wiretrail |
|---|---|
| One file at a time | All recordings of a case in one list, in order of time |
| "I looked and found this" | Each sentence carries the filter that proves it, and how many packets it returned |
| Clocks of different recorders are compared by hand | Recordings of the same event are matched packet by packet, and the error of each clock is measured |
| The limits of an order are applied by care | They are applied before decoding. What may not be read cannot be reached from any screen |
| A chain of custody on paper | A log in which every entry contains the hash of the one before |
| Screenshots in a report | A report with an appendix: filters, packet numbers, hashes, limits of the detectors |

## Three examples

**A theft with help from inside, or not?** The practice case "The night the cameras went dark" ships with the program. A door system's log blames an employee. The network shows his account in use on two computers at once, and that one of them was steered from outside. The lesson applies to any system that logs accounts instead of machines.

**What left the building?** A computer sent a large encrypted file. The office's recording shows how much and when. A second recording from the receiving server holds the same connection and the keys, and shows which file it was.

**Is it complete, and are the times right?** **First look** answers this before anything else: gaps, cut-off files, duplicates, wrong clocks, and how much is encrypted.

## How it treats evidence

1. Each file is hashed before anything else touches it, and compared with the hash the collector wrote down.
2. A read-only copy is stored. The original is never changed, also not when a clock is corrected. Corrections apply to the results, are shown, and can be taken back.
3. The authority of each item is recorded with it: kind, reference, dates, devices, and whether content may be read. Packets outside of it are sealed, or cut down to addressing, before the decoder sees them.
4. Everything after that works on the released parts.
5. **Check again** hashes the evidence and reruns every filter behind the report.

The rules are in [authority-rules.json](../policy/authority-rules.json). They are an example of how such rules can be enforced. A lawyer has to write the real ones.

## What it does not do

It does not record traffic, break encryption or guess passwords. It does not name people: an address stands for a device, and the program says so.

## What real use would still need

Logins and access control tied to people. Security accreditation and an independent security test. Encryption of the stored evidence with managed keys. Backup, retention and disposal rules. Legal review of the authority rules and of the report's wording. A custody log that is countersigned or kept where its keeper cannot rewrite it. Wider validation of the detectors on real recordings: [what was tried so far](REAL-TRAFFIC.md), and [what they miss](WHAT-IT-MISSES.md). Signed programs.

## Cost and control

The software is free, and the source is open under the GPL. It needs an ordinary PC and no server. Every number on screen can be recomputed with Wireshark's own tools.
