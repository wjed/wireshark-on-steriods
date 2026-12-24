# Sample captures

Generated traffic for trying things out. No real network, person or company is in these files: addresses, names and phone numbers come from the ranges reserved for examples. They open in Wiretrail (File, Open Sample), in Wireshark and in Zeek.

| File | What it shows |
|---|---|
| `01-office-morning.pcapng` | An ordinary office, 42 computers, four hours, 49,931 packets |
| `02-check-ins.pcapng` | A computer that reports to a server every five minutes |
| `03-program-download.pcapng` | A program comes in over plain HTTP. It is not a real program |
| `04-port-scan.pcapng` | One computer tries 8 ports on 254 addresses |
| `05-file-server-login.pcapng` | FTP login with a readable password |
| `06-hidden-in-dns.pcapng` | Data carried out inside name lookups |
| `07-phone-call.pcapng` | An internet phone call that can be played. The voices are computer-made |
| `08-encrypted-upload.pcapng` | The first packets of a 48 MB upload |
| `09-shared-wifi.pcapng` | The computer of 02 in another network, with another hardware address |
| `10-event-laptop.pcapng` to `13-event-next-day.pcapng` | One event, recorded by a laptop, its router and a distant server, with two wrong clocks and some packets missing, and the same laptop a day later. Open them together, then Statistics, Compare Captures |
| `14-heist-museum.pcapng` to `18-heist-home.pcapng` | A whole case, small: a museum heist seen from the museum, its cameras and doors, the crew's own server, a motel and a home. Open them together, then Insights, What happened |

**For huge volumes:** File, Make a Huge Test Capture. Or `node dist/cli.mjs huge 10` for ten million packets. It repeats 01 under other addresses, with correct checksums, as fast as the disk can write.

`node dist/cli.mjs samples` cuts them again from the finished demonstration case.
