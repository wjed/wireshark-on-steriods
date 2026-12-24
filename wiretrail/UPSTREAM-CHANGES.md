# Changes to Wireshark's own files

Everything else Wiretrail adds is in `/wiretrail`. When you pull in updates from Wireshark, only the files below can conflict.

| File | Change | Why |
|---|---|---|
| `shardcap.c` (new) | A command-line tool next to editcap. Splits any capture that Wireshark can read by pair of hosts and writes a map of the packet numbers. | Lets several programs decode one capture at once |
| `CMakeOptions.txt` | One line: `BUILD_shardcap` | Builds it |
| `CMakeLists.txt` | One block after the editcap block | Builds it |
| `sharkd.h`, `sharkd.c` | One new function, `sharkd_get_field_values()` | Dissects frames for a few fields only |
| `sharkd_session.c` | One new method, `values`: five lines in the method table, two in the dispatcher, one function before `sharkd_session_process_intervals()` | Streams chosen fields for every packet as JSON |
| `resources/themes/wiretrail/theme.jsonc` (new) | The Wiretrail theme for the Wireshark app | Same look after a handover |
| `resources/themes/README.md` | Two lines in the list of themes | A test requires every theme to be listed |
| `test/suite_sharkd.py` | Three tests for `values` | |
| `test/suite_shardcap.py` (new), `test/conftest.py` | Tests for shardcap and the fixture that finds it | |

## The `values` method

```
{"jsonrpc":"2.0","id":2,"method":"values","params":{"fields":"ip.src,dns.qry.name","filter":"dns","first":1,"limit":1000}}
{"jsonrpc":"2.0","id":2,"result":{"rows":[[1,"10.0.0.5","a.example"],[2,"10.0.0.1",["a.example","b.example"]]],"next":1503}}
```

A value is `null` if the frame does not have the field, and a list if it has it more than once. The strings are the ones `tshark -T fields` prints.

On a part with 90,779 packets and 16 fields it took 1.6 seconds after loading (0.9 seconds). `tshark` took 2.8 seconds for the same. A second question on the same file saves the loading.

Wiretrail itself still uses `tshark`, because the released Wireshark 4.6 does not have this method. It is ready for the day the fork's own build is what gets installed.

## Building and testing on Windows

Needs Visual Studio 2022 with C++, its CMake tools and a Windows SDK. In a "x64 Native Tools" prompt:

```
set WIRESHARK_BASE_DIR=C:\dev\wireshark-libs
cmake -G Ninja -DBUILD_wireshark=OFF -DBUILD_stratoshark=OFF -DBUILD_strato=OFF C:\dev\wireshark
ninja
cd C:\dev\wireshark\test
python -m pytest --program-path C:\dev\wireshark-build\run suite_sharkd.py suite_shardcap.py suite_theme.py
```
