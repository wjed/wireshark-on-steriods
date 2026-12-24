# Zeek on Windows

Wiretrail runs the real Zeek if it finds it, and leaves the Zeek screen out if it does not. It never imitates it.

It looks for `bin\zeek.exe` in the folder named by `WIRETRAIL_ZEEK`, then in a folder `zeek` next to the folder that holds this repository.

There is no official Windows download. The official source builds on Windows, which its makers call experimental. This is how the one used here was made, with Zeek 9.0.0 and Visual Studio 2022. Nothing is installed system-wide. It takes about an hour on five cores and 15 GB of disk while building.

1. Download `zeek-9.0.0.tar.gz` from zeek.org. SHA-256: `1345474b3ea04c700f5421c30c7b81cf570056a16842abba03dfa5e2b6e3ed4e`
2. Unpack it into a short path such as `C:\z\s`. The archive contains links between folders. Windows needs a right for them that most accounts do not have, so make each one a junction (`mklink /J`). `auxil\spicy\hilti\runtime\include\hilti\rt` is one of them: if the build cannot find `hilti/rt/context.h`, a link is missing.
3. In an "x64 Native Tools" prompt, with `win_flex` and `win_bison` (winflexbison) and Git's `usr\bin` on the path:

```
cd C:\z
cmake -S s -B b -G Ninja -DCMAKE_BUILD_TYPE=Release -DVCPKG_TARGET_TRIPLET=x64-windows-static ^
  -DENABLE_CLUSTER_BACKEND_ZEROMQ=no -DENABLE_ZEEK_UNIT_TESTS=no -DDISABLE_JAVASCRIPT=yes ^
  -DINSTALL_ZEEKCTL=no -DINSTALL_ZEEK_CLIENT=no -DINSTALL_BTEST=no -DINSTALL_ZKG=no ^
  -DCMAKE_INSTALL_PREFIX=C:/zeek
cmake --build b -j 5
cmake --install b
```

The configure step fetches libraries through vcpkg, which comes with the source. Set `VCPKG_DISABLE_METRICS=1` if it should not report usage.

## What Wiretrail does with it

- Zeek reads the parts that the splitter wrote, never an evidence file. What the authority lock removed or sealed does not exist for it.
- One Zeek runs per part, on several cores. The two sides of a conversation are always in the same part, so connections are complete. Zeek's `uid` is unique within a part.
- The script is [zeek/wiretrail.zeek](../zeek/wiretrail.zeek): JSON lines, community id, hardware addresses, file hashes. Everything in it ships with Zeek.
- `ZEEK_DNS_FAKE=1` keeps Zeek from asking name servers.
- Each line is tied to its conversation by item, part, addresses, ports, protocol and time, and to one packet by its time stamp.

What that leaves out: scripts that watch many hosts at once, such as scan detection, see only one part at a time. Wiretrail has detectors of its own for that.

Zeek is copyright The Regents of the University of California and others, under a BSD license. "Zeek" is a trademark of its owners. Wiretrail is not affiliated with the Zeek project.
