##! What Wiretrail asks of Zeek on top of its defaults. Everything here ships with Zeek.
##! SPDX-License-Identifier: GPL-2.0-or-later

@load policy/protocols/conn/community-id-logging
@load policy/protocols/conn/mac-logging
@load policy/frameworks/files/hash-all-files

# One JSON record on each line.
redef LogAscii::use_json = T;

# Captures taken on a computer that lets its network card work out checksums hold wrong ones.
redef ignore_checksums = T;
