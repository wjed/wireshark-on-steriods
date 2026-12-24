#
# Wireshark tests
#
# Copyright 2026 the Wiretrail authors
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
'''shardcap tests'''

import csv
import subprocess

import pytest


@pytest.fixture
def shard(cmd_shardcap, capture_file, tmp_path, test_env):
    def shard_real(name, parts=4):
        prefix = tmp_path / 'part'
        subprocess.run([cmd_shardcap, '-q', '-n', str(parts), capture_file(name), str(prefix)], check=True, env=test_env)
        with open(f'{prefix}-map.csv', encoding='utf-8', newline='') as f:
            rows = [{k: int(v) for k, v in row.items()} for row in csv.DictReader(f)]
        return prefix, rows
    return shard_real


@pytest.fixture
def fields(cmd_tshark, test_env):
    def fields_real(file, *names):
        out = subprocess.run([cmd_tshark, '-n', '-r', str(file), '-T', 'fields'] + [x for n in names for x in ('-e', n)],
                             check=True, capture_output=True, encoding='utf-8', env=test_env).stdout
        return [line.split('\t') for line in out.splitlines()]
    return fields_real


class TestShardcap:
    @pytest.mark.parametrize('name', ['http2-brotli.pcapng', 'dns+icmp.pcapng.gz', 'sip-rtp.pcapng', 'dhcp.pcap', 'tls12-dsb.pcapng'])
    def test_every_packet_once_and_unchanged(self, shard, fields, capture_file, name):
        '''The map covers all packets, and each is the same packet as before.'''
        what = ('frame.time_epoch', 'frame.len', 'frame.cap_len', 'ip.src', 'ip.dst', 'ipv6.src', 'ipv6.dst', 'ip.checksum', 'tcp.checksum', 'udp.checksum')
        whole = fields(capture_file(name), *what)
        prefix, rows = shard(name)
        parts = {p: fields(f'{prefix}-{p:02}.pcapng', *what) for p in {r['part'] for r in rows}}
        assert [r['packet'] for r in rows] == list(range(1, len(whole) + 1))
        assert [parts[r['part']][r['packet_in_part'] - 1] for r in rows] == whole

    def test_pairs_stay_together(self, shard, fields):
        '''Both directions of a pair of hosts are in one part.'''
        prefix, rows = shard('dns+icmp.pcapng.gz')
        seen = {}
        for part in {r['part'] for r in rows}:
            for src, dst in fields(f'{prefix}-{part:02}.pcapng', 'ip.src', 'ip.dst'):
                if ',' not in src and src:
                    assert seen.setdefault(frozenset((src, dst)), part) == part

    def test_no_clear_pair_goes_to_part_0(self, shard):
        '''DHCP involves broadcasts, and stays in one piece.'''
        _, rows = shard('dhcp.pcap')
        assert {r['part'] for r in rows} == {0}

    def test_keys_are_in_every_part(self, shard, cmd_capinfos, test_env):
        '''Decryption secrets are needed wherever the session goes.'''
        prefix, _ = shard('tls12-dsb.pcapng', 3)
        for part in range(3):
            with open(f'{prefix}-{part:02}.pcapng', 'rb') as f:
                assert b'CLIENT_RANDOM' in f.read()

    @pytest.mark.parametrize('parts', ['0', '1', '257', 'x'])
    def test_bad_number_of_parts(self, cmd_shardcap, capture_file, tmp_path, test_env, parts):
        run = subprocess.run([cmd_shardcap, '-n', parts, capture_file('dhcp.pcap'), str(tmp_path / 'p')], capture_output=True, encoding='utf-8', env=test_env, check=False)
        assert run.returncode != 0
        assert 'number of parts' in run.stderr
