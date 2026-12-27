#!/usr/bin/env python3
"""Exercise dnsmasq over the requested transport and source IPv4 address."""
import os
import socket
import struct
import sys
import time

proto, source, name, expected = sys.argv[1:5]
host, port = (sys.argv[5] if len(sys.argv) > 5 else '192.0.2.1:53').split(':')
tcp = proto == 'tcp'


def skip_name(data, pos):
    while data[pos]:
        if data[pos] & 0xc0 == 0xc0:
            return pos + 2
        pos += data[pos] + 1
    return pos + 1


def query():
    ident = os.urandom(2)
    labels = b''.join(bytes([len(x)]) + x.encode('ascii') for x in name.split('.'))
    packet = ident + struct.pack('!5H', 256, 1, 0, 0, 0) + labels + struct.pack('!BHH', 0, 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(.2)
        s.bind((source, 0))
        s.connect((host, int(port)))
        if tcp:
            s.sendall(struct.pack('!H', len(packet)) + packet)
            with s.makefile('rb') as stream:
                data = stream.read(struct.unpack('!H', stream.read(2))[0])
        else:
            s.send(packet)
            data = s.recv(65535)
    flags, questions, count = struct.unpack_from('!HHH', data, 2)
    if data[:2] != ident or flags & 0x820f != 0x8000 or questions != 1:
        return []
    pos = skip_name(data, 12) + 4
    answers = []
    for _ in range(count):
        pos = skip_name(data, pos)
        kind, cls, _, size = struct.unpack_from('!HHIH', data, pos)
        pos += 10
        if (kind, cls, size) == (1, 1, 4):
            answers.append(socket.inet_ntoa(data[pos:pos + 4]))
        pos += size
    return answers


for _ in range(15):
    try:
        if query() == [expected]:
            sys.exit(0)
    except (OSError, IndexError, struct.error):
        pass
    time.sleep(.05)
sys.exit(f'{proto} DNS lookup from {source} for {name} did not return {expected}')
