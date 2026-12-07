#!/usr/bin/env python3
"""Build the synthetic traces for the tests. Standard library only; no UDP checksums
(run zeek with -C).

    python3 make-trace.py [output-directory]

The SIP server 10.1.0.25 is local in the tests; clients outside are documentation
addresses. Every request is its own UDP flow (a new source port), as a scanner sends them.

sip-attacks.pcap:

  198.51.100.9   12 REGISTER requests, each refused with 401
                 -> SIP::Code_401_403 at the 10th
  198.51.100.10  an OPTIONS request and 12 refused REGISTER requests, all with
                 User-Agent "friendly-scanner" and "sipvicious" in From and To,
                 as the tool sends them
                 -> SIP::BadUserAgent once, and no Code_401_403 (already known)
  198.51.100.11  9 refused requests            -> nothing: below the threshold
  198.51.100.12  12 requests answered 200 OK   -> nothing
  10.1.0.40      a local client, 12 requests refused with 403 by a server outside
                 -> nothing: local clients are not counted

For the cluster test the same flows are also written as two files,
sip-attacks-part1.pcap and sip-attacks-part2.pcap, with every client's flows
alternating between them: no single worker sees ten refused requests of
any client.
"""
import os
import struct
import sys

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
BASE_TIME = 1798761600      # fixed, so that the traces are the same on every run
SERVER = "10.1.0.25"


def ip(a):
    return bytes(int(x) for x in a.split("."))


def udp(src, sport, dst, dport, payload):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, ip(src), ip(dst))
    return eth + iph + u


def headers(cli, srv, n, method, name, agent):
    return ("Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK-%d\r\n"
            "From: %s<sip:100@%s>;tag=%d\r\n"
            "To: %s<sip:100@%s>\r\n"
            "Call-ID: %d@%s\r\n"
            "CSeq: 1 %s\r\n" % (cli, n, name, srv, n, name, srv, n, cli, method)
            + ("User-Agent: %s\r\n" % agent if agent else ""))


def exchange(cli, sport, srv, n, code, reason, method="REGISTER", name="", agent="test-phone"):
    """One request and its answer, as two packets."""
    h = headers(cli, srv, n, method, name, agent)
    req = ("%s sip:%s SIP/2.0\r\n%sContact: <sip:100@%s>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
           % (method, srv, h, cli)).encode()
    resp = ("SIP/2.0 %d %s\r\n%sContent-Length: 0\r\n\r\n"
            % (code, reason, headers(cli, srv, n, method, name, ""))).encode()
    return [udp(cli, sport, srv, 5060, req), udp(srv, 5060, cli, sport, resp)]


flows = []          # list of (client, [packets])
port = 20000


def add(cli, srv, count, code, reason, **kw):
    global port
    for _ in range(count):
        port += 1
        flows.append((cli, exchange(cli, port, srv, port, code, reason, **kw)))


add("198.51.100.9", SERVER, 12, 401, "Unauthorized")
add("198.51.100.10", SERVER, 1, 200, "OK", method="OPTIONS", name='"sipvicious"', agent="friendly-scanner")
add("198.51.100.10", SERVER, 12, 401, "Unauthorized", name='"sipvicious"', agent="friendly-scanner")
add("198.51.100.11", SERVER, 9, 401, "Unauthorized")
add("198.51.100.12", SERVER, 12, 200, "OK")
add("10.1.0.40", "203.0.113.9", 12, 403, "Forbidden")


def write(name, selected):
    path = os.path.join(OUT_DIR, name)
    frames = [p for _, pkts in selected for p in pkts]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for n, fr in enumerate(frames):
            f.write(struct.pack("<IIII", BASE_TIME + n // 10, (n % 10) * 100000, len(fr), len(fr)) + fr)
    print(path, len(frames), "frames")


write("sip-attacks.pcap", flows)
write("sip-attacks-part1.pcap", flows[0::2])
write("sip-attacks-part2.pcap", flows[1::2])
