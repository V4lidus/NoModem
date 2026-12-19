#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Host test of ppp_lite.c: a scripted peer that speaks like Linux pppd drives the modem end through ctypes.

Frames both ways are built and checked with the `crc` package's CRC-16/X-25 (the PPP FCS, RFC 1662), not with
ppp_lite's own code. Needs gcc and `pip install crc`. Run: python3 -I components/lte_modem/test/test_ppp_lite.py
"""
import ctypes
import os
import subprocess
import sys
import tempfile

from crc import Calculator, Crc16

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "ppp_lite.c")
X25 = Calculator(Crc16.X25.value)
assert X25.checksum(b"123456789") == 0x906E

LCP, IPCP, IP, IPV6 = 0xC021, 0x8021, 0x0021, 0x0057
CONF_REQ, CONF_ACK, CONF_NAK, CONF_REJ, TERM_REQ, TERM_ACK, CODE_REJ, PROTO_REJ, ECHO_REQ, ECHO_REP = range(1, 11)
MRU = 256


def ip4(text):
    return bytes(int(x) for x in text.split("."))


def frame(proto, payload, compress=False, escape_all=True):
    """A frame as the peer sends it: optional ACFC/PFC compression; FCS by the crc package."""
    body = (b"" if compress else b"\xff\x03")
    body += bytes([proto & 0xFF]) if compress and proto < 0x100 else proto.to_bytes(2, "big")
    body += payload
    fcs = X25.checksum(body)
    body += fcs.to_bytes(2, "little")
    out = bytearray(b"\x7e")
    for b in body:
        if b in (0x7D, 0x7E) or (escape_all and b < 0x20):
            out += bytes([0x7D, b ^ 0x20])
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)


def cp(code, ident, data=b""):
    return bytes([code, ident]) + (4 + len(data)).to_bytes(2, "big") + data


def opt(t, value):
    return bytes([t, 2 + len(value)]) + value


class Peer:
    """Collects the modem's bytes and splits them into checked frames."""

    def __init__(self):
        self.stream = bytearray()

    def frames(self):
        out, cur, esc, inside = [], bytearray(), False, False
        for b in self.stream:
            if b == 0x7E:
                if inside and cur:
                    out.append(bytes(cur))
                cur, esc, inside = bytearray(), False, True
                continue
            if b == 0x7D:
                esc = True
                continue
            if b < 0x20 and not esc:
                raise AssertionError("unescaped control character from the modem")
            cur.append(b ^ 0x20 if esc else b)
            esc = False
        self.stream.clear()
        result = []
        for f in out:
            assert X25.checksum(f[:-2]) == int.from_bytes(f[-2:], "little"), "bad FCS from the modem"
            assert f[:2] == b"\xff\x03", "the modem must not compress address/control"
            result.append((int.from_bytes(f[2:4], "big"), f[4:-2]))
        return result


WRITE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
IPCB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
LOG = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p)


class Ops(ctypes.Structure):
    _fields_ = [("write", WRITE), ("ip", IPCB), ("log", LOG), ("arg", ctypes.c_void_p)]


class Modem:
    def __init__(self, lib):
        self.lib = lib
        self.peer = Peer()
        self.ips, self.logs = [], []
        self.now = 1000
        self._w = WRITE(lambda a, b, n: self.peer.stream.extend(ctypes.string_at(b, n)))
        self._i = IPCB(lambda a, b, n: self.ips.append(ctypes.string_at(b, n)))
        self._l = LOG(lambda a, s: self.logs.append(s.decode()))
        self.ops = Ops(self._w, self._i, self._l, None)
        self.mem = ctypes.create_string_buffer(lib.ppp_lite_size())
        lib.ppp_lite_init(self.mem, ctypes.byref(self.ops), MRU, 0x11223344)

    def feed(self, data, advance=10):
        self.now += advance
        self.lib.ppp_lite_input(self.mem, data, len(data), self.now)
        return self.peer.frames()

    def tick(self, advance):
        self.now += advance
        self.lib.ppp_lite_tick(self.mem, self.now)
        return self.peer.frames()

    def set_address(self, ip, dns):
        self.lib.ppp_lite_set_address(self.mem, int.from_bytes(ip4(ip), "little"),
                                      int.from_bytes(ip4(dns), "little"))
        return self.peer.frames()

    def send_ip(self, pkt):
        rc = self.lib.ppp_lite_send_ip(self.mem, pkt, len(pkt))
        return rc, self.peer.frames()

    def up(self):
        return bool(self.lib.ppp_lite_is_up(self.mem))


def build():
    d = tempfile.mkdtemp()
    shim = os.path.join(d, "shim.c")
    with open(shim, "w") as f:
        f.write('#include "ppp_lite.h"\nsize_t ppp_lite_size(void){return sizeof(struct ppp_lite);}\n'
                "int ppp_lite_is_up(const struct ppp_lite *p){return ppp_lite_up(p);}\n")
    so = os.path.join(d, "libppp.so")
    subprocess.check_call(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-shared", "-fPIC",
                           "-fsanitize=undefined", "-I", os.path.dirname(SRC), SRC, shim, "-o", so])
    lib = ctypes.CDLL(so)
    lib.ppp_lite_size.restype = ctypes.c_size_t
    lib.ppp_lite_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint32]
    lib.ppp_lite_input.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
    lib.ppp_lite_tick.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.ppp_lite_set_address.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
    lib.ppp_lite_send_ip.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.ppp_lite_is_up.argtypes = [ctypes.c_void_p]
    return lib


def parse_opts(data):
    out, i = {}, 0
    while i < len(data):
        out[data[i]] = data[i + 2:i + data[i + 1]]
        i += data[i + 1]
    return out


# pppd's usual first requests (pppd defaults: asyncmap 0, magic, PFC, ACFC; IPCP: address 0, ms-dns 0/0)
PEER_LCP = opt(2, b"\0\0\0\0") + opt(5, b"\xaa\xbb\xcc\xdd") + opt(7, b"") + opt(8, b"")
PEER_IPCP_ZERO = opt(3, b"\0\0\0\0") + opt(129, b"\0\0\0\0") + opt(131, b"\0\0\0\0")


def open_link(m):
    """LCP up the way pppd does it. Returns the modem's LCP request id."""
    assert m.tick(60000) == [], "the modem must wait for the host to speak first"
    fr = m.feed(frame(LCP, cp(CONF_REQ, 1, PEER_LCP)))
    kinds = [(p, d[0]) for p, d in fr]
    assert kinds == [(LCP, CONF_REQ), (LCP, CONF_ACK)], kinds
    req = fr[0][1]
    opts = parse_opts(req[4:])
    assert opts[1] == MRU.to_bytes(2, "big"), "asks for MRU = uplink MTU"
    assert opts[2] == b"\0\0\0\0" and opts[5] == (0x11223344).to_bytes(4, "big")
    assert fr[1][1][1] == 1 and fr[1][1][4:] == PEER_LCP, "Ack echoes the host's options"
    # pppd acks ours (compressed address/control and protocol, as pppd does once ACFC/PFC are acked)
    assert m.feed(frame(LCP, cp(CONF_ACK, req[1], req[4:]))) == []
    assert "ppp: link up (host MRU 1500)" in m.logs
    return req[1]


def test_full_session(lib):
    m = Modem(lib)
    open_link(m)
    # IPCP before the LTE link has an address: no answer, the host retries
    assert m.feed(frame(IPCP, cp(CONF_REQ, 1, PEER_IPCP_ZERO))) == []
    fr = m.set_address("192.0.2.17", "198.51.100.53")
    assert len(fr) == 1 and fr[0][0] == IPCP and fr[0][1][0] == CONF_REQ
    own = fr[0][1]
    assert parse_opts(own[4:]) == {3: ip4("10.64.64.64")}
    fr = m.feed(frame(IPCP, cp(CONF_REQ, 2, PEER_IPCP_ZERO)))
    assert [(p, d[0]) for p, d in fr] == [(IPCP, CONF_NAK)]
    nak = parse_opts(fr[0][1][4:])
    assert nak == {3: ip4("192.0.2.17"), 129: ip4("198.51.100.53"), 131: ip4("198.51.100.53")}, nak
    good = opt(3, ip4("192.0.2.17")) + opt(129, ip4("198.51.100.53")) + opt(131, ip4("198.51.100.53"))
    fr = m.feed(frame(IPCP, cp(CONF_REQ, 3, good)))
    assert [(p, d[0]) for p, d in fr] == [(IPCP, CONF_ACK)]
    assert not m.up()
    assert m.feed(frame(IPCP, cp(CONF_ACK, own[1], own[4:]))) == []
    assert m.up() and any("IP up, host 192.0.2.17, DNS 198.51.100.53" in s for s in m.logs), m.logs

    # IPv4 both ways, with every byte value that needs escaping; the host's frames compressed (ACFC + PFC)
    pkt = bytes([0x45, 0, 0, 30]) + bytes(range(0, 26))
    pkt = pkt[:8] + b"\x7e\x7d\x11\x13" + pkt[12:]
    assert m.feed(frame(IP, pkt, compress=True)) == []
    assert m.ips == [pkt]
    rc, fr = m.send_ip(pkt)
    assert rc == 0 and fr == [(IP, pkt)]
    rc, fr = m.send_ip(bytes(1501))
    assert rc == -1 and fr == [], "bigger than the host's MRU: dropped"

    # Echo, IPv6 (Protocol-Reject), a bad FCS, garbage between frames
    fr = m.feed(frame(LCP, cp(ECHO_REQ, 9, b"\xaa\xbb\xcc\xdd")))
    assert [(p, d[0], d[1]) for p, d in fr] == [(LCP, ECHO_REP, 9)] and fr[0][1][4:8] == (0x11223344).to_bytes(4, "big")
    fr = m.feed(frame(IPV6, b"\x60" + bytes(39)))
    assert len(fr) == 1 and fr[0][0] == LCP and fr[0][1][0] == PROTO_REJ and fr[0][1][4:6] == b"\x00\x57"
    bad = bytearray(frame(IP, pkt))
    bad[-2] ^= 1
    assert m.feed(b"\x01\x02garbage" + bytes(bad)) == [] and m.ips == [pkt]
    assert m.feed(frame(IP, pkt, compress=True, escape_all=False)) == [] and m.ips == [pkt, pkt]

    # A new LTE address: IPCP again, the host is Nak'ed to the new one
    fr = m.set_address("192.0.2.23", "198.51.100.53")
    assert not m.up() and [(p, d[0]) for p, d in fr] == [(IPCP, CONF_REQ)], fr
    own = fr[0][1]
    fr = m.feed(frame(IPCP, cp(CONF_REQ, 4, good)))
    assert [(p, d[0]) for p, d in fr] == [(IPCP, CONF_NAK)] and parse_opts(fr[0][1][4:])[3] == ip4("192.0.2.23")
    good2 = opt(3, ip4("192.0.2.23")) + opt(129, ip4("198.51.100.53")) + opt(131, ip4("198.51.100.53"))
    m.feed(frame(IPCP, cp(CONF_ACK, own[1], own[4:])))
    fr = m.feed(frame(IPCP, cp(CONF_REQ, 5, good2)))
    assert [(p, d[0]) for p, d in fr] == [(IPCP, CONF_ACK)] and m.up()

    # The host hangs up
    fr = m.feed(frame(LCP, cp(TERM_REQ, 7)))
    assert [(p, d[0], d[1]) for p, d in fr] == [(LCP, TERM_ACK, 7)] and not m.up()
    assert m.tick(60000) == []
    m.feed(frame(IP, pkt))
    assert len(m.ips) == 2, "no IP after the link closed"


def test_renegotiation_from_opened(lib):
    m = Modem(lib)
    open_link(m)
    assert [(p, d[0]) for p, d in m.set_address("192.0.2.17", "198.51.100.53")] == [(IPCP, CONF_REQ)]
    # host restarts LCP while open (pppd does after a line glitch): both requests again, IPCP down
    fr = m.feed(frame(LCP, cp(CONF_REQ, 2, PEER_LCP)))
    assert [(p, d[0]) for p, d in fr] == [(LCP, CONF_REQ), (LCP, CONF_ACK)]
    # IPCP starts again by itself once LCP is back (the address is known)
    fr = m.feed(frame(LCP, cp(CONF_ACK, fr[0][1][1], fr[0][1][4:])))
    assert [(p, d[0]) for p, d in fr] == [(IPCP, CONF_REQ)], fr
    assert m.logs.count("ppp: link up (host MRU 1500)") == 2


def test_options(lib):
    m = Modem(lib)
    # The host asks for authentication and a 1400 MRU; we reject auth
    req = opt(1, (1400).to_bytes(2, "big")) + opt(3, b"\xc0\x23") + opt(5, b"\x01\x02\x03\x04")
    fr = m.feed(frame(LCP, cp(CONF_REQ, 1, req)))
    assert [(p, d[0]) for p, d in fr] == [(LCP, CONF_REQ), (LCP, CONF_REJ)]
    assert fr[1][1][4:] == opt(3, b"\xc0\x23")
    ours = fr[0][1]
    # The host rejects our ACCM: the next request lacks it
    fr = m.feed(frame(LCP, cp(CONF_REJ, ours[1], opt(2, b"\0\0\0\0"))))
    assert len(fr) == 1 and fr[0][1][0] == CONF_REQ and 2 not in parse_opts(fr[0][1][4:])
    ours = fr[0][1]
    # Looped-back magic number: Nak'ed
    fr = m.feed(frame(LCP, cp(CONF_REQ, 2, opt(5, (0x11223344).to_bytes(4, "big")))))
    assert [(p, d[0]) for p, d in fr] == [(LCP, CONF_NAK)]
    fr = m.feed(frame(LCP, cp(CONF_REQ, 3, opt(1, (1400).to_bytes(2, "big")) + opt(5, b"\1\2\3\4"))))
    assert [(p, d[0]) for p, d in fr] == [(LCP, CONF_ACK)]
    m.feed(frame(LCP, cp(CONF_ACK, ours[1], ours[4:])))
    assert "ppp: link up (host MRU 1400)" in m.logs


def test_resend_and_give_up(lib):
    m = Modem(lib)
    fr = m.feed(frame(LCP, cp(CONF_REQ, 1, PEER_LCP)))
    assert len(fr) == 2
    assert m.tick(2000) == []
    sent = 1
    for _ in range(20):
        fr = m.tick(3000)
        sent += sum(1 for p, d in fr if d[0] == CONF_REQ)
    assert sent == 10, sent
    assert any("LCP gave up" in s for s in m.logs)
    # the host starts again later: so do we
    fr = m.feed(frame(LCP, cp(CONF_REQ, 2, PEER_LCP)))
    assert [(p, d[0]) for p, d in fr] == [(LCP, CONF_REQ), (LCP, CONF_ACK)]


def test_too_long(lib):
    m = Modem(lib)
    open_link(m)
    big = b"\x7e" + b"\x41" * 4000 + b"\x7e"
    assert m.feed(big) == []
    fr = m.feed(frame(LCP, cp(ECHO_REQ, 3, b"\0\0\0\0")))
    assert [(p, d[0]) for p, d in fr] == [(LCP, ECHO_REP)], "recovers at the next flag"


def main():
    lib = build()
    tests = [v for k, v in globals().items() if k.startswith("test_")]
    for t in tests:
        t(lib)
        print("ok", t.__name__)
    print(f"{len(tests)} passed")


if __name__ == "__main__":
    sys.exit(main())
