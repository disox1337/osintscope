"""A tiny dependency-free DNS client (UDP with TCP fallback).

Only what osintscope needs: A, AAAA, MX, NS, TXT, CNAME and SOA lookups,
with the response code so callers can tell NXDOMAIN from "no records".
"""

from __future__ import annotations

import ipaddress
import random
import socket
import struct
from dataclasses import dataclass, field

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
TYPE_NAMES = {v: k for k, v in TYPES.items()}

NOERROR = 0
SERVFAIL = 2
NXDOMAIN = 3


class DNSError(Exception):
    """Network or protocol failure while querying."""


@dataclass
class DNSResult:
    rcode: int
    answers: list[str] = field(default_factory=list)

    @property
    def exists(self) -> bool:
        """True unless the server said the name does not exist."""
        return self.rcode != NXDOMAIN


def build_query(name: str, rtype: str, qid: int | None = None) -> bytes:
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD flag, 1 question
    qname = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not 0 < len(raw) < 64:
            raise ValueError(f"invalid DNS label in {name!r}")
        qname += bytes([len(raw)]) + raw
    return header + qname + b"\x00" + struct.pack(">HH", TYPES[rtype], 1)


def _read_name(data: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    end = None
    hops = 0
    while True:
        if off >= len(data):
            raise DNSError("truncated name")
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if end is None:
                end = off + 2
            off = ((length & 0x3F) << 8) | data[off + 1]
            hops += 1
            if hops > 30:
                raise DNSError("compression loop")
            continue
        off += 1
        labels.append(data[off : off + length].decode("ascii", "replace"))
        off += length
    return ".".join(labels), (end if end is not None else off)


def _decode_rdata(data: bytes, rtype: int, start: int, length: int) -> str:
    rd = data[start : start + length]
    if rtype == 1:
        return str(ipaddress.IPv4Address(rd))
    if rtype == 28:
        return str(ipaddress.IPv6Address(rd))
    if rtype in (2, 5):
        return _read_name(data, start)[0]
    if rtype == 15:
        pref = struct.unpack(">H", rd[:2])[0]
        return f"{pref} {_read_name(data, start + 2)[0]}"
    if rtype == 16:
        parts, i = [], 0
        while i < len(rd):
            n = rd[i]
            parts.append(rd[i + 1 : i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
        return "".join(parts)
    if rtype == 6:
        mname, off = _read_name(data, start)
        rname, _ = _read_name(data, off)
        return f"{mname} {rname}"
    return rd.hex()


def parse_response(data: bytes, rtype: str) -> DNSResult:
    if len(data) < 12:
        raise DNSError("short response")
    _qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0x000F
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    wanted = TYPES[rtype]
    answers = []
    for _ in range(an):
        _, off = _read_name(data, off)
        atype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off : off + 10])
        off += 10
        if atype == wanted:
            answers.append(_decode_rdata(data, atype, off, rdlen))
        off += rdlen
    return DNSResult(rcode=rcode, answers=answers)


def _system_nameserver() -> str:
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    ip = parts[1].split("%")[0]
                    ipaddress.ip_address(ip)  # validate
                    return ip
    except (OSError, ValueError):
        pass
    return "1.1.1.1"


def ensure_exists(domain: str, resolver) -> None:
    """Raise ValueError if the domain does not exist in the DNS."""
    try:
        if not resolver.query(domain, "SOA").exists:
            raise ValueError(f"{domain} does not exist (NXDOMAIN)")
    except DNSError as exc:
        raise ValueError(f"cannot resolve {domain}: {exc}") from exc


class Resolver:
    def __init__(self, server: str | None = None, timeout: float = 3.0, retries: int = 2):
        self.server = server or _system_nameserver()
        self.timeout = timeout
        self.retries = retries

    def query(self, name: str, rtype: str) -> DNSResult:
        packet = build_query(name, rtype)
        family = socket.AF_INET6 if ":" in self.server else socket.AF_INET
        last_exc: Exception | None = None
        for _ in range(self.retries + 1):
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as s:
                    s.settimeout(self.timeout)
                    s.sendto(packet, (self.server, 53))
                    data, _ = s.recvfrom(4096)
                if data[:2] != packet[:2]:
                    continue
                if struct.unpack(">H", data[2:4])[0] & 0x0200:  # truncated -> TCP
                    data = self._query_tcp(packet, family)
                result = parse_response(data, rtype)
                if result.rcode not in (NOERROR, NXDOMAIN):
                    raise DNSError(f"server answered rcode {result.rcode}")
                return result
            except (OSError, DNSError) as exc:
                last_exc = exc
        raise DNSError(f"{rtype} {name}: {last_exc or 'no valid answer'}")

    def _query_tcp(self, packet: bytes, family: int) -> bytes:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect((self.server, 53))
            s.sendall(struct.pack(">H", len(packet)) + packet)
            size = struct.unpack(">H", _recv_exact(s, 2))[0]
            return _recv_exact(s, size)


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise DNSError("connection closed")
        buf += chunk
    return buf
