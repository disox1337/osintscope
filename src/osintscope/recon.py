"""Passive domain reconnaissance: DNS records, certificate-transparency subdomains, WHOIS."""

from __future__ import annotations

import json
import socket
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from . import __version__
from .dns import DNSError

RECORD_TYPES = ["A", "AAAA", "NS", "MX", "TXT"]
USER_AGENT = f"osintscope/{__version__} (+https://github.com/disox1337/osintscope)"


@dataclass
class ReconResult:
    domain: str
    records: dict[str, list[str]] = field(default_factory=dict)
    subdomains: dict[str, list[str]] = field(default_factory=dict)  # name -> IPs ([] = no A record)
    whois: dict[str, list[str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def http_get(url: str, timeout: float = 30.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URLs)
        return resp.read()


def dns_records(domain: str, resolver) -> tuple[dict[str, list[str]], list[str]]:
    records, errors = {}, []
    for rtype in RECORD_TYPES:
        try:
            records[rtype] = resolver.query(domain, rtype).answers
        except DNSError as exc:
            errors.append(str(exc))
    return records, errors


def crtsh_subdomains(domain: str, fetch: Callable[[str], bytes] = http_get) -> list[str]:
    """Subdomains seen in public TLS certificates (certificate transparency via crt.sh)."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    entries = json.loads(fetch(url) or b"[]")
    names = set()
    for entry in entries:
        for name in str(entry.get("name_value", "")).lower().splitlines():
            name = name.strip().lstrip("*.").rstrip(".")
            if name and (name == domain or name.endswith("." + domain)) and " " not in name:
                names.add(name)
    return sorted(names)


def resolve_many(names: list[str], resolver, workers: int = 20) -> dict[str, list[str]]:
    def one(name: str) -> tuple[str, list[str]]:
        try:
            return name, resolver.query(name, "A").answers
        except DNSError:
            return name, []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return dict(pool.map(one, names))


WHOIS_FIELDS = {
    "registrar": ("registrar",),
    "created": ("creation date", "created", "registered on"),
    "expires": ("registry expiry date", "expiry date", "expiration date", "paid-till", "expires"),
    "updated": ("updated date", "last-update", "changed"),
    "name servers": ("name server", "nserver"),
    "status": ("domain status", "status"),
    "registrant org": ("registrant organization", "org"),
    "registrant country": ("registrant country", "country"),
}


def _whois_raw(query: str, server: str, timeout: float = 10.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall(query.encode("idna") + b"\r\n")
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", "replace")


def parse_whois(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#", ">>>")):
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not value:
            continue
        for label, keys in WHOIS_FIELDS.items():
            if key in keys:
                vals = out.setdefault(label, [])
                if value.lower() not in (v.lower() for v in vals):
                    vals.append(value)
    return out


def whois(domain: str, raw_lookup: Callable[[str, str], str] = _whois_raw) -> dict[str, list[str]]:
    """Ask IANA which server is authoritative for the TLD, then query it."""
    tld = domain.rsplit(".", 1)[-1]
    iana = raw_lookup(tld, "whois.iana.org")
    server = next(
        (l.split(":", 1)[1].strip() for l in iana.splitlines() if l.lower().startswith(("refer:", "whois:"))),
        "",
    )
    if not server:
        return {}
    return parse_whois(raw_lookup(domain, server))


def run(
    domain: str,
    resolver,
    use_crtsh: bool = True,
    use_whois: bool = True,
    max_subdomains: int = 300,
    fetch: Callable[[str], bytes] = http_get,
) -> ReconResult:
    result = ReconResult(domain=domain)
    result.records, result.errors = dns_records(domain, resolver)
    if use_crtsh:
        try:
            names = crtsh_subdomains(domain, fetch)[:max_subdomains]
            result.subdomains = resolve_many(names, resolver)
        except Exception as exc:  # network/JSON problems should not kill the whole run
            result.errors.append(f"crt.sh: {exc}")
    if use_whois:
        try:
            result.whois = whois(domain)
        except OSError as exc:
            result.errors.append(f"whois: {exc}")
    return result
