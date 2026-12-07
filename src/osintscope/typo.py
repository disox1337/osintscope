"""Typosquatting: generate look-alike domains and check which ones are registered."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .dns import NXDOMAIN, DNSError

MULTI_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "com.br", "co.nz",
                       "co.za", "com.mx", "com.tr", "co.in", "gouv.fr", "asso.fr"}
ALT_TLDS = ["com", "net", "org", "fr", "eu", "io", "co", "info", "biz", "xyz", "online", "site", "app", "shop"]

QWERTY = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg", "y": "tugh", "u": "yihj", "i": "uojk",
    "o": "ipkl", "p": "ol", "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv",
    "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y", "7": "68u", "8": "79i",
    "9": "80o", "0": "9p",
}
HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "e": ["3"],
              "a": ["4"], "s": ["5"], "g": ["q", "9"], "b": ["6"], "m": ["rn", "nn"], "w": ["vv"],
              "d": ["cl"], "u": ["v"], "v": ["u"]}
MULTI_HOMOGLYPHS = {"rn": "m", "vv": "w", "cl": "d", "nn": "m"}
VOWELS = "aeiou"


@dataclass
class Candidate:
    domain: str
    technique: str
    registered: bool | None = None  # None = not checked / lookup failed
    a: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)


def split_domain(domain: str) -> tuple[str, str]:
    """Return (name, suffix). Subdomains are kept in the name part."""
    domain = domain.lower().strip().rstrip(".")
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[:-2]), ".".join(parts[-2:])
    if len(parts) < 2:
        raise ValueError(f"not a domain: {domain!r}")
    return ".".join(parts[:-1]), parts[-1]


def _valid(label: str) -> bool:
    return (
        0 < len(label) < 64
        and not label.startswith("-")
        and not label.endswith("-")
        and all(c.isalnum() or c in "-." for c in label)
        and ".." not in label
        and not label.startswith(".")
        and not label.endswith(".")
    )


def generate(domain: str) -> list[Candidate]:
    name, suffix = split_domain(domain)
    # Only mutate the registrable label (the last part of the name).
    prefix, _, label = name.rpartition(".")
    prefix = prefix + "." if prefix else ""
    variants: dict[str, str] = {}

    def add(new_label: str, technique: str, new_suffix: str = suffix) -> None:
        cand = f"{prefix}{new_label}.{new_suffix}"
        if cand != f"{name}.{suffix}" and _valid(new_label) and cand not in variants:
            variants[cand] = technique

    n = len(label)
    for i in range(n):
        add(label[:i] + label[i + 1:], "omission")
        add(label[:i] + label[i] + label[i:], "repetition")
        if i < n - 1:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:], "transposition")
        for c in QWERTY.get(label[i], ""):
            add(label[:i] + c + label[i + 1:], "keyboard")
            add(label[:i] + c + label[i:], "insertion")
        for g in HOMOGLYPHS.get(label[i], []):
            add(label[:i] + g + label[i + 1:], "homoglyph")
        if label[i] in VOWELS:
            for v in VOWELS:
                if v != label[i]:
                    add(label[:i] + v + label[i + 1:], "vowel-swap")
        if 0 < i < n:
            add(label[:i] + "-" + label[i:], "hyphenation")
    for seq, rep in MULTI_HOMOGLYPHS.items():
        if seq in label:
            add(label.replace(seq, rep, 1), "homoglyph")
    for t in ALT_TLDS:
        if t != suffix:
            add(label, "tld-swap", t)
    for word in ("login", "secure", "account", "support", "mail", "app"):
        add(f"{label}-{word}", "keyword")
        add(f"{word}-{label}", "keyword")

    return [Candidate(domain=d, technique=t) for d, t in variants.items()]


def check(candidates: list[Candidate], resolver, workers: int = 20) -> list[Candidate]:
    """A domain counts as registered if the DNS does not answer NXDOMAIN for it."""

    def one(c: Candidate) -> Candidate:
        try:
            ns = resolver.query(c.domain, "NS")
            c.a = resolver.query(c.domain, "A").answers if ns.rcode != NXDOMAIN else []
            c.registered = ns.rcode != NXDOMAIN
            if c.registered:
                c.mx = resolver.query(c.domain, "MX").answers
        except DNSError:
            c.registered = None
        return c

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, candidates))
