"""Markdown and JSON rendering for every module."""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass

from .mailsec import MailResult
from .metadata import MetaResult
from .recon import ReconResult
from .typo import Candidate

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def _esc(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def recon_md(r: ReconResult) -> str:
    out = [f"## Domain recon — {r.domain}", ""]
    out += ["### DNS records", ""]
    for rtype, values in r.records.items():
        if values:
            out.append(f"- **{rtype}:** " + ", ".join(f"`{_esc(v)}`" for v in values))
    if not any(r.records.values()):
        out.append("_No records found._")
    out.append("")
    if r.whois:
        out += ["### WHOIS", ""]
        out += [f"- **{k}:** {_esc(', '.join(v[:4]))}" for k, v in r.whois.items()]
        out.append("")
    if r.subdomains:
        live = {k: v for k, v in r.subdomains.items() if v}
        out += [f"### Subdomains ({len(r.subdomains)} from certificates, {len(live)} resolve)", "",
                "| Subdomain | IPs |", "|-----------|-----|"]
        for name, ips in sorted(r.subdomains.items(), key=lambda kv: (not kv[1], kv[0])):
            out.append(f"| {_esc(name)} | {_esc(', '.join(ips)) or '—'} |")
        out.append("")
    if r.errors:
        out += ["<details><summary>Lookup errors</summary>", ""] + [f"- {_esc(e)}" for e in r.errors]
        out += ["", "</details>", ""]
    return "\n".join(out)


def mail_md(m: MailResult) -> str:
    out = [f"## E-mail security — {m.domain}", "",
           f"**Score: {m.score}/100 — {m.verdict}**", ""]
    out.append(f"- **MX:** {', '.join(f'`{x}`' for x in m.mx) or 'none'}")
    out.append(f"- **SPF:** `{_esc(m.spf)}`" if m.spf else "- **SPF:** none")
    out.append(f"- **DMARC:** `{_esc(m.dmarc)}`" if m.dmarc else "- **DMARC:** none")
    out.append(f"- **DKIM selectors found:** {', '.join(m.dkim_selectors) or 'none of the common ones'}")
    out.append("")
    if m.findings:
        out += ["### Findings", ""] + [f"- {ICON[f.severity]} **{f.severity}** — {f.message}" for f in m.findings]
        out.append("")
    return "\n".join(out)


def meta_md(r: MetaResult) -> str:
    out = ["## Document metadata", "", f"Files analysed: **{len(r.files)}**", ""]
    if r.people:
        out += ["**People / usernames:** " + ", ".join(f"`{_esc(p)}`" for p in r.people), ""]
    if r.software:
        out += ["**Software:** " + ", ".join(f"`{_esc(s)}`" for s in r.software), ""]
    if r.gps:
        out += ["**⚠ GPS coordinates found in:** " + ", ".join(f"`{_esc(f.path)}`" for f in r.gps), ""]
    for f in r.files:
        out.append(f"### {_esc(f.path)}")
        out.append("")
        if f.error:
            out.append(f"_Could not read: {_esc(f.error)}_")
        elif not f.fields:
            out.append("_No metadata found._")
        else:
            out += [f"- **{k}:** {_esc(v)}" for k, v in f.fields.items()]
        out.append("")
    return "\n".join(out)


def typo_md(domain: str, cands: list[Candidate], checked: bool) -> str:
    out = [f"## Typosquatting — {domain}", "", f"Variants generated: **{len(cands)}**", ""]
    if not checked:
        out += ["| Domain | Technique |", "|--------|-----------|"]
        out += [f"| {c.domain} | {c.technique} |" for c in cands]
        out.append("")
        return "\n".join(out)
    reg = [c for c in cands if c.registered]
    failed = sum(1 for c in cands if c.registered is None)
    out.append(f"Registered look-alikes: **{len(reg)}**" + (f" ({failed} lookups failed)" if failed else ""))
    out.append("")
    if reg:
        out += ["| Domain | Technique | IPs | Mail (MX) |", "|--------|-----------|-----|-----------|"]
        for c in sorted(reg, key=lambda c: (not c.mx, c.domain)):
            mx = "⚠ yes" if c.mx else "no"
            out.append(f"| {c.domain} | {c.technique} | {', '.join(c.a) or '—'} | {mx} |")
        out += ["", "_A look-alike with an MX record can receive (and often send) e-mail: "
                    "check it for phishing._", ""]
    return "\n".join(out)


def to_json(obj) -> str:
    def conv(o):
        if is_dataclass(o):
            d = asdict(o)
            for prop in ("score", "verdict", "people", "software"):
                if hasattr(o, prop):
                    d[prop] = getattr(o, prop)
            return d
        if isinstance(o, list):
            return [conv(x) for x in o]
        if isinstance(o, dict):
            return {k: conv(v) for k, v in o.items()}
        return o

    return json.dumps(conv(obj), indent=2, ensure_ascii=False)
