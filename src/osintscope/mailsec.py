"""E-mail security posture: SPF, DMARC, DKIM and MX — can someone spoof this domain?"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .dns import DNSError

COMMON_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2",
    "smtp", "mx", "email", "everlytickey1", "mandrill", "mailjet", "sendgrid", "zoho", "protonmail",
]

# severity -> points removed from a score of 100
PENALTY = {"critical": 40, "high": 25, "medium": 10, "low": 5, "info": 0}


@dataclass
class Finding:
    severity: str
    message: str


@dataclass
class MailResult:
    domain: str
    mx: list[str] = field(default_factory=list)
    spf: str = ""
    dmarc: str = ""
    dmarc_tags: dict[str, str] = field(default_factory=dict)
    dkim_selectors: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(PENALTY[f.severity] for f in self.findings))

    @property
    def verdict(self) -> str:
        sev = {f.severity for f in self.findings}
        if "critical" in sev:
            return "spoofable"
        if "high" in sev:
            return "weak"
        if "medium" in sev:
            return "fair"
        return "good"


def _txt(resolver, name: str) -> list[str]:
    try:
        return resolver.query(name, "TXT").answers
    except DNSError:
        return []


def analyse_spf(records: list[str]) -> tuple[str, list[Finding]]:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return "", [Finding("critical", "No SPF record: any server can claim to send mail for this domain.")]
    if len(spf) > 1:
        return spf[0], [Finding("high", f"{len(spf)} SPF records found; receivers treat this as an error (permerror).")]
    rec = spf[0]
    terms = rec.lower().split()[1:]
    findings = []
    all_term = next((t for t in terms if t.lstrip("+-~?") == "all"), None)
    if all_term in ("all", "+all"):
        findings.append(Finding("critical", "SPF ends with +all: every server on the internet is authorised."))
    elif all_term == "?all":
        findings.append(Finding("high", "SPF ends with ?all (neutral): it gives no protection."))
    elif all_term == "~all":
        findings.append(Finding("low", "SPF ends with ~all (softfail); -all is stricter once DMARC is enforced."))
    elif all_term is None and not any(t.startswith("redirect=") for t in terms):
        findings.append(Finding("medium", "SPF has no 'all' mechanism, so unlisted senders are not rejected."))
    lookups = sum(
        1 for t in terms
        if re.match(r"^[+\-~?]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr|exists:)", t) or t.startswith("redirect=")
    )
    if lookups > 10:
        findings.append(Finding("high", f"SPF needs {lookups} DNS lookups (limit is 10): it will fail validation."))
    if any(t.lstrip("+-~?").startswith("ptr") for t in terms):
        findings.append(Finding("low", "SPF uses the deprecated 'ptr' mechanism."))
    return rec, findings


def analyse_dmarc(records: list[str]) -> tuple[str, dict[str, str], list[Finding]]:
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return "", {}, [Finding("critical", "No DMARC record: spoofed mail is not blocked and nobody is alerted.")]
    rec = dmarc[0]
    tags = {}
    for part in rec.split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip().lower()] = v.strip()
    findings = []
    policy = tags.get("p", "").lower()
    if policy == "none":
        findings.append(Finding("high", "DMARC policy is p=none: spoofed mail is only monitored, not blocked."))
    elif policy == "quarantine":
        findings.append(Finding("low", "DMARC policy is p=quarantine; p=reject gives the strongest protection."))
    elif policy != "reject":
        findings.append(Finding("high", f"DMARC policy tag is missing or invalid ({policy or 'empty'})."))
    try:
        pct = int(tags.get("pct", "100"))
    except ValueError:
        pct = 100
    if pct < 100:
        findings.append(Finding("medium", f"DMARC only applies to {pct}% of messages (pct={pct})."))
    if tags.get("sp", "").lower() == "none" and policy != "none":
        findings.append(Finding("medium", "Subdomain policy sp=none: subdomains can still be spoofed."))
    if "rua" not in tags:
        findings.append(Finding("low", "No rua= address: the owner gets no aggregate reports about abuse."))
    return rec, tags, findings


def run(domain: str, resolver, selectors: list[str] | None = None) -> MailResult:
    res = MailResult(domain=domain)
    try:
        res.mx = resolver.query(domain, "MX").answers
    except DNSError:
        pass
    res.spf, spf_findings = analyse_spf(_txt(resolver, domain))
    res.dmarc, res.dmarc_tags, dmarc_findings = analyse_dmarc(_txt(resolver, f"_dmarc.{domain}"))
    res.findings = spf_findings + dmarc_findings

    for sel in selectors or COMMON_DKIM_SELECTORS:
        if any("p=" in r for r in _txt(resolver, f"{sel}._domainkey.{domain}")):
            res.dkim_selectors.append(sel)
    if not res.dkim_selectors:
        res.findings.append(Finding(
            "info", "No DKIM key found under common selector names (the domain may use a custom selector)."
        ))
    if not res.mx:
        res.findings.insert(0, Finding(
            "info", "No MX record: the domain does not receive mail. It should still publish "
                    "'v=spf1 -all' and a DMARC p=reject record to stop spoofing."
        ))
    return res
