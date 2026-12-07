# osintscope

Passive OSINT toolkit for organisations and domains — four modules in one command-line tool:

| Module | What it answers |
|--------|-----------------|
| `recon` | What does this domain expose? DNS records, subdomains from public TLS certificates (crt.sh), WHOIS |
| `mail`  | Can someone send e-mail pretending to be this domain? SPF, DMARC and DKIM analysis with a score |
| `meta`  | What do published documents leak? Authors, usernames, software versions, GPS coordinates |
| `typo`  | Who registered look-alike domains? Typosquatting variants checked against DNS, flagged when they can receive mail |

Everything is **passive**: osintscope only reads public sources (DNS, certificate transparency logs, WHOIS)
and local files. It never scans, probes or logs in to the target.

**No dependencies** — pure Python 3.9+ standard library, including its own small DNS client.

## Install

```bash
git clone https://github.com/disox1337/osintscope.git
cd osintscope
pip install .
```

## Usage

```bash
osintscope recon example.org              # DNS + subdomains + WHOIS
osintscope mail example.org               # e-mail spoofing check
osintscope meta ./downloaded-docs/        # metadata from PDF, DOCX/XLSX/PPTX, ODT, JPEG, PNG
osintscope typo example.org               # look-alike domains that are registered
osintscope all example.org --docs ./docs  # everything, one report

osintscope all example.org -o report.md   # save as Markdown
osintscope mail example.org -f json       # JSON for scripts
```

Useful options: `--resolver 9.9.9.9` (DNS server), `--no-crtsh`, `--no-whois`, `--selector NAME`
(extra DKIM selector), `typo --no-check` (list variants without DNS lookups), `typo --limit 100`.

### Example: e-mail security

```markdown
## E-mail security — example.org

**Score: 55/100 — weak**

- **MX:** `10 mail.example.org`
- **SPF:** `v=spf1 include:_spf.example.net ~all`
- **DMARC:** `v=DMARC1; p=none; pct=50`
- **DKIM selectors found:** selector1

### Findings

- 🔵 **low** — SPF ends with ~all (softfail); -all is stricter once DMARC is enforced.
- 🟠 **high** — DMARC policy is p=none: spoofed mail is only monitored, not blocked.
- 🟡 **medium** — DMARC only applies to 50% of messages (pct=50).
- 🔵 **low** — No rua= address: the owner gets no aggregate reports about abuse.
```

### Example: typosquatting

```markdown
| Domain | Technique | IPs | Mail (MX) |
|--------|-----------|-----|-----------|
| examp1e.org | homoglyph | 203.0.113.7 | ⚠ yes |
```

Techniques: omission, repetition, transposition, keyboard typos, insertion, homoglyphs (`o→0`, `m→rn`…),
vowel swap, hyphenation, TLD swap and keyword combos (`example-login.org`).

### Example: metadata

```markdown
**People / usernames:** `Jean Dupont`, `m.martin`, `admin-rh`
**Software:** `Microsoft® Word 2019`, `Microsoft Office Word 16.0000`
**⚠ GPS coordinates found in:** `docs/photo.jpg`
```

## How it works

- **DNS** — a minimal UDP/TCP client (`osintscope/dns.py`) that keeps the response code, so the tool can
  tell "domain does not exist" from "no record of this type". If the DNS server misbehaves, osintscope stops
  with an error instead of printing a misleading report.
- **Subdomains** — certificate transparency logs via [crt.sh](https://crt.sh), each name resolved to its IPs.
- **WHOIS** — asks `whois.iana.org` which server handles the TLD, then queries it.
- **Metadata** — parsers for the PDF Info dictionary and XMP, OOXML/ODF properties, JPEG EXIF (incl. GPS)
  and PNG text chunks.

## Roadmap

- [ ] HTML report
- [ ] Download a site's public documents automatically for `meta`
- [ ] More DKIM selectors and BIMI / MTA-STS checks
- [ ] Compare two runs (new subdomains, newly registered look-alikes)
- [ ] Export subdomains to feed [scanbrief](https://github.com/disox1337/scanbrief) / Nmap

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Legal and ethics

Use osintscope on organisations you belong to, clients who hired you, or bug-bounty programmes whose rules
allow it. It is designed for organisations, not for tracking individuals.

## License

MIT
