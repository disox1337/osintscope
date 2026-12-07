"""osintscope command line: recon, mail, meta, typo and all."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, mailsec, metadata, recon, report, typo
from .dns import Resolver, ensure_exists

BANNER = (
    "> Passive OSINT only. Use osintscope on domains and documents you own or are authorised to assess.\n"
)


def _domain(value: str) -> str:
    value = value.strip().lower()
    for prefix in ("https://", "http://"):
        if value.startswith(prefix):
            value = value[len(prefix):]
    value = value.split("/")[0].split(":")[0].rstrip(".")
    if "." not in value:
        raise argparse.ArgumentTypeError(f"not a domain: {value!r}")
    return value


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="osintscope",
        description="Passive OSINT for organisations: domain recon, e-mail security, "
                    "document metadata and typosquatting.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-f", "--format", choices=["md", "json"], default="md")
    common.add_argument("-o", "--output", help="write the report to a file")
    common.add_argument("--resolver", help="DNS server to use (default: system resolver)")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("recon", parents=[common], help="DNS records, subdomains (crt.sh) and WHOIS")
    p.add_argument("domain", type=_domain)
    p.add_argument("--no-crtsh", action="store_true", help="skip certificate-transparency lookup")
    p.add_argument("--no-whois", action="store_true")
    p.add_argument("--max-subdomains", type=int, default=300)

    p = sub.add_parser("mail", parents=[common], help="SPF / DMARC / DKIM: can the domain be spoofed?")
    p.add_argument("domain", type=_domain)
    p.add_argument("--selector", action="append", help="extra DKIM selector to test (repeatable)")

    p = sub.add_parser("meta", parents=[common], help="metadata from PDF, Office and image files")
    p.add_argument("paths", nargs="+", help="files or folders")

    p = sub.add_parser("typo", parents=[common], help="look-alike domains (typosquatting)")
    p.add_argument("domain", type=_domain)
    p.add_argument("--no-check", action="store_true", help="only list variants, no DNS lookups")
    p.add_argument("--limit", type=int, default=0, help="check at most N variants")

    p = sub.add_parser("all", parents=[common], help="run every module on a domain")
    p.add_argument("domain", type=_domain)
    p.add_argument("--docs", nargs="*", default=[], help="files/folders for the metadata module")
    p.add_argument("--no-crtsh", action="store_true")
    p.add_argument("--no-whois", action="store_true")
    return ap


def main(argv: list[str] | None = None, resolver=None) -> int:
    args = build_parser().parse_args(argv)
    resolver = resolver or Resolver(getattr(args, "resolver", None))
    sections: list[str] = []
    data: dict = {}

    try:
        if args.command in ("recon", "mail", "all"):
            ensure_exists(args.domain, resolver)
        if args.command in ("recon", "all"):
            r = recon.run(args.domain, resolver, use_crtsh=not args.no_crtsh, use_whois=not args.no_whois,
                          max_subdomains=getattr(args, "max_subdomains", 300))
            sections.append(report.recon_md(r))
            data["recon"] = r
        if args.command in ("mail", "all"):
            m = mailsec.run(args.domain, resolver,
                            selectors=(mailsec.COMMON_DKIM_SELECTORS + (getattr(args, "selector", None) or [])))
            sections.append(report.mail_md(m))
            data["mail"] = m
        if args.command == "meta" or (args.command == "all" and args.docs):
            paths = args.paths if args.command == "meta" else args.docs
            missing = [p for p in paths if not Path(p).exists()]
            if missing:
                print(f"osintscope: error: not found: {', '.join(missing)}", file=sys.stderr)
                return 2
            mr = metadata.run(paths)
            sections.append(report.meta_md(mr))
            data["metadata"] = mr
        if args.command in ("typo", "all"):
            cands = typo.generate(args.domain)
            limit = getattr(args, "limit", 0)
            if limit:
                cands = cands[:limit]
            do_check = not getattr(args, "no_check", False)
            if do_check:
                cands = typo.check(cands, resolver)
            sections.append(report.typo_md(args.domain, cands, do_check))
            data["typosquatting"] = cands
    except ValueError as exc:
        print(f"osintscope: error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        text = report.to_json(data) + "\n"
    else:
        target = getattr(args, "domain", None) or "documents"
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        text = f"# osintscope report — {target}\n\n_{stamp} · osintscope {__version__}_\n\n{BANNER}\n"
        text += "\n".join(sections)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
