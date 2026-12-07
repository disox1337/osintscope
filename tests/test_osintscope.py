import json
import struct
import zipfile

import pytest

from osintscope import mailsec, metadata, recon, typo
from osintscope.cli import main
from osintscope.dns import NOERROR, NXDOMAIN, DNSResult, build_query, parse_response


class FakeResolver:
    """In-memory resolver: {(name, type): [answers]}; unknown names -> NXDOMAIN."""

    def __init__(self, zone):
        self.zone = {(k[0].lower(), k[1]): v for k, v in zone.items()}
        self.names = {k[0] for k in self.zone}

    def query(self, name, rtype):
        name = name.lower()
        if name not in self.names:
            return DNSResult(NXDOMAIN)
        return DNSResult(NOERROR, list(self.zone.get((name, rtype), [])))


ZONE = {
    ("example.org", "A"): ["93.184.215.14"],
    ("example.org", "NS"): ["a.iana-servers.net"],
    ("example.org", "MX"): ["10 mail.example.org"],
    ("example.org", "TXT"): ["v=spf1 include:_spf.example.net ~all", "google-site-verification=abc"],
    ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=none; pct=50"],
    ("selector1._domainkey.example.org", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
    ("www.example.org", "A"): ["93.184.215.14"],
    ("dev.example.org", "TXT"): [],
    ("examp1e.org", "NS"): ["ns1.parking.test"],
    ("examp1e.org", "A"): ["203.0.113.7"],
    ("examp1e.org", "MX"): ["0 mx.parking.test"],
}


# ---------- DNS wire format ----------

def test_dns_roundtrip():
    q = build_query("example.org", "MX", qid=0x1234)
    # answer: name pointer to question (0xC00C), type MX, class IN, ttl, rdata = pref + "mail" + pointer
    rdata = struct.pack(">H", 10) + b"\x04mail\xc0\x0c"
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 15, 1, 300, len(rdata)) + rdata
    resp = q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + answer
    res = parse_response(resp, "MX")
    assert res.rcode == NOERROR
    assert res.answers == ["10 mail.example.org"]


def test_dns_txt_and_nxdomain():
    q = build_query("example.org", "TXT", qid=1)
    rdata = b"\x05hello\x06 world"
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(rdata)) + rdata
    resp = q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + answer
    assert parse_response(resp, "TXT").answers == ["hello world"]
    nx = q[:2] + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0) + q[12:]
    assert not parse_response(nx, "A").exists


# ---------- recon ----------

def test_crtsh_parsing():
    payload = json.dumps([
        {"name_value": "www.example.org\n*.example.org"},
        {"name_value": "dev.example.org"},
        {"name_value": "evil.com"},
    ]).encode()
    assert recon.crtsh_subdomains("example.org", fetch=lambda url: payload) == [
        "dev.example.org", "example.org", "www.example.org"]


def test_recon_run_offline():
    payload = json.dumps([{"name_value": "www.example.org"}, {"name_value": "dev.example.org"}]).encode()
    r = recon.run("example.org", FakeResolver(ZONE), use_whois=False, fetch=lambda url: payload)
    assert r.records["MX"] == ["10 mail.example.org"]
    assert r.subdomains == {"dev.example.org": [], "www.example.org": ["93.184.215.14"]}


def test_whois_parse():
    text = "Domain Name: EXAMPLE.ORG\nRegistrar: Some Registrar\nCreation Date: 1995-08-31\n" \
           "Name Server: A.IANA-SERVERS.NET\nName Server: B.IANA-SERVERS.NET\n% comment: x\n"
    out = recon.parse_whois(text)
    assert out["registrar"] == ["Some Registrar"]
    assert out["name servers"] == ["A.IANA-SERVERS.NET", "B.IANA-SERVERS.NET"]

    calls = []

    def fake(query, server):
        calls.append(server)
        return "refer: whois.pir.org\n" if server == "whois.iana.org" else text

    assert recon.whois("example.org", raw_lookup=fake)["created"] == ["1995-08-31"]
    assert calls == ["whois.iana.org", "whois.pir.org"]


# ---------- mail security ----------

def test_mail_weak_domain():
    m = mailsec.run("example.org", FakeResolver(ZONE))
    assert m.spf.startswith("v=spf1")
    assert m.dmarc_tags["p"] == "none"
    assert m.dkim_selectors == ["selector1"]
    assert m.verdict == "weak"
    assert 0 < m.score < 100
    assert any("pct=50" in f.message for f in m.findings)


@pytest.mark.parametrize("spf,expected", [
    (["v=spf1 +all"], "critical"),
    (["v=spf1 ?all"], "high"),
    (["v=spf1 -all"], None),
    ([], "critical"),
    (["v=spf1 -all", "v=spf1 ~all"], "high"),
])
def test_spf_rules(spf, expected):
    _, findings = mailsec.analyse_spf(spf)
    assert (findings[0].severity if findings else None) == expected


def test_dmarc_reject_is_clean():
    _, tags, findings = mailsec.analyse_dmarc(["v=DMARC1; p=reject; rua=mailto:d@example.org"])
    assert tags["p"] == "reject" and findings == []


# ---------- typosquatting ----------

def test_typo_generation():
    names = {c.domain: c.technique for c in typo.generate("example.org")}
    assert names["exmple.org"] == "omission"
    assert names["examp1e.org"] == "homoglyph"
    assert names["example.com"] == "tld-swap"
    assert names["exapmle.org"] == "transposition"
    assert "example.org" not in names
    assert all(not d.startswith("-") for d in names)


def test_typo_multipart_suffix():
    assert typo.split_domain("shop.bbc.co.uk") == ("shop.bbc", "co.uk")
    assert all(c.domain.startswith("shop.") for c in typo.generate("shop.bbc.co.uk"))


def test_typo_check():
    cands = typo.check(typo.generate("example.org"), FakeResolver(ZONE), workers=4)
    reg = [c for c in cands if c.registered]
    assert [c.domain for c in reg] == ["examp1e.org"]
    assert reg[0].mx == ["0 mx.parking.test"]


# ---------- metadata ----------

def _jpeg_with_exif() -> bytes:
    le = "<"
    entries, extra = [], b""
    base = 8 + 2 + 12 * 3 + 4  # IFD0 with 3 entries
    artist = b"jdupont\x00"
    gps_ifd_off = base + len(artist)
    entries.append(struct.pack(le + "HHII", 0x013B, 2, len(artist), base))
    entries.append(struct.pack(le + "HHII", 0x0131, 2, 4, int.from_bytes(b"GIM\x00", "little")))
    entries.append(struct.pack(le + "HHII", 0x8825, 4, 1, gps_ifd_off))
    ifd0 = struct.pack(le + "H", 3) + b"".join(entries) + b"\x00\x00\x00\x00"
    # GPS IFD: 4 entries, rationals stored after it
    gps_data_off = gps_ifd_off + 2 + 12 * 4 + 4
    lat = struct.pack(le + "6I", 48, 1, 53, 1, 0, 1)
    lon = struct.pack(le + "6I", 2, 1, 21, 1, 0, 1)
    gps_entries = [
        struct.pack(le + "HHI4s", 1, 2, 2, b"N\x00\x00\x00"),
        struct.pack(le + "HHII", 2, 5, 3, gps_data_off),
        struct.pack(le + "HHI4s", 3, 2, 2, b"E\x00\x00\x00"),
        struct.pack(le + "HHII", 4, 5, 3, gps_data_off + 24),
    ]
    gps = struct.pack(le + "H", 4) + b"".join(gps_entries) + b"\x00\x00\x00\x00"
    tiff = b"II*\x00" + struct.pack(le + "I", 8) + ifd0 + artist + gps + lat + lon + extra
    app1 = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xda\x00\x02\xff\xd9"


def test_metadata_all_formats(tmp_path):
    (tmp_path / "report.pdf").write_bytes(
        b"%PDF-1.4\n1 0 obj << /Author (Jean Dupont) /Producer (Microsoft\\256 Word 2019) "
        b"/CreationDate (D:20240115093000+01'00') >> endobj\n%%EOF")
    with zipfile.ZipFile(tmp_path / "memo.docx", "w") as z:
        z.writestr("docProps/core.xml",
                   '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/'
                   'core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>m.martin'
                   '</dc:creator><cp:lastModifiedBy>admin-rh</cp:lastModifiedBy></cp:coreProperties>')
        z.writestr("docProps/app.xml",
                   '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                   '<Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion>'
                   '<Company>ACME SAS</Company></Properties>')
    (tmp_path / "photo.jpg").write_bytes(_jpeg_with_exif())
    png = b"\x89PNG\r\n\x1a\n"
    body = b"Software\x00Inkscape 1.3"
    png += struct.pack(">I", len(body)) + b"tEXt" + body + b"\x00\x00\x00\x00"
    png += struct.pack(">I", 0) + b"IEND" + b"\x00\x00\x00\x00"
    (tmp_path / "logo.png").write_bytes(png)
    (tmp_path / "notes.txt").write_text("ignored")

    r = metadata.run([str(tmp_path)])
    by_kind = {f.kind: f.fields for f in r.files}
    assert set(by_kind) == {"pdf", "docx", "jpg", "png"}
    assert by_kind["pdf"]["author"] == "Jean Dupont"
    assert by_kind["pdf"]["producer"] == "Microsoft® Word 2019"
    assert by_kind["pdf"]["created"] == "2024-01-15 09:30:00"
    assert by_kind["docx"]["company"] == "ACME SAS"
    assert by_kind["docx"]["application"] == "Microsoft Office Word 16.0000"
    assert by_kind["jpg"]["artist"] == "jdupont"
    assert by_kind["jpg"]["gps"] == "48.883333, 2.350000"
    assert by_kind["png"]["software"] == "Inkscape 1.3"
    assert {"Jean Dupont", "m.martin", "admin-rh", "jdupont"} <= set(r.people)
    assert len(r.gps) == 1


# ---------- CLI ----------

def test_cli_mail_and_typo(capsys):
    assert main(["mail", "https://example.org/page"], resolver=FakeResolver(ZONE)) == 0
    out = capsys.readouterr().out
    assert "E-mail security — example.org" in out and "p=none" in out

    assert main(["typo", "example.org", "-f", "json"], resolver=FakeResolver(ZONE)) == 0
    data = json.loads(capsys.readouterr().out)
    assert [c["domain"] for c in data["typosquatting"] if c["registered"]] == ["examp1e.org"]


def test_cli_all_offline(capsys, tmp_path):
    out = tmp_path / "r.md"
    code = main(["all", "example.org", "--no-crtsh", "--no-whois", "-o", str(out)], resolver=FakeResolver(ZONE))
    assert code == 0
    text = out.read_text()
    for section in ("Domain recon", "E-mail security", "Typosquatting"):
        assert section in text


def test_cli_errors(capsys):
    assert main(["mail", "nope.example"], resolver=FakeResolver(ZONE)) == 2
    assert "does not exist" in capsys.readouterr().err
    assert main(["meta", "/does/not/exist"], resolver=FakeResolver({})) == 2
    with pytest.raises(SystemExit):
        main(["mail", "localhost"])
