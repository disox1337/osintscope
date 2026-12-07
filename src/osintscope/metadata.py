"""Extract metadata from documents an organisation has published (PDF, Office, JPEG, PNG).

Metadata often leaks internal usernames, software versions and GPS coordinates.
Only local files are read; download them first (e.g. from the target's public website).
"""

from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree as ET

SUPPORTED = {".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".jpg", ".jpeg", ".png"}


@dataclass
class FileMeta:
    path: str
    kind: str
    fields: dict[str, str] = field(default_factory=dict)
    error: str = ""


@dataclass
class MetaResult:
    files: list[FileMeta] = field(default_factory=list)

    def _collect(self, *keys: str) -> list[str]:
        seen: dict[str, None] = {}
        for f in self.files:
            for k in keys:
                v = f.fields.get(k, "").strip()
                if v:
                    seen.setdefault(v, None)
        return list(seen)

    @property
    def people(self) -> list[str]:
        return self._collect("author", "last_modified_by", "artist", "creator")

    @property
    def software(self) -> list[str]:
        return self._collect("producer", "creator_tool", "application", "software", "camera")

    @property
    def gps(self) -> list[FileMeta]:
        return [f for f in self.files if "gps" in f.fields]


# ---------- PDF ----------

def _pdf_string(raw: bytes) -> str:
    raw = raw.strip()
    if raw.startswith(b"<") and raw.endswith(b">"):
        try:
            data = bytes.fromhex(raw[1:-1].decode("ascii"))
        except ValueError:
            return ""
    else:
        body = raw[1:-1] if raw.startswith(b"(") else raw
        body = re.sub(rb"\\([nrtbf()\\])", lambda m: {
            b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"
        }.get(m.group(1), m.group(1)), body)
        body = re.sub(rb"\\([0-7]{1,3})", lambda m: bytes([int(m.group(1), 8) & 0xFF]), body)
        data = body
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    return data.decode("latin-1")


def _pdf_date(v: str) -> str:
    m = re.match(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", v)
    if not m:
        return v
    y, mo, d, h, mi, s = (g or "00" for g in m.groups())
    return f"{y}-{mo}-{d} {h}:{mi}:{s}"


PDF_KEYS = {
    b"Author": "author", b"Creator": "creator_tool", b"Producer": "producer",
    b"CreationDate": "created", b"ModDate": "modified", b"Title": "title",
}
_PDF_VALUE = rb"(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)"


def read_pdf(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, name in PDF_KEYS.items():
        m = re.search(rb"/" + key + rb"\s*" + _PDF_VALUE, data)
        if m:
            val = _pdf_string(m.group(1)).strip()
            if val:
                out[name] = _pdf_date(val) if name in ("created", "modified") else val
    # XMP packet (used by many modern PDFs, uncompressed)
    for tag, name in (("dc:creator", "author"), ("xmp:CreatorTool", "creator_tool"), ("pdf:Producer", "producer")):
        if name in out:
            continue
        m = re.search(rf"<{tag}>(.*?)</{tag}>".encode(), data, re.S)
        if m:
            text = re.sub(rb"<[^>]+>", b" ", m.group(1)).decode("utf-8", "replace")
            text = " ".join(text.split())
            if text:
                out[name] = text
    return out


# ---------- Office (OOXML / ODF) ----------

def read_office(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        if "docProps/core.xml" in names:
            root = ET.fromstring(z.read("docProps/core.xml"))
            for el in root:
                tag = el.tag.split("}")[-1]
                key = {"creator": "author", "lastModifiedBy": "last_modified_by", "created": "created",
                       "modified": "modified", "title": "title"}.get(tag)
                if key and (el.text or "").strip():
                    out[key] = el.text.strip()
        if "docProps/app.xml" in names:
            root = ET.fromstring(z.read("docProps/app.xml"))
            for el in root:
                tag = el.tag.split("}")[-1]
                key = {"Application": "application", "AppVersion": "app_version", "Company": "company"}.get(tag)
                if key and (el.text or "").strip():
                    out[key] = el.text.strip()
        if "meta.xml" in names:  # OpenDocument
            root = ET.fromstring(z.read("meta.xml"))
            for el in root.iter():
                tag = el.tag.split("}")[-1]
                key = {"initial-creator": "author", "creator": "last_modified_by", "generator": "application",
                       "creation-date": "created", "date": "modified", "title": "title"}.get(tag)
                if key and (el.text or "").strip():
                    out.setdefault(key, el.text.strip())
    if "application" in out and "app_version" in out:
        out["application"] += " " + out.pop("app_version")
    return out


# ---------- JPEG EXIF ----------

EXIF_TAGS = {0x010F: "make", 0x0110: "model", 0x0131: "software", 0x0132: "modified",
             0x013B: "artist", 0x8298: "copyright", 0x9003: "created"}


def _ifd(tiff: bytes, off: int, endian: str) -> dict[int, tuple[int, int, int]]:
    """Return {tag: (type, count, value_or_offset)} for one IFD."""
    entries = {}
    if off + 2 > len(tiff):
        return entries
    (n,) = struct.unpack(endian + "H", tiff[off:off + 2])
    for i in range(n):
        p = off + 2 + 12 * i
        if p + 12 > len(tiff):
            break
        tag, typ, count = struct.unpack(endian + "HHI", tiff[p:p + 8])
        entries[tag] = (typ, count, p + 8)
    return entries


def _value(tiff: bytes, endian: str, typ: int, count: int, ptr: int):
    sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1}
    size = sizes.get(typ, 1) * count
    off = ptr if size <= 4 else struct.unpack(endian + "I", tiff[ptr:ptr + 4])[0]
    raw = tiff[off:off + size]
    if typ == 2:
        return raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
    if typ == 3:
        return struct.unpack(endian + "H" * count, raw)
    if typ == 4:
        return struct.unpack(endian + "I" * count, raw)
    if typ == 5:
        nums = struct.unpack(endian + "I" * (2 * count), raw)
        return [nums[i] / nums[i + 1] if nums[i + 1] else 0.0 for i in range(0, len(nums), 2)]
    return raw


def read_exif(data: bytes) -> dict[str, str]:
    if not data.startswith(b"\xff\xd8"):
        return {}
    i = 2
    while i + 4 <= len(data):
        if data[i] != 0xFF:
            break
        marker = data[i + 1]
        (length,) = struct.unpack(">H", data[i + 2:i + 4])
        if marker == 0xE1 and data[i + 4:i + 10] == b"Exif\x00\x00":
            return _parse_tiff(data[i + 10:i + 2 + length])
        if marker == 0xDA:  # start of scan: no more metadata
            break
        i += 2 + length
    return {}


def _parse_tiff(tiff: bytes) -> dict[str, str]:
    endian = "<" if tiff[:2] == b"II" else ">"
    (ifd0,) = struct.unpack(endian + "I", tiff[4:8])
    out: dict[str, str] = {}
    main = _ifd(tiff, ifd0, endian)
    sub = {}
    if 0x8769 in main:
        sub = _ifd(tiff, _value(tiff, endian, *main[0x8769])[0], endian)
    for table in (main, sub):
        for tag, name in EXIF_TAGS.items():
            if tag in table:
                v = _value(tiff, endian, *table[tag])
                if isinstance(v, str) and v:
                    out[name] = v
    if "make" in out or "model" in out:
        out["camera"] = " ".join(x for x in (out.pop("make", ""), out.pop("model", "")) if x)
    if 0x8825 in main:
        gps = _ifd(tiff, _value(tiff, endian, *main[0x8825])[0], endian)
        try:
            lat = _dms(_value(tiff, endian, *gps[2]), _value(tiff, endian, *gps[1]))
            lon = _dms(_value(tiff, endian, *gps[4]), _value(tiff, endian, *gps[3]))
            out["gps"] = f"{lat:.6f}, {lon:.6f}"
        except (KeyError, IndexError, struct.error):
            pass
    return out


def _dms(values, ref) -> float:
    deg = values[0] + values[1] / 60 + values[2] / 3600
    return -deg if str(ref).upper() in ("S", "W") else deg


# ---------- PNG text chunks ----------

def read_png(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return out
    i = 8
    while i + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[i:i + 8])
        body = data[i + 8:i + 8 + length]
        if ctype == b"tEXt" and b"\x00" in body:
            k, _, v = body.partition(b"\x00")
            key = k.decode("latin-1").lower()
            name = {"author": "author", "software": "software", "creation time": "created",
                    "copyright": "copyright", "title": "title"}.get(key)
            if name:
                out[name] = v.decode("latin-1")
        if ctype == b"IEND":
            break
        i += 12 + length
    return out


# ---------- entry points ----------

def analyse_file(path: Path) -> FileMeta:
    ext = path.suffix.lower()
    meta = FileMeta(path=str(path), kind=ext.lstrip("."))
    try:
        if ext == ".pdf":
            meta.fields = read_pdf(path.read_bytes())
        elif ext in (".docx", ".xlsx", ".pptx", ".odt"):
            meta.fields = read_office(path)
        elif ext in (".jpg", ".jpeg"):
            meta.fields = read_exif(path.read_bytes())
        elif ext == ".png":
            meta.fields = read_png(path.read_bytes())
    except (OSError, zipfile.BadZipFile, ET.ParseError, struct.error, ValueError) as exc:
        meta.error = str(exc)
    return meta


def run(paths: list[str]) -> MetaResult:
    result = MetaResult()
    for p in map(Path, paths):
        files = sorted(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else [p]
        for f in files:
            if f.suffix.lower() in SUPPORTED:
                result.files.append(analyse_file(f))
    return result
