"""Validasi & normalisasi domain target."""
from __future__ import annotations

import ipaddress
import re

_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".test", ".invalid")


class DomainError(ValueError):
    """Domain tidak valid / tidak diizinkan."""


def normalize_domain(raw: str) -> str:
    """Ubah input pengguna (URL / domain) menjadi domain polos huruf kecil.

    Contoh: ``https://WWW.Contoh.co.id/path?x=1`` -> ``contoh.co.id``.
    Menolak IP, localhost, dan karakter yang bisa menyisipkan operator
    pencarian tambahan (spasi, tanda kutip, tanda kurung).
    """
    if not raw or not raw.strip():
        raise DomainError("Domain tidak boleh kosong.")

    s = raw.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    s = s.split("@")[-1]
    s = s.split(":")[0].rstrip(".")
    if s.startswith("www."):
        s = s[4:]

    try:
        ipaddress.ip_address(s)
    except ValueError:
        pass
    else:
        raise DomainError("Alamat IP tidak didukung; masukkan nama domain.")

    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DomainError("Nama domain mengandung karakter tidak valid.") from exc

    if s == "localhost" or s.endswith(_BLOCKED_SUFFIXES):
        raise DomainError("Domain lokal/internal tidak dapat diperiksa.")
    if not _DOMAIN_RE.match(s):
        raise DomainError("Format domain tidak valid. Contoh: contoh.co.id")
    return s


def host_in_domain(url: str, domain: str) -> bool:
    """True bila host URL sama dengan domain atau subdomain-nya."""
    m = re.match(r"^[a-z][a-z0-9+.\-]*://([^/:?#]+)", url.strip().lower())
    if not m:
        return False
    host = m.group(1).rstrip(".")
    return host == domain or host.endswith("." + domain)
