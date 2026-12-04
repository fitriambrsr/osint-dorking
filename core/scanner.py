"""Orkestrasi pemindaian: jalankan dork -> saring -> petakan OWASP -> hitung kuota."""
from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Callable

from .dorks import SEVERITY_ORDER, Dork, SEVERITY_LABEL
from .engines import EngineError, RateLimited, SearchEngine
from .quota import QuotaTracker
from .validators import host_in_domain

_NIK_RE = re.compile(r"\b(\d{4})\d{8}(\d{4})\b")
_SECRET_RE = re.compile(
    r"(?i)(?<![a-z0-9])(password|passwd|pwd|secret|token|api[_-]?key|app[_-]?key)(\s*[=:]\s*)(\S+)")


def mask_sensitive(text: str) -> str:
    """Samarkan NIK 16 digit dan nilai kredensial pada cuplikan hasil.

    Sistem hanya perlu membuktikan bahwa data TERINDEKS, bukan menyimpan data
    pribadi/rahasianya.
    """
    text = _NIK_RE.sub(lambda m: f"{m.group(1)}********{m.group(2)}", text or "")
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}****", text)


@dataclass
class Finding:
    dork_id: str
    judul: str
    title: str
    url: str
    snippet: str
    severity: str
    owasp: str
    owasp_name: str
    saran: str
    query: str
    penjelasan: str = ""

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABEL[self.severity]


@dataclass
class ScanResult:
    domain: str
    mode: str
    engine: str
    started_at: str
    dorks_total: int = 0
    dorks_run: int = 0
    queries_used: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    stopped_reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResult":
        d = dict(d)
        d["findings"] = [Finding(**f) for f in d.get("findings", [])]
        return cls(**d)

    def counts(self) -> dict[str, int]:
        c = {"high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def by_url(self) -> list[dict]:
        """Kelompokkan temuan per link: satu link bisa punya beberapa kerentanan."""
        groups: dict[str, list[Finding]] = {}
        for f in self.findings:
            groups.setdefault(f.url, []).append(f)
        out = []
        for url, items in groups.items():
            worst = min(items, key=lambda x: SEVERITY_ORDER[x.severity]).severity
            out.append({"url": url, "severity": worst, "items": items})
        out.sort(key=lambda g: (SEVERITY_ORDER[g["severity"]], -len(g["items"]), g["url"]))
        return out

    def by_owasp(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f"{f.owasp} {f.owasp_name}"] = out.get(f"{f.owasp} {f.owasp_name}", 0) + 1
        return dict(sorted(out.items()))


def run_scan(
    domain: str,
    dorks: list[Dork],
    engine: SearchEngine,
    quota: QuotaTracker,
    mode: str,
    *,
    max_results: int = 10,
    delay: float = 1.1,
    progress_cb: Callable[[int, int, Dork], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> ScanResult:
    res = ScanResult(domain=domain, mode=mode, engine=engine.key,
                     started_at=datetime.now().isoformat(timespec="seconds"),
                     dorks_total=len(dorks))
    seen: set[tuple[str, str]] = set()

    for i, dork in enumerate(dorks, start=1):
        if should_stop and should_stop():
            res.stopped_reason = "Dihentikan pengguna."
            break
        if engine.uses_quota and quota.remaining(engine.key) < 1:
            res.stopped_reason = "Kuota API habis; pemindaian dihentikan."
            break
        if progress_cb:
            progress_cb(i, len(dorks), dork)

        query = dork.build(domain)
        try:
            hits = engine.search(query, count=max_results)
        except RateLimited as exc:
            res.errors.append({"dork_id": dork.id, "pesan": str(exc)})
            res.stopped_reason = "Batas permintaan API tercapai; pemindaian dihentikan."
            break
        except EngineError as exc:
            res.errors.append({"dork_id": dork.id, "pesan": str(exc)})
            res.dorks_run += 1
            if i < len(dorks):
                sleep(delay)
            continue

        res.dorks_run += 1
        res.queries_used += 1
        if engine.uses_quota:
            quota.consume(engine.key, 1)

        for h in hits:
            if not host_in_domain(h.url, domain):   # buang hasil di luar domain target
                continue
            sig = (dork.id, h.url)
            if sig in seen:
                continue
            seen.add(sig)
            res.findings.append(Finding(
                dork_id=dork.id, judul=dork.judul, title=mask_sensitive(h.title),
                url=h.url, snippet=mask_sensitive(h.snippet)[:300], severity=dork.severity,
                owasp=dork.owasp, owasp_name=dork.owasp_name, saran=dork.saran, query=query,
                penjelasan=dork.penjelasan))

        if i < len(dorks):
            sleep(delay)

    res.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.owasp, f.url))
    return res
