"""Adapter API mesin pencari RESMI. Tidak ada scraping langsung."""
from __future__ import annotations
 
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
 
import requests
 
TIMEOUT = 20
_TAG_RE = re.compile(r"<[^>]+>")
 
 
@dataclass
class SearchHit:
    title: str
    url: str
    snippet: str
 
 
class EngineError(Exception):
    """Kesalahan umum saat memanggil API."""
 
 
class RateLimited(EngineError):
    """HTTP 429 / kuota vendor habis."""
 
 
class SearchEngine(ABC):
    key: str = ""
    label: str = ""
    uses_quota: bool = True
 
    @abstractmethod
    def search(self, query: str, count: int = 10) -> list[SearchHit]: ...
 
    @staticmethod
    def _clean(text: str | None) -> str:
        return _TAG_RE.sub("", text or "").strip()
 
    @staticmethod
    def _check(resp: requests.Response, who: str) -> dict:
        if resp.status_code == 429:
            raise RateLimited(f"{who}: batas permintaan/kuota tercapai (429).")
        if resp.status_code in (401, 403):
            raise EngineError(f"{who}: API key ditolak atau tidak punya izin ({resp.status_code}).")
        if resp.status_code >= 400:
            raise EngineError(f"{who}: error HTTP {resp.status_code}.")
        try:
            return resp.json()
        except ValueError as exc:
            raise EngineError(f"{who}: respons bukan JSON valid.") from exc
 
 
class BraveEngine(SearchEngine):
    key, label = "brave", "Brave Search API"
    URL = "https://api.search.brave.com/res/v1/web/search"
 
    def __init__(self, api_key: str):
        if not api_key:
            raise EngineError("BRAVE_API_KEY belum diisi.")
        self.api_key = api_key
 
    def search(self, query: str, count: int = 10) -> list[SearchHit]:
        try:
            r = requests.get(
                self.URL,
                headers={"X-Subscription-Token": self.api_key, "Accept": "application/json"},
                params={"q": query, "count": min(count, 20), "text_decorations": "false"},
                timeout=TIMEOUT,
            )
        except requests.RequestException as exc:
            raise EngineError(f"Brave: gagal terhubung ({exc.__class__.__name__}).") from exc
        data = self._check(r, "Brave")
        items = (data.get("web") or {}).get("results") or []
        return [SearchHit(self._clean(i.get("title")), i.get("url", ""), self._clean(i.get("description")))
                for i in items if i.get("url")]
 
 
class GoogleCSEEngine(SearchEngine):
    """Google Programmable Search (Custom Search JSON API).
 
    CATATAN: ditutup untuk pelanggan baru sejak 20 Jan 2026 dan dihentikan
    1 Jan 2027. Hanya berguna bagi akun yang sudah punya akses.
    """
    key, label = "google_cse", "Google Custom Search (legacy)"
    URL = "https://www.googleapis.com/customsearch/v1"
 
    def __init__(self, api_key: str, cx: str):
        if not api_key or not cx:
            raise EngineError("GOOGLE_API_KEY dan GOOGLE_CSE_ID wajib diisi.")
        self.api_key, self.cx = api_key, cx
 
    def search(self, query: str, count: int = 10) -> list[SearchHit]:
        try:
            r = requests.get(self.URL, params={"key": self.api_key, "cx": self.cx, "q": query,
                                               "num": min(count, 10)}, timeout=TIMEOUT)
        except requests.RequestException as exc:
            raise EngineError(f"Google CSE: gagal terhubung ({exc.__class__.__name__}).") from exc
        data = self._check(r, "Google CSE")
        return [SearchHit(self._clean(i.get("title")), i.get("link", ""), self._clean(i.get("snippet")))
                for i in data.get("items", []) if i.get("link")]
 
 
class SerpApiEngine(SearchEngine):
    """SerpApi (engine=google): hasil dari indeks Google lewat penyedia resmi berbayar/free-tier."""
    key, label = "serpapi", "SerpApi (Google)"
    URL = "https://serpapi.com/search.json"
 
    def __init__(self, api_key: str):
        if not api_key:
            raise EngineError("SERPAPI_KEY belum diisi.")
        self.api_key = api_key
 
    def search(self, query: str, count: int = 10) -> list[SearchHit]:
        try:
            r = requests.get(self.URL, params={"engine": "google", "q": query, "num": min(count, 10),
                                               "api_key": self.api_key}, timeout=TIMEOUT)
        except requests.RequestException as exc:
            raise EngineError(f"SerpApi: gagal terhubung ({exc.__class__.__name__}).") from exc
        data = self._check(r, "SerpApi")
        if data.get("error") and "hasn't returned any results" not in str(data["error"]):
            raise EngineError(f"SerpApi: {data['error']}")
        return [SearchHit(self._clean(i.get("title")), i.get("link", ""), self._clean(i.get("snippet")))
                for i in data.get("organic_results", []) if i.get("link")]
 
 
class MockEngine(SearchEngine):
    """Data contoh untuk demo/uji tanpa API key. Tidak memakai kuota, tidak ada jaringan."""
    key, label, uses_quota = "mock", "Mode Demo (data contoh)", False
 
    _FIXTURES = {
        "env-file": [("Index of /app", "https://{d}/app/.env", "DB_HOST=localhost DB_PASSWORD=rahasia123 APP_KEY=base64:abc")],
        "dir-listing": [("Index of /uploads", "https://{d}/uploads/", "Parent Directory foto-kegiatan-2025.zip")],
        "data-nik": [("Daftar Peserta", "https://{d}/files/daftar-peserta.pdf", "Nama: Budi Alamat: Jl. Mawar NIK 3171234567890001")],
        "data-kk": [("Data Warga", "https://{d}/files/daftar-peserta.pdf", "Kartu Keluarga Kepala Keluarga: Budi No 3171234567890002")],
        "log-files": [("error.log", "https://{d}/storage/logs/error.log", "[2026-10-01] ERROR token=abcd1234efgh")],
        "sql-error": [("Berita", "https://berita.{d}/read.php?id=5", "You have an error in your SQL syntax near")],
        "admin-login": [("Admin Login", "https://{d}/admin/login", "Masuk ke panel admin")],
    }
 
    def search(self, query: str, count: int = 10) -> list[SearchHit]:
        m = re.match(r"site:(\S+)", query)
        domain = m.group(1) if m else "contoh.id"
        from .dorks import DORKS  # impor lokal agar tidak sirkular
        for dork in DORKS:
            if dork.build(domain) == query and dork.id in self._FIXTURES:
                return [SearchHit(t, u.format(d=domain), s) for t, u, s in self._FIXTURES[dork.id]]
        return []
 
 
def build_engine(key: str, creds: dict[str, str]) -> SearchEngine:
    if key == "brave":
        return BraveEngine(creds.get("BRAVE_API_KEY", ""))
    if key == "google_cse":
        return GoogleCSEEngine(creds.get("GOOGLE_API_KEY", ""), creds.get("GOOGLE_CSE_ID", ""))
    if key == "serpapi":
        return SerpApiEngine(creds.get("SERPAPI_KEY", ""))
    if key == "mock":
        return MockEngine()
    raise EngineError(f"Engine tidak dikenal: {key}")
 
 
MODES =  {"basic": ["brave"], "deep": ["serpapi", "google_cse"]}
ENGINE_LABELS = {"brave": BraveEngine.label, "google_cse": GoogleCSEEngine.label,
                 "serpapi": SerpApiEngine.label, "mock": MockEngine.label}