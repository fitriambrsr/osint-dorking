"""Pelacak sisa kuota API, tersimpan lokal (JSON) + bisa disesuaikan manual."""
from __future__ import annotations
 
import json
import os
import tempfile
import threading
import time
from datetime import date
from typing import Callable
 
# Nilai awal hanyalah tebakan; kebijakan kuota vendor bisa berubah.
# Pengguna WAJIB menyesuaikan lewat panel kuota sesuai paket akun masing-masing.
DEFAULTS = {
    "brave": {"limit": 1000, "period": "monthly"},
    "google_cse": {"limit": 100, "period": "daily"},
    "serpapi": {"limit": 250, "period": "monthly"},
}
PERIODS = ("daily", "monthly")
 
 
def period_key(period: str, today: date) -> str:
    if period == "daily":
        return today.isoformat()
    if period == "monthly":
        return today.strftime("%Y-%m")
    raise ValueError(f"Periode tidak dikenal: {period}")
 
 
class QuotaTracker:
    def __init__(self, path: str, today_fn: Callable[[], date] = date.today):
        self.path = path
        self._today = today_fn
        self._lock = threading.Lock()
 
    # ---- penyimpanan -------------------------------------------------
    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError):
            return {}
 
    def _save(self, data: dict) -> None:
        """Tulis atomik. Di Windows os.replace bisa ditolak (WinError 5) bila berkas
        sedang dibuka antivirus/editor/sinkronisasi, jadi dicoba ulang lalu
        jatuh ke penulisan langsung."""
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        payload = json.dumps(data, indent=2)
        fd, tmp = tempfile.mkstemp(dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(payload)
            for attempt in range(5):
                try:
                    os.replace(tmp, self.path)
                    return
                except PermissionError:
                    time.sleep(0.1 * (attempt + 1))
            try:
                with open(self.path, "w", encoding="utf-8") as f:
                    f.write(payload)
            except OSError as exc:
                raise OSError(
                    f"Tidak bisa menulis {self.path}. Tutup program lain yang membuka berkas "
                    f"itu (editor, antivirus, sinkronisasi cloud) lalu coba lagi.") from exc
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
 
    def _entry(self, data: dict, engine: str) -> dict:
        if engine not in DEFAULTS:
            raise KeyError(f"Engine tidak dikenal: {engine}")
        e = data.get(engine) or {}
        base = DEFAULTS[engine]
        e.setdefault("limit", base["limit"])
        e.setdefault("period", base["period"])
        e.setdefault("used", 0)
        cur = period_key(e["period"], self._today())
        if e.get("period_key") != cur:  # ganti hari/bulan -> reset otomatis
            e["used"] = 0
            e["period_key"] = cur
        data[engine] = e
        return e
 
    # ---- API publik --------------------------------------------------
    def get(self, engine: str) -> dict:
        with self._lock:
            data = self._load()
            e = dict(self._entry(data, engine))
            e["remaining"] = max(e["limit"] - e["used"], 0)
            return e
 
    def remaining(self, engine: str) -> int:
        return self.get(engine)["remaining"]
 
    def consume(self, engine: str, n: int = 1) -> int:
        with self._lock:
            data = self._load()
            e = self._entry(data, engine)
            e["used"] = e["used"] + n
            try:
                self._save(data)
            except OSError:
                pass  # jangan menggagalkan scan hanya karena pencatatan kuota gagal
            return max(e["limit"] - e["used"], 0)
 
    def set_remaining(self, engine: str, remaining: int) -> None:
        """Penyesuaian manual bila hitungan otomatis meleset."""
        if remaining < 0:
            raise ValueError("Sisa kuota tidak boleh negatif.")
        with self._lock:
            data = self._load()
            e = self._entry(data, engine)
            if remaining > e["limit"]:
                e["limit"] = remaining
            e["used"] = e["limit"] - remaining
            self._save(data)
 
    def set_plan(self, engine: str, limit: int, period: str) -> None:
        if limit < 1 or period not in PERIODS:
            raise ValueError("Limit harus >= 1 dan periode daily/monthly.")
        with self._lock:
            data = self._load()
            e = self._entry(data, engine)
            e["limit"], e["period"] = limit, period
            e["period_key"] = period_key(period, self._today())
            e["used"] = min(e["used"], limit)
            self._save(data)