import os
import tempfile
import unittest
from datetime import date
from unittest import mock

from core import dorks as dk
from core.engines import (BraveEngine, EngineError, GoogleCSEEngine, MockEngine,
                          RateLimited, SearchHit, SerpApiEngine, build_engine)
from core.quota import QuotaTracker
from core.scanner import mask_sensitive, run_scan
from core.storage import delete_scan, get_scan, list_scans, save_scan
from core.validators import DomainError, host_in_domain, normalize_domain


class FakeResp:
    def __init__(self, status=200, payload=None):
        self.status_code, self._p = status, payload or {}

    def json(self):
        return self._p


class FakeEngine:
    key, uses_quota = "brave", True

    def __init__(self, script):
        self.script, self.calls = script, []

    def search(self, query, count=10):
        self.calls.append(query)
        r = self.script.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


class ValidatorTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_domain("https://WWW.Contoh.co.id/a?b=1"), "contoh.co.id")
        self.assertEqual(normalize_domain("  contoh.id:8080 "), "contoh.id")

    def test_rejects(self):
        for bad in ["", "localhost", "127.0.0.1", "intranet.local", "a b.com",
                    'x.com" OR "y', "tanpa-titik", "foo.com) inurl:admin"]:
            with self.assertRaises(DomainError, msg=bad):
                normalize_domain(bad)

    def test_host_in_domain(self):
        self.assertTrue(host_in_domain("https://a.contoh.id/x", "contoh.id"))
        self.assertTrue(host_in_domain("https://contoh.id", "contoh.id"))
        self.assertFalse(host_in_domain("https://evilcontoh.id/x", "contoh.id"))
        self.assertFalse(host_in_domain("https://contoh.id.evil.com", "contoh.id"))


class CatalogTests(unittest.TestCase):
    def test_integrity(self):
        ids = [d.id for d in dk.DORKS]
        self.assertEqual(len(ids), len(set(ids)))
        for d in dk.DORKS:
            self.assertIn(d.owasp, dk.OWASP)
            self.assertIn(d.severity, dk.SEVERITY_LABEL)
            self.assertIn("{d}", d.query)
            self.assertTrue(d.penjelasan and d.saran)
            self.assertTrue(d.build("contoh.id").startswith("site:contoh.id"))

    def test_get_dorks(self):
        self.assertEqual(len(dk.get_dorks()), len(dk.DORKS))
        self.assertEqual([d.id for d in dk.get_dorks(["env-file"])], ["env-file"])
        with self.assertRaises(KeyError):
            dk.get_dorks(["nope"])


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "q.json")
        self.today = date(2026, 11, 3)
        self.q = QuotaTracker(self.path, lambda: self.today)

    def tearDown(self):
        self.tmp.cleanup()

    def test_consume_and_persist(self):
        self.assertEqual(self.q.remaining("google_cse"), 100)
        self.q.consume("google_cse", 3)
        self.assertEqual(QuotaTracker(self.path, lambda: self.today).remaining("google_cse"), 97)

    def test_daily_rollover(self):
        self.q.consume("google_cse", 10)
        self.today = date(2026, 11, 4)
        self.assertEqual(self.q.remaining("google_cse"), 100)

    def test_monthly_rollover(self):
        self.q.consume("brave", 5)
        self.today = date(2026, 11, 30)
        self.assertEqual(self.q.remaining("brave"), 995)
        self.today = date(2026, 12, 1)
        self.assertEqual(self.q.remaining("brave"), 1000)

    def test_manual_adjust(self):
        self.q.set_remaining("brave", 40)
        self.assertEqual(self.q.remaining("brave"), 40)
        self.q.set_remaining("brave", 5000)  # melebihi limit -> limit ikut naik
        self.assertEqual(self.q.get("brave")["limit"], 5000)
        with self.assertRaises(ValueError):
            self.q.set_remaining("brave", -1)

    def test_set_plan(self):
        self.q.set_plan("serpapi", 100, "daily")
        e = self.q.get("serpapi")
        self.assertEqual((e["limit"], e["period"], e["remaining"]), (100, "daily", 100))

    def test_never_negative(self):
        self.q.consume("google_cse", 500)
        self.assertEqual(self.q.remaining("google_cse"), 0)


class MaskTests(unittest.TestCase):
    def test_nik_and_secret(self):
        self.assertEqual(mask_sensitive("NIK 3171234567890001 ok"), "NIK 3171********0001 ok")
        self.assertEqual(mask_sensitive("DB_PASSWORD=rahasia123"), "DB_PASSWORD=****")
        self.assertIn("token: ****", mask_sensitive("token: abcd1234"))
        self.assertEqual(mask_sensitive(""), "")


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.q = QuotaTracker(os.path.join(self.tmp.name, "q.json"), lambda: date(2026, 11, 3))
        self.dorks = dk.get_dorks(["env-file", "dir-listing", "log-files"])
        self.sleep = lambda s: None

    def tearDown(self):
        self.tmp.cleanup()

    def test_filter_dedupe_mask_and_quota(self):
        eng = FakeEngine([
            [SearchHit("x", "https://contoh.id/.env", "DB_PASSWORD=abc"),
             SearchHit("x", "https://contoh.id/.env", "dup"),
             SearchHit("x", "https://evil.com/?r=contoh.id", "luar domain")],
            [],
            [SearchHit("log", "https://app.contoh.id/a.log", "NIK 3171234567890001")],
        ])
        r = run_scan("contoh.id", self.dorks, eng, self.q, "basic", sleep=self.sleep)
        self.assertEqual(len(r.findings), 2)
        self.assertEqual(r.queries_used, 3)
        self.assertEqual(self.q.remaining("brave"), 997)
        self.assertEqual(r.findings[0].severity, "high")           # urut: tinggi dulu
        self.assertEqual(r.findings[0].snippet, "DB_PASSWORD=****")
        self.assertIn("3171********0001", r.findings[1].snippet)
        self.assertEqual(r.counts(), {"high": 1, "medium": 1, "low": 0})

    def test_stops_when_quota_empty(self):
        self.q.set_remaining("brave", 1)
        eng = FakeEngine([[], [], []])
        r = run_scan("contoh.id", self.dorks, eng, self.q, "basic", sleep=self.sleep)
        self.assertEqual(len(eng.calls), 1)
        self.assertIn("Kuota", r.stopped_reason)

    def test_error_continues_but_ratelimit_stops(self):
        eng = FakeEngine([EngineError("boom"), RateLimited("429"), []])
        r = run_scan("contoh.id", self.dorks, eng, self.q, "basic", sleep=self.sleep)
        self.assertEqual(len(r.errors), 2)
        self.assertEqual(len(eng.calls), 2)
        self.assertTrue(r.stopped_reason)
        self.assertEqual(self.q.remaining("brave"), 1000)  # gagal tidak memotong kuota

    def test_stop_callback_and_progress(self):
        eng = FakeEngine([[], [], []])
        seen = []
        r = run_scan("contoh.id", self.dorks, eng, self.q, "basic", sleep=self.sleep,
                     progress_cb=lambda i, n, d: seen.append((i, n, d.id)),
                     should_stop=lambda: len(seen) >= 2)
        self.assertEqual(len(eng.calls), 2)
        self.assertEqual(r.stopped_reason, "Dihentikan pengguna.")

    def test_mock_engine_end_to_end_full_scan(self):
        r = run_scan("contoh.id", dk.get_dorks(), MockEngine(), self.q, "demo", sleep=self.sleep)
        self.assertGreaterEqual(len(r.findings), 5)
        self.assertEqual(r.queries_used, len(dk.DORKS))
        self.assertTrue(all(f.url.split("/")[2].endswith("contoh.id") for f in r.findings))
        self.assertNotIn("rahasia123", " ".join(f.snippet for f in r.findings))
        self.assertIn("A02 Security Misconfiguration", r.by_owasp())


class GroupingTests(unittest.TestCase):
    def test_by_url_groups_multiple_vulns_and_personal_dorks(self):
        ids = {d.id for d in dk.DORKS}
        self.assertTrue({"data-nik", "data-ktp", "data-kk"} <= ids)
        self.assertFalse({"doc-rahasia", "doc-nik", "xlsx-nik"} & ids)
        with tempfile.TemporaryDirectory() as t:
            q = QuotaTracker(os.path.join(t, "q.json"), lambda: date(2026, 11, 3))
            r = run_scan("contoh.id", dk.get_dorks(), MockEngine(), q, "demo", sleep=lambda s: None)
        groups = r.by_url()
        multi = [g for g in groups if len(g["items"]) > 1]
        self.assertTrue(multi)                       # satu link, >1 kerentanan
        self.assertTrue(all(f.penjelasan for g in groups for f in g["items"]))
        self.assertEqual(groups[0]["severity"], "high")
        self.assertEqual(len({g["url"] for g in groups}), len(groups))

    def test_old_history_without_penjelasan_loads(self):
        from core.scanner import ScanResult
        d = {"domain": "a.id", "mode": "basic", "engine": "brave", "started_at": "x",
             "findings": [{"dork_id": "i", "judul": "j", "title": "t", "url": "https://a.id/x", "snippet": "",
                           "severity": "low", "owasp": "A02", "owasp_name": "n", "saran": "s", "query": "q"}]}
        self.assertEqual(ScanResult.from_dict(d).findings[0].penjelasan, "")


class EngineParseTests(unittest.TestCase):
    def test_brave(self):
        payload = {"web": {"results": [{"title": "<b>T</b>", "url": "https://a.id/x", "description": "d <i>x</i>"}]}}
        with mock.patch("core.engines.requests.get", return_value=FakeResp(200, payload)) as g:
            hits = BraveEngine("k").search("q")
        self.assertEqual(hits[0].title, "T")
        self.assertEqual(hits[0].snippet, "d x")
        self.assertEqual(g.call_args.kwargs["headers"]["X-Subscription-Token"], "k")

    def test_google_and_serpapi(self):
        with mock.patch("core.engines.requests.get",
                        return_value=FakeResp(200, {"items": [{"title": "t", "link": "https://a.id", "snippet": "s"}]})):
            self.assertEqual(GoogleCSEEngine("k", "cx").search("q")[0].url, "https://a.id")
        with mock.patch("core.engines.requests.get",
                        return_value=FakeResp(200, {"organic_results": [{"title": "t", "link": "https://a.id", "snippet": "s"}]})):
            self.assertEqual(SerpApiEngine("k").search("q")[0].url, "https://a.id")
        with mock.patch("core.engines.requests.get",
                        return_value=FakeResp(200, {"error": "Google hasn't returned any results for this query."})):
            self.assertEqual(SerpApiEngine("k").search("q"), [])

    def test_http_errors(self):
        for code, exc in [(429, RateLimited), (401, EngineError), (500, EngineError)]:
            with mock.patch("core.engines.requests.get", return_value=FakeResp(code)):
                with self.assertRaises(exc):
                    BraveEngine("k").search("q")

    def test_missing_keys(self):
        with self.assertRaises(EngineError):
            build_engine("brave", {})
        with self.assertRaises(EngineError):
            build_engine("google_cse", {"GOOGLE_API_KEY": "x"})

    def test_network_error_message_hides_key(self):
        import requests
        with mock.patch("core.engines.requests.get", side_effect=requests.ConnectionError("url?key=SECRET")):
            with self.assertRaises(EngineError) as cm:
                GoogleCSEEngine("SECRET", "cx").search("q")
        self.assertNotIn("SECRET", str(cm.exception))


class StorageTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            db = os.path.join(t, "h.db")
            q = QuotaTracker(os.path.join(t, "q.json"), lambda: date(2026, 11, 3))
            r = run_scan("contoh.id", dk.get_dorks(), MockEngine(), q, "demo", sleep=lambda s: None)
            sid = save_scan(db, r)
            rows = list_scans(db)
            self.assertEqual(rows[0]["total_findings"], len(r.findings))
            back = get_scan(db, sid)
            self.assertEqual(back.to_dict(), r.to_dict())
            delete_scan(db, sid)
            self.assertEqual(list_scans(db), [])
            self.assertIsNone(get_scan(db, sid))


if __name__ == "__main__":
    unittest.main()
