# Sistem Deteksi Dini Kebocoran Data (OSINT / Google Dorking) + OWASP Top 10

Implementasi v1.0 dari proposal *Perancangan dan Pengembangan Sistem Deteksi Dini Kebocoran Data
Berbasis OSINT (Google Dorking) dengan Pemetaan OWASP Top 10* (Manajemen Proyek TI, STMIK Tazkia).

Aplikasi web (Python + Streamlit) yang menjalankan serangkaian dork terhadap domain milik Anda lewat
**API resmi** mesin pencari, lalu menampilkan temuan beserta kategori OWASP Top 10:2025 dan saran perbaikan.

## Pemenuhan scope v1.0

| Scope proposal | Lokasi |
|---|---|
| Input domain target | `app.py` (tab Pemindaian), validasi di `core/validators.py` |
| Dual mode (Dasar / Mendalam) | `core/engines.py` (Brave; Google CSE / SerpApi) |
| Full Scan & interaktif satu per satu | `app.py`, katalog di `core/dorks.py` |
| Dork + penjelasan bahasa awam | `core/dorks.py` (25 dork) |
| Tabel link bocor + link terdampak & kerentanannya + OWASP + saran | `app.py` → `render_result` |
| Tracker sisa kuota + edit manual | `core/quota.py`, sidebar `app.py` |
| Penyimpanan lokal | `data/quota.json`, `data/scan_history.db` (tabel `scan_history`) |
| Di luar scope (tidak ada) | scraping langsung, scan aktif, mobile, multi-user, SIEM, SSO |

## Menjalankan

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .streamlit/secrets.toml.example .streamlit/secrets.toml   # isi API key
streamlit run app.py
```

Tampilan default **dark mode** (diatur di `.streamlit/config.toml`; restart Streamlit bila diubah).

Tanpa API key, nyalakan **Mode demo** (toggle di sidebar) di aplikasi (data contoh, tidak memakai kuota) untuk mencoba alurnya.
API key juga bisa diisi lewat environment variable (`BRAVE_API_KEY`, `SERPAPI_KEY`, `GOOGLE_API_KEY`, `GOOGLE_CSE_ID`)
atau kotak "API key (hanya sesi ini)" di sidebar.

## Tes

```bash
python -m unittest discover -s tests -v
```

## Hal penting sebelum demo

1. **Google Custom Search JSON API tidak bisa lagi didaftar baru** (ditutup untuk pelanggan baru sejak 20 Jan 2026,
   berhenti 1 Jan 2027). Untuk Mode Mendalam gunakan **SerpApi** (atau akun lama Google CSE bila ada).
   Adapter baru bisa ditambah dengan mewarisi `SearchEngine` di `core/engines.py`.
2. **Nilai kuota awal hanyalah tebakan** (`core/quota.py → DEFAULTS`). Cek paket akun Anda, lalu sesuaikan di sidebar.
3. Brave membatasi laju permintaan; scanner memberi jeda 1,1 detik antar-query. Full Scan = 25 query.
4. Dukungan operator (`ext:`, `filetype:`, `intitle:`) berbeda antar mesin; hasil Brave ≠ Google.
5. Verifikasi pemetaan OWASP terhadap dokumen resmi https://owasp.org/Top10/ — pemetaan ini **indikatif**.

## Etika & batasan

- Hanya untuk domain milik sendiri / dengan izin tertulis (pengingat tampil di bawah tombol scan).
- OSINT pasif: tidak ada permintaan ke server target.
- Cuplikan hasil disamarkan otomatis (NIK 16 digit & nilai password/token/api_key).
- Hasil = indikasi yang perlu diverifikasi manual; **tidak menjamin** seluruh kebocoran terdeteksi.

## Struktur

```
app.py                 UI Streamlit
core/validators.py     normalisasi & validasi domain (tolak IP/lokal/injeksi operator)
core/dorks.py          katalog dork + OWASP + penjelasan + saran
core/engines.py        adapter Brave / Google CSE / SerpApi / Mock
core/quota.py          pelacak kuota (reset harian/bulanan otomatis, edit manual)
core/scanner.py        orkestrasi scan, penyaringan domain, dedup, masking
core/storage.py        riwayat scan (SQLite)
tests/test_core.py     25 unit test
```

Menambah dork: tambahkan `Dork(...)` di `core/dorks.py` (perubahan fitur sebaiknya lewat Change Request).
