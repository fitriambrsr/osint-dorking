"""Katalog dork + pemetaan indikatif ke OWASP Top 10 (2025).

Pemetaan bersifat INDIKATIF: satu jenis temuan bisa relevan dengan lebih dari
satu kategori; sistem memilih kategori yang paling dekat.
"""
from __future__ import annotations

from dataclasses import dataclass

OWASP = {
    "A01": ("Broken Access Control",
            "Berkas atau halaman yang seharusnya tertutup ternyata bisa dibuka siapa saja."),
    "A02": ("Security Misconfiguration",
            "Pengaturan server atau aplikasi yang salah/default sehingga membuka informasi internal."),
    "A03": ("Software Supply Chain Failures",
            "Daftar komponen/pustaka pihak ketiga terlihat, memudahkan penyerang mencari celah versi lama."),
    "A04": ("Cryptographic Failures",
            "Kunci rahasia atau data sensitif tersimpan/terkirim tanpa perlindungan yang memadai."),
    "A05": ("Injection",
            "Masukan pengguna diproses tanpa penyaringan sehingga bisa menyisipkan perintah berbahaya."),
    "A06": ("Insecure Design",
            "Rancangan sistem sejak awal tidak memperhitungkan risiko keamanan."),
    "A07": ("Authentication Failures",
            "Proses login/identitas lemah atau kredensial bocor."),
    "A08": ("Software or Data Integrity Failures",
            "Pembaruan atau data dipercaya tanpa verifikasi keaslian."),
    "A09": ("Security Logging and Alerting Failures",
            "Catatan aktivitas (log) bocor atau tidak dipantau dengan benar."),
    "A10": ("Mishandling of Exceptional Conditions",
            "Pesan error menampilkan detail teknis yang seharusnya disembunyikan."),
}

SEVERITY_LABEL = {"high": "Tinggi", "medium": "Sedang", "low": "Rendah"}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class Dork:
    id: str
    judul: str
    query: str          # template, gunakan {d} untuk domain
    kategori: str
    owasp: str          # kode A01..A10
    severity: str       # high | medium | low
    penjelasan: str     # bahasa awam: apa yang dicari
    saran: str          # saran perbaikan singkat

    def build(self, domain: str) -> str:
        return self.query.format(d=domain)

    @property
    def owasp_name(self) -> str:
        return OWASP[self.owasp][0]

    @property
    def owasp_label(self) -> str:
        return f"{self.owasp}:2025 {self.owasp_name}"


DORKS: list[Dork] = [
    Dork("dir-listing", "Direktori terbuka (index of)",
         'site:{d} intitle:"index of /"', "Konfigurasi server", "A02", "medium",
         "Mencari folder di website yang menampilkan daftar isi file secara terbuka.",
         "Matikan directory listing di server (Options -Indexes pada Apache, autoindex off pada Nginx)."),
    Dork("env-file", "File .env terindeks",
         'site:{d} ext:env "DB_PASSWORD"', "Konfigurasi server", "A02", "high",
         "Mencari file .env yang biasanya berisi password database dan kunci rahasia aplikasi.",
         "Pindahkan .env di luar folder publik, blokir aksesnya di server, lalu ganti semua password/kunci di dalamnya."),
    Dork("env-path", "Jalur .env di URL",
         'site:{d} inurl:".env"', "Konfigurasi server", "A02", "high",
         "Mencari alamat URL yang mengarah ke file .env.",
         "Blokir akses ke file berawalan titik (dotfiles) di konfigurasi web server."),
    Dork("git-exposed", "Folder .git terbuka",
         'site:{d} inurl:".git" intitle:"index of"', "Konfigurasi server", "A02", "high",
         "Mencari folder .git yang bisa dibuka; dari sini seluruh kode sumber bisa diunduh.",
         "Hapus folder .git dari server produksi atau blokir aksesnya; rotasi kunci yang pernah masuk repositori."),
    Dork("wp-config", "Berkas wp-config WordPress",
         'site:{d} inurl:wp-config', "Konfigurasi server", "A02", "high",
         "Mencari berkas konfigurasi WordPress (berisi kredensial database) yang terindeks.",
         "Pastikan wp-config.php tidak bisa diunduh, hapus salinan seperti wp-config.php.bak, ganti password database."),
    Dork("config-yml", "File konfigurasi berisi password",
         'site:{d} ext:yml "password"', "Konfigurasi server", "A02", "high",
         "Mencari file konfigurasi YAML yang mengandung kata 'password'.",
         "Jangan simpan konfigurasi di folder publik; gunakan environment variable atau secret manager."),
    Dork("phpinfo", "Halaman phpinfo()",
         'site:{d} intitle:"phpinfo()" "PHP Version"', "Konfigurasi server", "A02", "medium",
         "Mencari halaman phpinfo yang membuka versi PHP, path server, dan modul terpasang.",
         "Hapus file phpinfo dari server produksi."),
    Dork("swagger", "Dokumentasi API terbuka",
         'site:{d} inurl:swagger intitle:"Swagger UI"', "Konfigurasi server", "A02", "low",
         "Mencari dokumentasi API interaktif yang terbuka untuk umum.",
         "Batasi akses dokumentasi API (login/IP internal) atau nonaktifkan di produksi."),
    Dork("staging", "Lingkungan staging/dev",
         'site:{d} inurl:staging', "Konfigurasi server", "A02", "low",
         "Mencari versi uji coba website yang ikut terindeks mesin pencari.",
         "Lindungi staging dengan login atau batasan IP dan tambahkan noindex."),
    Dork("sql-dump", "Dump database (.sql)",
         'site:{d} ext:sql "INSERT INTO"', "Data sensitif", "A01", "high",
         "Mencari file cadangan database yang bisa diunduh publik.",
         "Hapus file .sql dari folder publik, simpan cadangan di lokasi tertutup, ganti kredensial bila isinya sensitif."),
    Dork("backup-bak", "Berkas cadangan (.bak)",
         'site:{d} ext:bak', "Data sensitif", "A02", "medium",
         "Mencari file cadangan (.bak) yang tertinggal di server.",
         "Hapus berkas cadangan dari folder web; simpan di lokasi non-publik."),
    Dork("backup-zip", "Arsip backup (.zip)",
         'site:{d} ext:zip inurl:backup', "Data sensitif", "A02", "medium",
         "Mencari arsip backup website yang bisa diunduh.",
         "Pindahkan arsip backup keluar dari folder publik dan hapus yang lama."),
    Dork("private-key", "Kunci privat terekspos",
         'site:{d} "BEGIN RSA PRIVATE KEY"', "Data sensitif", "A04", "high",
         "Mencari kunci privat (SSH/SSL) yang tercantum di halaman atau file publik.",
         "Anggap kunci sudah bocor: cabut dan buat ulang, lalu hapus dari lokasi publik."),
    Dork("data-nik", "Data pribadi: NIK",
         'site:{d} "NIK" "Nama" "Alamat"', "Data pribadi", "A01", "high",
         "Mencari halaman yang menampilkan NIK beserta nama dan alamat seseorang.",
         "Hapus atau sensor data dari halaman, batasi akses dengan login, minta penghapusan cache ke mesin pencari, dan patuhi UU PDP."),
    Dork("data-ktp", "Data pribadi: KTP",
         'site:{d} "KTP" "NIK" "Tempat Lahir"', "Data pribadi", "A01", "high",
         "Mencari halaman yang memuat data KTP (NIK, tempat lahir, dan sejenisnya).",
         "Hapus atau sensor data KTP dari halaman publik, simpan di area yang butuh login, dan minta penghapusan cache."),
    Dork("data-kk", "Data pribadi: Kartu Keluarga",
         'site:{d} "Kartu Keluarga" "Kepala Keluarga"', "Data pribadi", "A01", "high",
         "Mencari halaman yang memuat data Kartu Keluarga (nomor KK, kepala keluarga, anggota keluarga).",
         "Hapus atau sensor data KK dari halaman publik, batasi akses, dan minta penghapusan cache mesin pencari."),
    Dork("xlsx-password", "Spreadsheet memuat password",
         'site:{d} filetype:xlsx password', "Kredensial", "A01", "high",
         "Mencari file Excel yang mengandung kata 'password'.",
         "Jangan simpan kredensial di spreadsheet publik; ganti password yang pernah tercantum."),
    Dork("log-files", "File log terbuka",
         'site:{d} ext:log', "Log & error", "A09", "medium",
         "Mencari file log aplikasi/server yang bisa dibuka; log sering memuat IP, token, dan jejak error.",
         "Simpan log di luar folder publik dan batasi aksesnya."),
    Dork("sql-error", "Pesan error SQL tampil",
         'site:{d} "You have an error in your SQL syntax"', "Log & error", "A10", "high",
         "Mencari halaman yang menampilkan pesan error database mentah; indikasi penanganan error buruk dan kemungkinan celah injeksi.",
         "Tampilkan halaman error generik ke pengunjung, catat detail di log internal, dan periksa query yang rawan injeksi."),
    Dork("php-error", "Pesan error PHP tampil",
         'site:{d} "Fatal error" "on line"', "Log & error", "A10", "medium",
         "Mencari halaman yang menampilkan error PHP lengkap dengan lokasi file.",
         "Setel display_errors=Off di produksi."),
    Dork("admin-login", "Halaman login admin",
         'site:{d} inurl:admin intitle:login', "Autentikasi", "A07", "low",
         "Mencari halaman login admin yang mudah ditemukan lewat mesin pencari.",
         "Batasi akses admin (IP/VPN), aktifkan MFA dan pembatasan percobaan login."),
    Dork("phpmyadmin", "phpMyAdmin terbuka",
         'site:{d} inurl:phpmyadmin intitle:phpMyAdmin', "Autentikasi", "A07", "medium",
         "Mencari panel pengelola database yang terbuka ke internet.",
         "Batasi akses phpMyAdmin (IP/VPN), ganti path default, gunakan password kuat."),
    Dork("js-apikey", "Kunci API di file JavaScript",
         'site:{d} ext:js "api_key"', "Autentikasi", "A07", "medium",
         "Mencari file JavaScript yang memuat kunci API tertanam.",
         "Pindahkan kunci ke sisi server, batasi kunci per domain/IP, lalu rotasi kunci yang terlanjur tampil."),
    Dork("package-json", "Daftar dependensi terlihat",
         'site:{d} inurl:package.json "dependencies"', "Komponen pihak ketiga", "A03", "low",
         "Mencari file package.json yang membuka daftar pustaka beserta versinya.",
         "Jangan deploy file manifest ke folder publik; perbarui dependensi yang usang."),
    Dork("param-id", "Parameter rawan (?id=)",
         'site:{d} inurl:"?id="', "Indikator injeksi", "A05", "low",
         "Mencari URL dengan parameter id; hanya INDIKATOR bahwa halaman menerima masukan dan perlu dipastikan aman dari injeksi.",
         "Gunakan prepared statement/parameterized query dan validasi semua masukan."),
]

DORK_BY_ID = {d.id: d for d in DORKS}
CATEGORIES = sorted({d.kategori for d in DORKS})


def get_dorks(ids: list[str] | None = None) -> list[Dork]:
    """Ambil dork berdasarkan ID; ``None`` = seluruh katalog (Full Scan)."""
    if ids is None:
        return list(DORKS)
    unknown = [i for i in ids if i not in DORK_BY_ID]
    if unknown:
        raise KeyError(f"Dork tidak dikenal: {', '.join(unknown)}")
    return [DORK_BY_ID[i] for i in ids]
