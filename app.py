"""Sistem Deteksi Dini Kebocoran Data (OSINT pasif / Google Dorking) + pemetaan OWASP Top 10.

Jalankan:  streamlit run app.py
"""
from __future__ import annotations

import os
import urllib.parse

import pandas as pd
import streamlit as st

from core.dorks import DORK_BY_ID, DORKS, OWASP, SEVERITY_LABEL, get_dorks
from core.engines import ENGINE_LABELS, MODES, EngineError, build_engine
from core.quota import DEFAULTS, PERIODS, QuotaTracker
from core.scanner import ScanResult, run_scan
from core.storage import delete_scan, get_scan, list_scans, save_scan
from core.validators import DomainError, normalize_domain

DATA_DIR = os.environ.get("OSINT_DATA_DIR", os.path.join(os.path.dirname(__file__), "data"))
QUOTA_PATH = os.path.join(DATA_DIR, "quota.json")
DB_PATH = os.path.join(DATA_DIR, "scan_history.db")
CRED_KEYS = ["BRAVE_API_KEY", "SERPAPI_KEY", "GOOGLE_API_KEY", "GOOGLE_CSE_ID"]
SEV_ICON = {"high": "🔴 Tinggi", "medium": "🟠 Sedang", "low": "🟡 Rendah"}

st.set_page_config(page_title="Deteksi Dini Kebocoran Data", page_icon="🛡️", layout="wide")
quota = QuotaTracker(QUOTA_PATH)


def get_cred(name: str) -> str:
    """Urutan: input sesi > environment variable > st.secrets."""
    v = st.session_state.get(f"cred_{name}") or os.environ.get(name, "")
    if not v:
        try:
            v = str(st.secrets.get(name, ""))
        except Exception:
            v = ""
    return v


def build_manual_dork(dork_obj, domain: str) -> str:
    """Membentuk kueri Google Dork siap pakai dari objek dork pada katalog."""
    if hasattr(dork_obj, "build_query"):
        return dork_obj.build_query(domain)
    for attr in ("query", "pattern", "template", "dork"):
        val = getattr(dork_obj, attr, None)
        if isinstance(val, str) and val.strip():
            if "{d}" in val:
                return val.format(d=domain)
            if "{domain}" in val:
                return val.format(domain=domain)
            return f"site:{domain} {val}"
    return f"site:{domain}"


# ------------------------------------------------------------------- sidebar
def sidebar() -> bool:
    st.sidebar.subheader("Kuota API")
    for key in DEFAULTS:
        e = quota.get(key)
        st.sidebar.caption(
            f"**{ENGINE_LABELS[key]}** — sisa {e['remaining']} / {e['limit']} "
            f"({'harian' if e['period'] == 'daily' else 'bulanan'})"
        )
        st.sidebar.progress(min(e["remaining"] / max(e["limit"], 1), 1.0))

    with st.sidebar.expander("Sesuaikan kuota manual"):
        key = st.selectbox("API", list(DEFAULTS), format_func=ENGINE_LABELS.get)
        e = quota.get(key)
        rem = st.number_input("Sisa kuota", 0, 10_000_000, int(e["remaining"]), key=f"rem_{key}")
        lim = st.number_input("Total kuota paket", 1, 10_000_000, int(e["limit"]), key=f"lim_{key}")
        per = st.selectbox(
            "Periode",
            PERIODS,
            index=PERIODS.index(e["period"]),
            key=f"per_{key}",
            format_func=lambda p: "Harian" if p == "daily" else "Bulanan",
        )
        if st.button("Simpan", key=f"save_{key}"):
            try:
                quota.set_plan(key, int(lim), per)
                quota.set_remaining(key, int(rem))
            except OSError as exc:
                st.error(str(exc))
            else:
                st.rerun()

    with st.sidebar.expander("API key (hanya sesi ini)"):
        for k in CRED_KEYS:
            st.text_input(k, type="password", key=f"cred_{k}")

    st.sidebar.divider()
    return st.sidebar.toggle(
        "Mode demo (data contoh)",
        value=False,
        help="Tanpa API key dan tanpa memakai kuota.",
    )


# --------------------------------------------------------------- tampilan hasil
def render_result(res: ScanResult, key_prefix: str) -> None:
    c = res.counts()
    m = st.columns(4)
    m[0].metric("Link bocor", len(res.by_url()))
    m[1].metric("🔴 Tinggi", c["high"])
    m[2].metric("🟠 Sedang", c["medium"])
    m[3].metric("🟡 Rendah", c["low"])

    if res.stopped_reason:
        st.warning(
            f"Pemindaian berhenti lebih awal: {res.stopped_reason} "
            f"({res.dorks_run}/{res.dorks_total} dork selesai)."
        )
    for err in res.errors:
        st.error(f"Dork `{err['dork_id']}`: {err['pesan']}")

    if not res.findings:
        st.success("Tidak ada temuan. Ini bukan jaminan aman: sistem hanya melihat yang terindeks publik.")
        return

    # 1) Tabel link yang bocor
    st.subheader("Link yang bocor")
    df = pd.DataFrame(
        [
            {
                "Risiko": SEV_ICON[f.severity],
                "Link bocor": f.url,
                "Kerentanan": f.judul,
                "Kategori OWASP": f"{f.owasp}:2025 {f.owasp_name}",
            }
            for f in res.findings
        ]
    )
    st.dataframe(
        df,
        hide_index=True,
        width="stretch",
        column_config={"Link bocor": st.column_config.LinkColumn("Link bocor", width="large")},
    )
    st.download_button(
        "Unduh CSV",
        df.to_csv(index=False).encode("utf-8-sig"),
        file_name=f"temuan_{res.domain}_{res.started_at[:10]}.csv",
        mime="text/csv",
        key=f"{key_prefix}_dl",
    )

    # 2) Link terdampak + kerentanannya
    st.subheader("Link terdampak & kerentanannya")
    st.caption("Temuan adalah indikasi dan perlu diverifikasi manual. NIK & kredensial pada cuplikan disamarkan.")
    for g in res.by_url():
        n = len(g["items"])
        with st.expander(f"{SEV_ICON[g['severity']]}  ·  {g['url']}  ·  {n} kerentanan"):
            st.markdown(f"[Buka link]({g['url']})")
            for f in g["items"]:
                st.markdown(f"**{f.judul}** — {SEV_ICON[f.severity]} · {f.owasp}:2025 {f.owasp_name}")
                st.write(f.penjelasan)
                if f.snippet:
                    st.code(f.snippet, language=None)
                st.markdown(f"**Saran:** {f.saran}")
                st.caption(f"Dork: `{f.query}`")
                st.divider()

    with st.expander("Arti kategori OWASP yang muncul"):
        for code in sorted({f.owasp for f in res.findings}):
            name, desc = OWASP[code]
            st.markdown(f"**{code}:2025 {name}** — {desc}")


# ------------------------------------------------------------------- tab scan
def tab_scan(demo: bool) -> None:
    st.title("🛡️ Deteksi Dini Kebocoran Data")
    st.caption("OSINT pasif lewat API resmi mesin pencari, tanpa menyentuh server target.")

    c1, c2, c3 = st.columns([3, 2, 2])
    raw_domain = c1.text_input(
        "Domain target",
        value="contoh.id" if demo else "",
        placeholder="contoh.co.id",
        disabled=demo,
        help="Mode demo selalu memakai contoh.id (domain rekaan).",
    )
    mode = c2.radio(
        "Mode",
        ["basic", "deep"],
        horizontal=True,
        disabled=demo,
        format_func=lambda m: "Dasar" if m == "basic" else "Mendalam",
    )
    exec_mode = c3.radio(
        "Eksekusi",
        ["full", "interactive"],
        horizontal=True,
        format_func=lambda m: "Full Scan" if m == "full" else "Pilih sendiri",
    )

    engine_key = "mock" if demo else MODES[mode][0]
    if mode == "deep" and not demo:
        engine_key = st.selectbox("Penyedia Mode Mendalam", MODES["deep"], format_func=ENGINE_LABELS.get)
        if engine_key == "google_cse":
            st.caption("Google Custom Search JSON API sudah ditutup untuk pelanggan baru dan berhenti 1 Jan 2027.")

    if exec_mode == "full":
        selected = [d.id for d in DORKS]
    else:
        selected = st.multiselect(
            "Pilih dork",
            [d.id for d in DORKS],
            format_func=lambda i: f"{DORK_BY_ID[i].judul} ({DORK_BY_ID[i].owasp})",
        )
        if selected:
            with st.expander("Penjelasan dork terpilih"):
                for i in selected:
                    d = DORK_BY_ID[i]
                    st.markdown(f"**{d.judul}** — {d.penjelasan}")

    need = len(selected)
    if not demo and need:
        rem = quota.remaining(engine_key)
        (st.warning if rem < need else st.caption)(f"{need} query • sisa kuota: {rem}")

    # --- Fitur Dork Manual Langsung Tampil (Tanpa Expander & Tanpa Kuota API) ---
    if raw_domain.strip() and need:
        try:
            preview_domain = "contoh.id" if demo else normalize_domain(raw_domain)
        except DomainError:
            preview_domain = ""

        if preview_domain:
            st.divider()
            st.subheader("🔍 Pencarian Manual Langsung di Google (Tanpa Kuota API)")
            st.caption("Klik tombol 'Cari di Google ↗' untuk langsung membuka hasil pencarian di tab baru:")

            with st.container(border=True):
                for d in get_dorks(selected):
                    manual_q = build_manual_dork(d, preview_domain)
                    google_url = f"https://www.google.com/search?q={urllib.parse.quote(manual_q)}"

                    col_info, col_q, col_btn = st.columns([2.5, 3.5, 1.2])
                    with col_info:
                        st.markdown(f"**{d.judul}**\n\n{SEV_ICON[d.severity]} · `{d.owasp_label}`")
                    with col_q:
                        st.code(manual_q, language=None)
                    with col_btn:
                        st.link_button("Cari di Google ↗", google_url, use_container_width=True)

    if st.button("Mulai pemindaian", type="primary", disabled=not need):
        try:
            domain = "contoh.id" if demo else normalize_domain(raw_domain)
            engine = build_engine(engine_key, {k: get_cred(k) for k in CRED_KEYS})
        except (DomainError, EngineError) as exc:
            st.error(str(exc))
            return
        bar = st.progress(0.0)
        with st.spinner("Menjalankan dork…"):
            res = run_scan(
                domain,
                get_dorks(selected),
                engine,
                quota,
                "demo" if demo else mode,
                delay=0 if demo else 1.1,
                progress_cb=lambda i, n, d: bar.progress(i / n),
            )
        bar.empty()
        save_scan(DB_PATH, res)
        st.session_state["last_scan"] = res.to_dict()
        st.rerun()

    if "last_scan" in st.session_state:
        st.divider()
        res = ScanResult.from_dict(st.session_state["last_scan"])
        st.header(f"Hasil: {res.domain}")
        if res.mode == "demo":
            st.info("Ini data contoh dari mode demo, bukan hasil pemeriksaan nyata.")
        render_result(res, "cur")

    st.caption("Gunakan hanya pada domain milik sendiri atau dengan izin tertulis pemiliknya.")

    with st.expander("Tentang, batasan & katalog dork"):
        st.markdown(
            "- Hanya mengidentifikasi **potensi paparan** yang terindeks publik; tidak menjamin semua kebocoran terdeteksi.\n"
            "- Pemetaan OWASP Top 10 bersifat **indikatif**.\n"
            "- OSINT pasif via API resmi: tanpa scraping, tanpa port scan.\n"
            "- Gunakan hanya pada domain milik sendiri atau dengan izin tertulis."
        )
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Dork": d.judul,
                        "Risiko": SEVERITY_LABEL[d.severity],
                        "OWASP": d.owasp_label,
                        "Penjelasan": d.penjelasan,
                    }
                    for d in DORKS
                ]
            ),
            hide_index=True,
            width="stretch",
        )


# ------------------------------------------------------------------ tab riwayat
def tab_history() -> None:
    rows = list_scans(DB_PATH)
    if not rows:
        st.info("Belum ada riwayat pemindaian.")
        return
    labels = {
        r["id"]: f"#{r['id']} · {r['domain']} · {r['started_at']} · {r['total_findings']} temuan"
        for r in rows
    }
    sid = st.selectbox("Pilih pemindaian", list(labels), format_func=labels.get)
    res = get_scan(DB_PATH, sid)
    if res:
        render_result(res, f"hist{sid}")
        if st.button("Hapus riwayat ini", key=f"del{sid}"):
            delete_scan(DB_PATH, sid)
            st.rerun()


demo_mode = sidebar()
t1, t2 = st.tabs(["Pemindaian", "Riwayat"])
with t1:
    tab_scan(demo_mode)
with t2:
    tab_history()