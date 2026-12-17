import streamlit as st
import sqlite3
import pandas as pd
import re
import difflib
import hashlib
import hmac
import io
import base64
from datetime import date, datetime
from pathlib import Path

st.set_page_config(page_title="CodeGuard", page_icon="🛡️", layout="wide")

DB = Path(__file__).with_name("codeguard.db")

# =========================
# FUNGSI DATABASE
# =========================

def connect():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


# =========================
# FUNGSI PASSWORD
# =========================

def hash_password(password):
    salt = hashlib.sha256(
        str(datetime.now().timestamp()).encode()
    ).hexdigest()[:32]

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200000
    ).hex()

    return f"pbkdf2_sha256${salt}${hashed}"


def verify_password(password, stored_hash):
    if not stored_hash:
        return False

    # Hash baru PBKDF2
    if stored_hash.startswith("pbkdf2_sha256$"):
        try:
            _, salt, expected = stored_hash.split("$")

            actual = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                200000
            ).hex()

            return hmac.compare_digest(actual, expected)

        except Exception:
            return False

    # Kompatibilitas dengan hash SHA-256 lama
    old_hash = hashlib.sha256(
        password.encode("utf-8")
    ).hexdigest()

    return hmac.compare_digest(old_hash, stored_hash)


# =========================
# DATABASE PENGGUNA
# =========================

def initialize_users():

    with connect() as c:

        c.execute("""
            CREATE TABLE IF NOT EXISTS app_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                full_name TEXT DEFAULT '',
                job_title TEXT DEFAULT ''
            )
        """)

        # Membuat akun awal dari secrets.toml
        initial_username = st.secrets["auth"]["username"]
        initial_password = st.secrets["auth"]["password"]

        existing = c.execute(
            "SELECT username FROM app_users WHERE username=?",
            (initial_username,)
        ).fetchone()

        if not existing:
            c.execute(
                """
                INSERT INTO app_users
                (username, password_hash, full_name, job_title)
                VALUES (?, ?, ?, ?)
                """,
                (
                    initial_username,
                    hash_password(initial_password),
                    "Administrator",
                    "Administrator"
                )
            )


initialize_users()

def get_user_password(username):

    with connect() as c:
        account = c.execute(
            "SELECT password_hash FROM app_users WHERE username=?",
            (username,)
        ).fetchone()

    return account["password_hash"] if account else None

# ==========================================
# CODEGUARD UI THEME
# CLINICAL TECH - MODERN & PROFESSIONAL
# ==========================================

st.markdown("""

<style>

/* ==========================================
   1. PALET WARNA UTAMA
========================================== */

:root {
    --cg-navy: #102A43;
    --cg-navy-light: #163F5C;
    --cg-teal: #167D8D;
    --cg-teal-dark: #116574;
    --cg-mint: #35B6A4;
    --cg-orange: #F4A261;

    --cg-bg: #FFFFFF;
    --cg-white: #FFFFFF;
    --cg-navy: #102A43;
    --cg-text: #243B53;
    --cg-muted: #627D98;
    --cg-border: #FFF3E8;

    --cg-soft-blue: #EAF2F8;
    --cg-soft-teal: #E6F5F3;
    --cg-soft-orange: #FFF3E8;
}


/* ==========================================
   2. BACKGROUND DAN HALAMAN UTAMA
========================================== */

.stApp {
    background: var(--cg-bg);
    color: var(--cg-text);
}

[data-testid="stAppViewContainer"] {
    background: var(--cg-bg);
}

[data-testid="stMain"] {
    background: var(--cg-bg);
}

[data-testid="stMainBlockContainer"] {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1450px;
}

[data-testid="stHeader"] {
    background: rgba(243, 247, 250, 0.95);
}


/* ==========================================
   3. SIDEBAR
========================================== */

[data-testid="stSidebar"] {
    background: linear-gradient(
        180deg,
        var(--cg-navy) 0%,
        var(--cg-navy-light) 100%
    );

    border-right: 1px solid rgba(255,255,255,0.10);
}

[data-testid="stSidebar"] > div:first-child {
    background: transparent;
}

[data-testid="stSidebar"] * {
    color: #F3F7FA;
}

[data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2,
[data-testid="stSidebar"] h3 {
    color: #FFFFFF !important;
}

[data-testid="stSidebar"] p,
[data-testid="stSidebar"] label {
    color: #EAF2F8 !important;
}


/* NAVIGASI SIDEBAR */

/* Menu belum dipilih */
[data-testid="stSidebar"] .stButton > button {
    background: transparent !important;
    color: ##FFFFFF !important;
    border: 1px solid transparent !important;
    border-radius: 9px !important;
}

/* Tulisan menu belum dipilih */
[data-testid="stSidebar"] .stButton > button p {
    color: #FFFFFF !important;
}

/* Menu saat diarahkan kursor */
[data-testid="stSidebar"] .stButton > button:hover {
    background: #35B6A4 !important;
    border-color: #35B6A4 !important;
    color: #102A43 !important;
}

/* Menu yang sedang dipilih */
[data-testid="stSidebar"] .stButton > button[kind="primary"] {
    background: #168C8C !important;
    border: 1px solid #35B6A4 !important;
    color: #FFFFFF !important;
}

/* Tulisan menu aktif */
[data-testid="stSidebar"] .stButton > button[kind="primary"] p {
    color: #FFFFFF !important;
    font-weight: 700 !important;
}


/* ==========================================
   4. JUDUL DAN TEKS
========================================== */

h1, h2, h3, h4 {
    color: var(--cg-navy) !important;
    letter-spacing: -0.025em;
}

h1 {
    font-weight: 800 !important;
}

h2, h3 {
    font-weight: 700 !important;
}

p, label {
    color: var(--cg-text);
}

[data-testid="stCaptionContainer"] {
    color: var(--cg-muted);
}


/* ==========================================
   5. KARTU METRIK DASHBOARD
========================================== */

[data-testid="stMetric"] {
    background: var(--cg-white);
    border: 1px solid var(--cg-border);
    border-radius: 15px;
    padding: 18px 20px;
    box-shadow: 0 4px 14px rgba(16,42,67,0.05);
    transition: all 0.2s ease;
}

[data-testid="stMetric"]:hover {
    border-color: var(--cg-mint);
    box-shadow: 0 6px 18px rgba(16,42,67,0.09);
    transform: translateY(-2px);
}

[data-testid="stMetricLabel"] {
    color: var(--cg-muted) !important;
}

[data-testid="stMetricValue"] {
    color: var(--cg-navy) !important;
    font-weight: 800;
}

[data-testid="stMetricDelta"] {
    font-weight: 600;
}


/* ==========================================
   6. TOMBOL UTAMA
========================================== */

.stButton > button,
.stFormSubmitButton > button,
.stDownloadButton > button {
    background: var(--cg-teal);
    color: #FFFFFF !important;
    border: 1px solid var(--cg-teal);
    border-radius: 10px;
    min-height: 42px;
    font-weight: 650;
    transition: all 0.2s ease;
}

.stButton > button:hover,
.stFormSubmitButton > button:hover,
.stDownloadButton > button:hover {
    background: var(--cg-navy);
    border-color: var(--cg-navy);
    color: #FFFFFF !important;
    transform: translateY(-1px);
    box-shadow: 0 5px 12px rgba(16,42,67,0.14);
}

/* Tombol sekunder */

.stButton > button[kind="secondary"] {
    background: var(--cg-white);
    color: var(--cg-teal) !important;
    border: 1px solid var(--cg-border);
}


/* Memastikan tulisan tombol unduh terlihat putih */
.stDownloadButton > button,
.stDownloadButton > button p,
.stDownloadButton > button span {
    color: #FFFFFF !important;
}

/* Warna tulisan saat tombol unduh diarahkan kursor */
.stDownloadButton > button:hover,
.stDownloadButton > button:hover p,
.stDownloadButton > button:hover span {
    color: #FFFFFF !important;
}


/* ==========================================
   7. INPUT DAN TEXTAREA
========================================== */

input, textarea {
    border-radius: 9px !important;
}

[data-baseweb="input"] > div,
[data-baseweb="textarea"] > div {
    background: var(--cg-white) !important;
    border: 1px solid var(--cg-border) !important;
    border-radius: 9px !important;
}

[data-baseweb="input"]:focus-within,
[data-baseweb="textarea"]:focus-within {
    border-color: var(--cg-teal) !important;
    box-shadow: 0 0 0 1px var(--cg-teal);
}


/* ==========================================
   8. SELECT DAN DROPDOWN
========================================== */

[data-baseweb="select"] > div {
    background: var(--cg-white) !important;
    border: 1px solid var(--cg-border) !important;
    border-radius: 9px !important;
}

[data-baseweb="select"] > div:hover {
    border-color: var(--cg-teal) !important;
}

/* Daftar pilihan dropdown */

[data-baseweb="popover"],
[data-baseweb="menu"] {
    background: var(--cg-white) !important;
    border: 1px solid var(--cg-border);
    border-radius: 10px;
    box-shadow: 0 8px 24px rgba(16,42,67,0.12);
}

[role="option"] {
    color: var(--cg-text) !important;
}

[role="option"]:hover {
    background: var(--cg-soft-teal) !important;
}


/* ==========================================
   9. FORM DAN CONTAINER
========================================== */

[data-testid="stForm"] {
    background: var(--cg-white);
    border: 1px solid var(--cg-border);
    border-radius: 15px;
    padding: 22px;
    box-shadow: 0 4px 16px rgba(16,42,67,0.04);
}

[data-testid="stVerticalBlockBorderWrapper"] {
    background: var(--cg-white);
    border: 1px solid var(--cg-border);
    border-radius: 15px;
    box-shadow: 0 4px 16px rgba(16,42,67,0.04);
}


/* ==========================================
   10. TABEL DAN DATAFRAME
========================================== */

[data-testid="stDataFrame"],
[data-testid="stTable"] {
    background: var(--cg-white);
    border: 1px solid var(--cg-border);
    border-radius: 12px;
    overflow: hidden;
}

[data-testid="stDataFrame"] * {
    font-size: 13px;
}


/* ==========================================
   11. TABS
========================================== */

[data-testid="stTabs"] button[role="tab"] {
    color: var(--cg-muted);
    font-weight: 650;
}

[data-testid="stTabs"] button[aria-selected="true"] {
    color: var(--cg-teal) !important;
    border-bottom-color: var(--cg-teal) !important;
}


/* ==========================================
   12. EXPANDER
========================================== */

[data-testid="stExpander"] {
    background: var(--cg-white);
    border: 1px solid var(--cg-border);
    border-radius: 12px;
}

[data-testid="stExpander"] summary {
    color: var(--cg-navy);
    font-weight: 650;
}


/* ==========================================
   13. NOTIFIKASI
========================================== */

[data-testid="stAlert"] {
    border-radius: 12px;
    border: 1px solid var(--cg-border);
}

/* ==========================================
   14. POPOVER PENGATURAN AKUN / ADMIN
========================================== */

/* Tombol ADMIN */
[data-testid="stPopover"] > button {
    background-color: #167D8D !important;
    color: #FFFFFF !important;
    border: 1px solid #35B6A4 !important;
    border-radius: 10px !important;
    font-weight: 700 !important;
    opacity: 1 !important;
}

/* Efek hover tombol ADMIN */
[data-testid="stPopover"] > button:hover {
    background-color: #116574 !important;
}

/* Kotak dropdown ADMIN */
[data-testid="stPopoverBody"] {
    background-color: #163F5C !important;
    border: 1px solid #35B6A4 !important;
    border-radius: 12px !important;
    box-shadow: 0 8px 24px rgba(16,42,67,0.25);
    opacity: 1 !important;
}

/* Tulisan di dalam dropdown ADMIN */
[data-testid="stPopoverBody"] p,
[data-testid="stPopoverBody"] h1,
[data-testid="stPopoverBody"] h2,
[data-testid="stPopoverBody"] h3,
[data-testid="stPopoverBody"] span {
    color: #FFFFFF !important;
}

/* Tombol di dalam dropdown ADMIN */
[data-testid="stPopoverBody"] button {
    background-color: #167D8D !important;
    color: #FFFFFF !important;
    border: 1px solid #35B6A4 !important;
    border-radius: 8px !important;
}

/* Hover tombol dropdown */
[data-testid="stPopoverBody"] button:hover {
    background-color: #116574 !important;
}

/* ==========================================
   15. CHECKBOX DAN RADIO
========================================== */

[data-testid="stCheckbox"] label,
[data-testid="stRadio"] label {
    color: var(--cg-text);
}


/* ==========================================
   16. FILE UPLOADER
========================================== */

[data-testid="stFileUploader"] {
    background: var(--cg-white);
    border: 1px dashed var(--cg-teal);
    border-radius: 12px;
    padding: 10px;
}

[data-testid="stFileUploader"] section {
    background: var(--cg-soft-blue);
    border-radius: 10px;
}


/* ==========================================
   17. PROGRESS BAR
========================================== */

[data-testid="stProgress"] > div > div {
    background: var(--cg-teal);
    border-radius: 20px;
}


/* ==========================================
   18. PEMISAH DAN LINK
========================================== */

hr {
    border-color: var(--cg-border);
}

a {
    color: var(--cg-teal) !important;
    font-weight: 500;
}


/* ==========================================
   19. RESPONSIVE
========================================== */

@media (max-width: 768px) {

    [data-testid="stMetric"] {
        padding: 14px;
    }

    [data-testid="stForm"] {
        padding: 14px;
    }

    [data-testid="stMainBlockContainer"] {
        padding: 1rem;
    }
}

/* TULISAN TOMBOL LOGIN DAN SIMPAN PROFIL */
div[data-testid="stFormSubmitButton"] button p {
    color: #FFFFFF !important;
}

div[data-testid="stFormSubmitButton"] button span {
    color: #FFFFFF !important;
}

</style>
""", unsafe_allow_html=True)


# =========================
# LOGIN CODEGUARD
# =========================

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

if not st.session_state.authenticated:

    # Mengatur posisi login di tengah
    st.write("")
    st.write("")
    st.write("")
    st.write("")

    col_kiri, col_tengah, col_kanan = st.columns([2, 2, 2])

    with col_tengah:

        col_logo, col_judul = st.columns([1, 3])

        with col_logo:
            st.image("logo/Logo_CDG.png", width=300)

        with col_judul:
            st.title("CodeGuard")
    st.subheader("Login Pengguna")

    with st.form("login_form"):

        username = st.text_input("Username")
        password = st.text_input("Password", type="password")

        tombol_login = st.form_submit_button(
            "Login",
            use_container_width=True
        )

    if tombol_login:

        with connect() as c:
            account = c.execute(
                "SELECT * FROM app_users WHERE username=?",
                (username.strip(),)
            ).fetchone()

        if account and verify_password(
            password,
            account["password_hash"]
        ):

            # Upgrade hash lama jika masih SHA-256
            if not account["password_hash"].startswith("pbkdf2_sha256$"):
                with connect() as c:
                    c.execute(
                        "UPDATE app_users SET password_hash=? WHERE username=?",
                        (hash_password(password), username.strip())
                    )

            st.session_state.authenticated = True
            st.session_state.username = account["username"]
            st.session_state.full_name = account["full_name"]
            st.session_state.job_title = account["job_title"]

            st.rerun()

        else:
            st.error("Username atau password salah.")

    st.stop()


def connect():
    c=sqlite3.connect(DB)
    c.row_factory=sqlite3.Row
    return c

with connect() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS audits(
    id INTEGER PRIMARY KEY AUTOINCREMENT, rm TEXT, patient TEXT, service_date TEXT,
    cppt TEXT, resume TEXT, diagnosis TEXT, icd TEXT, evidence TEXT, actions TEXT,
    score INTEGER, category TEXT, findings TEXT, status TEXT DEFAULT 'Menunggu verifikasi',
    coder TEXT, note TEXT, created TEXT, verified TEXT)""")
    # Migrasi ringan agar database lama tetap dapat digunakan.
    cols = [row[1] for row in c.execute("PRAGMA table_info(audits)").fetchall()]
    if "actions" not in cols:
        c.execute("ALTER TABLE audits ADD COLUMN actions TEXT")
    # Kolom baru untuk pemisahan diagnosis/kode dan dua skor; kolom lama tetap dipertahankan.
    migrations = {
        "diagnosis_primary": "TEXT", "icd_primary": "TEXT",
        "diagnosis_secondary": "TEXT", "icd_secondary": "TEXT",
        "action_name": "TEXT", "action_code": "TEXT",
        "completeness_score": "INTEGER", "consistency_score": "INTEGER",
        "consistency_category": "TEXT", "visit_id": "TEXT", "visit_number": "INTEGER"
    }
    for col_name, col_type in migrations.items():
        if col_name not in cols:
            c.execute(f"ALTER TABLE audits ADD COLUMN {col_name} {col_type}")
    c.execute("""CREATE TABLE IF NOT EXISTS icd10_master(
        code TEXT PRIMARY KEY, description TEXT NOT NULL, synonyms TEXT DEFAULT '',
        source TEXT DEFAULT 'Data awal CodeGuard', updated TEXT)""")



def make_visit_identity(c, patient_code):
    """Buat ID kunjungan berikutnya berdasarkan kode pasien."""
    code = re.sub(r"[^A-Za-z0-9_-]+", "", (patient_code or "").strip()).upper() or "PASIEN"
    count = c.execute("SELECT COUNT(*) FROM audits WHERE UPPER(patient)=UPPER(?)", (patient_code.strip(),)).fetchone()[0]
    number = int(count) + 1
    return f"{code}-K{number:02d}", number

def clear_input_form():
    keys = ["input_rm", "input_patient", "input_cppt", "input_resume", "input_diag_primary", "input_icd_primary",
            "input_diag_secondary", "input_icd_secondary", "input_evidence", "input_action_name", "input_action_code"]
    for key in keys:
        st.session_state[key] = ""


ICD_CSV = Path(__file__).with_name("icd10_master.csv")

def normalize_term(value):
    value = (value or "").lower().strip()
    value = value.replace("diabetes mellitus", "diabetes melitus")
    value = value.replace("dm tipe", "diabetes melitus tipe")
    value = value.replace("type 2 diabetes mellitus", "diabetes melitus tipe 2")
    value = value.replace("essential (primary) hypertension", "hipertensi esensial")
    value = re.sub(r"[^a-z0-9]+", " ", value)
    return re.sub(r"\s+", " ", value).strip()

# Alias istilah diagnosis umum untuk membantu menemukan variasi penulisan di CPPT/resume.
# Daftar ini adalah bantuan pencarian tekstual, bukan daftar diagnosis atau kriteria klinis.
DIAGNOSIS_ALIASES = {
    "diabetes melitus tipe 2": ["diabetes melitus tipe 2", "diabetes mellitus tipe 2", "dm tipe 2", "dm tipe ii", "dm ii", "dmt2", "t2dm", "type 2 diabetes", "type ii diabetes"],
    "diabetes melitus tipe 1": ["diabetes melitus tipe 1", "diabetes mellitus tipe 1", "dm tipe 1", "dm tipe i", "dm i", "dmt1", "t1dm"],
    "hipertensi": ["hipertensi", "hypertension", "htn", "ht"],
    "pneumonia": ["pneumonia", "bronkopneumonia", "bronchopneumonia"],
    "infeksi saluran kemih": ["infeksi saluran kemih", "isk", "uti", "urinary tract infection"],
    "anemia": ["anemia", "anaemia"],
    "gastritis": ["gastritis", "maag"],
    "gastroenteritis": ["gastroenteritis", "gea", "diare akut"],
    "infeksi saluran pernapasan akut": ["infeksi saluran pernapasan akut", "ispa", "acute respiratory infection"],
    "gagal jantung": ["gagal jantung", "heart failure", "congestive heart failure", "chf"],
    "asma": ["asma", "asthma"],
    "apendisitis": ["apendisitis", "appendicitis", "appendicitis akut", "apendisitis akut"],
    "dislipidemia": ["dislipidemia", "dyslipidemia", "hiperlipidemia", "hyperlipidemia"],
    "demam": ["demam", "febris", "fever"],
}

def canonicalize_diagnosis(value):
    value = normalize_term(value)
    replacements = {
        "dm tipe ii": "diabetes melitus tipe 2", "dm ii": "diabetes melitus tipe 2",
        "dm tipe 2": "diabetes melitus tipe 2", "dmt2": "diabetes melitus tipe 2",
        "t2dm": "diabetes melitus tipe 2", "dm tipe i": "diabetes melitus tipe 1",
        "dm i": "diabetes melitus tipe 1", "dm tipe 1": "diabetes melitus tipe 1",
        "dmt1": "diabetes melitus tipe 1", "t1dm": "diabetes melitus tipe 1",
        "type ii": "type 2", "tipe ii": "tipe 2",
    }
    for old, new in replacements.items():
        value = re.sub(rf"(?<!\w){re.escape(old)}(?!\w)", new, value)
    return re.sub(r"\s+", " ", value).strip()

def find_diagnosis_in_text(diagnosis, text):
    """Mengembalikan exact/alias/partial; tidak menyimpulkan diagnosis klinis."""
    diag = canonicalize_diagnosis(diagnosis)
    body = canonicalize_diagnosis(text)
    if not diag or not body:
        return "none", []
    candidates = [diag]
    for canonical, aliases in DIAGNOSIS_ALIASES.items():
        canon_norm = canonicalize_diagnosis(canonical)
        alias_norms = [canonicalize_diagnosis(a) for a in aliases]
        if diag == canon_norm or canon_norm in diag or diag in alias_norms or any(a in diag for a in alias_norms if len(a) >= 4):
            candidates.extend([canonical] + aliases)
    found = []
    for candidate in candidates:
        term = canonicalize_diagnosis(candidate)
        if term and re.search(rf"(?<!\w){re.escape(term)}(?!\w)", body):
            found.append(candidate)
    if found:
        return "alias", list(dict.fromkeys(found))
    # Untuk diagnosis panjang, tandai sebagian istilah yang ditemukan tanpa menyebutnya cocok.
    tokens = [t for t in diag.split() if len(t) >= 4 and t not in {"dengan", "tanpa", "akut", "kronis", "suspek"}]
    matched = [t for t in tokens if re.search(rf"(?<!\w){re.escape(t)}(?!\w)", body)]
    if matched:
        return "partial", matched
    return "none", []

def load_icd_master():
    with connect() as c:
        # Tambahkan entri paket yang belum ada tanpa menimpa entri yang sudah diimpor pengguna.
        if ICD_CSV.exists():
            df = pd.read_csv(ICD_CSV).fillna("")
            required = {"code", "description"}
            if required.issubset(set(df.columns)):
                for _, row in df.iterrows():
                    code = str(row["code"]).strip().upper()
                    desc = str(row["description"]).strip()
                    syn = str(row.get("synonyms", "")).strip()
                    if code and desc:
                        c.execute("""INSERT OR IGNORE INTO icd10_master
                            (code,description,synonyms,source,updated) VALUES(?,?,?,?,?)""",
                            (code, desc, syn, "Paket data awal CodeGuard", datetime.now().isoformat(timespec="seconds")))

def validate_icd_diagnosis(diagnosis, code):
    """Pencocokan terhadap master lokal; kode yang tidak ada tidak ditebak."""
    diagnosis = (diagnosis or "").strip()
    code = re.sub(r"\s+", "", (code or "").upper())
    if not diagnosis:
        return {"status":"Belum dapat divalidasi", "description":"", "reason":"Diagnosis akhir belum diisi.", "suggestion":"Isi diagnosis akhir sesuai dokumentasi yang disahkan."}
    if not code:
        return {"status":"Kode belum diisi", "description":"", "reason":"Kode ICD-10 belum dimasukkan.", "suggestion":"Masukkan kode ICD-10 yang dipilih coder."}
    if not re.fullmatch(r"[A-Z][0-9]{2}(?:\.[A-Z0-9]{1,4})?", code):
        return {"status":"Format kode tidak valid", "description":"", "reason":"Penulisan kode tidak sesuai pola umum ICD-10.", "suggestion":"Periksa kembali format kode dan versi klasifikasi yang digunakan."}
    with connect() as c:
        row = c.execute("SELECT code,description,synonyms FROM icd10_master WHERE UPPER(code)=?", (code,)).fetchone()
    if not row:
        return {"status":"Belum tersedia di master lokal", "description":"", "reason":f"Kode {code} belum ada di master ICD-10 lokal CodeGuard. Sistem tidak boleh menebak deskripsi atau menyatakan cocok.", "suggestion":"Impor master ICD-10 resmi/berlisensi sesuai versi yang digunakan rumah sakit melalui menu Master ICD-10, lalu jalankan ulang audit."}
    desc = row["description"]
    aliases = [desc] + [x.strip() for x in (row["synonyms"] or "").split(";") if x.strip()]
    diag_norm = canonicalize_diagnosis(diagnosis)
    alias_norms = [canonicalize_diagnosis(x) for x in aliases]
    if diag_norm in alias_norms:
        return {"status":"Sesuai dengan referensi lokal", "description":desc, "reason":f"Diagnosis cocok dengan deskripsi atau sinonim yang tersimpan untuk kode {code}.", "suggestion":"Tetap periksa spesifisitas, catatan inklusi/eksklusi, dan aturan tabular oleh coder."}
    # Alias diagnosis umum dapat menjembatani singkatan seperti DM tipe II.
    for alias in aliases:
        match_status, _ = find_diagnosis_in_text(diagnosis, alias)
        reverse_status, _ = find_diagnosis_in_text(alias, diagnosis)
        if match_status == "alias" or reverse_status == "alias":
            return {"status":"Sesuai istilah/sinonim lokal", "description":desc, "reason":f"Diagnosis memiliki istilah/sinonim yang cocok dengan referensi kode {code}.", "suggestion":"Coder tetap memeriksa konteks, spesifisitas, dan aturan tabular sebelum menetapkan kode."}
    best = max((difflib.SequenceMatcher(None, diag_norm, a).ratio() for a in alias_norms if a), default=0)
    if best >= 0.62:
        return {"status":"Perlu verifikasi", "description":desc, "reason":f"Diagnosis memiliki kemiripan istilah dengan deskripsi kode (skor kemiripan {best:.0%}), tetapi belum cocok pasti.", "suggestion":"Periksa sinonim, spesifisitas, komplikasi, dan dokumentasi klinis. Jangan menerima otomatis."}
    return {"status":"Tidak cocok dengan referensi lokal", "description":desc, "reason":f"Deskripsi kode {code} berbeda dari diagnosis yang dimasukkan.", "suggestion":"Tinjau ulang pemilihan kode berdasarkan diagnosis akhir, indeks alfabetis, dan daftar tabular resmi."}

def render_icd_validation(diagnosis, code):
    result = validate_icd_diagnosis(diagnosis, code)
    st.markdown("**Validasi otomatis kode ICD-10**")
    colors = {"Sesuai dengan referensi lokal":"success", "Sesuai istilah/sinonim lokal":"success", "Tidak cocok dengan referensi lokal":"error",
              "Kode tidak ditemukan":"warning", "Perlu verifikasi":"warning",
              "Kode belum diisi":"warning", "Belum dapat divalidasi":"warning",
              "Format kode tidak valid":"error"}
    if result["status"] in ("Sesuai dengan referensi lokal", "Sesuai istilah/sinonim lokal"):
        st.success(result["status"])
    elif result["status"] in ("Tidak cocok dengan referensi lokal", "Format kode tidak valid"):
        st.error(result["status"])
    else:
        st.warning(result["status"])
    st.write("**Deskripsi pada master:**", result["description"] or "Tidak tersedia")
    st.write("**Alasan:**", result["reason"])
    st.info("**Tindak lanjut:** " + result["suggestion"])
    return result

load_icd_master()


def analyze(cppt,resume,diagnosis,icd,evidence):
    score=0; findings=[]
    if not cppt.strip(): score+=25; findings.append("CPPT belum diisi.")
    elif len(cppt.strip())<80: score+=10; findings.append("CPPT relatif singkat; periksa kelengkapannya.")
    if not resume.strip(): score+=20; findings.append("Resume medis belum diisi.")
    elif len(resume.strip())<50: score+=8; findings.append("Resume medis relatif singkat; perlu ditinjau.")
    if not diagnosis.strip(): score+=25; findings.append("Diagnosis akhir belum diisi.")
    if not icd.strip(): score+=25; findings.append("Kode ICD-10 belum diisi.")
    if not evidence.strip(): score+=15; findings.append("Bukti klinis/hasil penunjang belum dicantumkan.")
    if diagnosis.strip() and resume.strip():
        match, _ = find_diagnosis_in_text(diagnosis, resume)
        if match == "none":
            score+=15; findings.append("Diagnosis belum ditemukan pada resume berdasarkan frasa dan variasi istilah; verifikasi manual.")
    score=min(score,100)
    category="Risiko rendah" if score<=30 else ("Risiko sedang" if score<=60 else "Risiko tinggi")
    if not findings: findings=["Tidak ditemukan indikator risiko dari aturan sederhana. Tetap verifikasi oleh coder."]
    return score,category,findings


def diagnosis_evidence_check(diagnosis, page_records):
    """Penyaringan tekstual awal; bukan penilaian klinis atau validasi ICD-10."""
    if not diagnosis.strip():
        return {"status": "Diagnosis belum diisi", "details": [], "pages": [], "note": "Isi diagnosis akhir terlebih dahulu."}

    # Kata/konsep yang dapat dicari secara tekstual untuk beberapa diagnosis umum.
    # Daftar ini hanya membantu pencarian bukti, bukan kriteria diagnosis.
    evidence_terms = {
        "diabetes melitus tipe 2": ["gula darah", "glukosa", "gds", "gdp", "hba1c", "hiperglikemia"],
        "diabetes mellitus tipe 2": ["gula darah", "glukosa", "gds", "gdp", "hba1c", "hiperglikemia"],
        "hipertensi": ["tekanan darah", "tensi", "sistolik", "diastolik", "mmhg"],
        "pneumonia": ["rontgen", "thorax", "infiltrat", "konsolidasi", "sesak", "batuk", "sputum"],
        "anemia": ["hemoglobin", "hb", "hematokrit", "eritrosit"],
        "infeksi saluran kemih": ["urinalisis", "leukosit urin", "nitrit", "bakteri", "kultur urin"],
        "isk": ["urinalisis", "leukosit urin", "nitrit", "bakteri", "kultur urin"],
        "gagal jantung": ["ekg", "echocardiography", "ekokardiografi", "edema", "sesak", "foto thorax"],
    }
    diagnosis_norm = re.sub(r"[^a-z0-9\s]", " ", diagnosis.lower())
    terms = []
    for name, vals in evidence_terms.items():
        if name in diagnosis_norm:
            terms = vals
            break
    if not terms:
        # Fallback: cari frasa diagnosis pada dokumen dan tampilkan bukti kontekstual.
        terms = [w for w in re.findall(r"[a-zA-Z]{4,}", diagnosis.lower()) if w not in {"tipe", "dengan", "tanpa", "akut", "kronis"}]

    hits = []
    diagnosis_pages = []
    for rec in page_records:
        txt = rec.get("Teks", "") or ""
        low = txt.lower()
        if diagnosis_norm and diagnosis_norm in re.sub(r"[^a-z0-9\s]", " ", low):
            diagnosis_pages.append(rec["Halaman"])
        matched = [term for term in terms if term in low]
        if matched:
            # Simpan potongan teks singkat yang memuat istilah bukti pertama.
            term = matched[0]
            pos = low.find(term)
            start, end = max(0, pos-100), min(len(txt), pos+180)
            snippet = re.sub(r"\s+", " ", txt[start:end]).strip()
            hits.append({"page": rec["Halaman"], "terms": matched, "snippet": snippet, "labels": rec.get("Identifikasi awal", "")})

    if hits:
        status = "Bukti tekstual relevan ditemukan"
        note = "Sistem menemukan istilah yang berpotensi relevan. Koder tetap harus menilai konteks, nilai pemeriksaan, waktu, dan kecukupan bukti."
    elif diagnosis_pages:
        status = "Diagnosis ditemukan, bukti pendukung belum teridentifikasi"
        note = "Diagnosis tertulis ditemukan, tetapi istilah bukti pada aturan pencarian tidak ditemukan. Periksa dokumen dan kemungkinan variasi istilah/OCR."
    else:
        status = "Perlu verifikasi manual"
        note = "Diagnosis atau bukti pendukung tidak berhasil dikenali secara tekstual. Ini tidak membuktikan diagnosis tidak didukung."
    return {"status": status, "details": hits, "pages": diagnosis_pages, "note": note, "terms": terms}

def medical_action_check(page_records):
    """Penyaringan istilah tindakan; bukan penilaian ketepatan klinis/indikasi."""
    dictionaries = {
        "Pemeriksaan penunjang": [
            "laboratorium", "hasil lab", "hemoglobin", "hematokrit", "leukosit", "trombosit",
            "gds", "gdp", "hba1c", "glukosa", "urinalisis", "kultur", "rontgen", "thorax",
            "radiologi", "usg", "ultrasonografi", "ct-scan", "ct scan", "mri", "ekg",
            "elektrokardiografi", "echocardiography", "ekokardiografi", "endoskopi", "spirometri"
        ],
        "Terapi obat": [
            "terapi obat", "pemberian obat", "obat diberikan", "resep", "farmasi", "antibiotik",
            "insulin", "metformin", "paracetamol", "parasetamol", "amoxicillin", "amoksisilin",
            "ceftriaxone", "omeprazole", "infus", "injeksi", "intravena", "oral", "tablet", "kapsul"
        ],
        # Nama prosedur tidak disimpulkan otomatis dari kata kunci dokumen.
        # Auditor mengisinya sendiri setelah meninjau bukti klinis/hasil penunjang.
        "Prosedur medis": []
    }
    results = {}
    for category, terms in dictionaries.items():
        hits = []
        for rec in page_records:
            txt = rec.get("Teks", "") or ""
            low = txt.lower()
            matched = [term for term in terms if term in low]
            if not matched:
                continue
            # Maksimal dua kutipan per halaman agar hasil tetap ringkas.
            for term in matched[:2]:
                pos = low.find(term)
                start, end = max(0, pos-110), min(len(txt), pos+220)
                snippet = re.sub(r"\s+", " ", txt[start:end]).strip()
                item = {"page": rec.get("Halaman", "-"), "term": term, "snippet": snippet,
                        "labels": rec.get("Identifikasi awal", "")}
                if not any(x["page"] == item["page"] and x["term"] == term for x in hits):
                    hits.append(item)
        results[category] = hits
    return results


def action_summary(action_results):
    lines = []
    for category, hits in action_results.items():
        if hits:
            lines.append(f"{category}: ditemukan {len(hits)} petunjuk tekstual.")
            for hit in hits:
                lines.append(f"Halaman {hit['page']} | {hit['term']}: {hit['snippet']}")
        else:
            if category == "Prosedur medis":
                lines.append("Prosedur medis: nama tindakan belum diisi auditor. Tinjau bukti klinis/hasil penunjang dan dokumen asli.")
            else:
                lines.append(f"{category}: belum teridentifikasi secara tekstual; periksa dokumen asli.")
    return "\n".join(lines)



def documentation_consistency_audit(cppt, resume, diagnosis, icd, evidence, actions):
    """Audit tekstual lintas semua kolom dokumen. Tidak menyimpulkan kebenaran klinis."""
    findings, checks = [], []
    diag = (diagnosis or "").strip()
    cppt_text, resume_text = cppt or "", resume or ""
    evidence_text, actions_text = evidence or "", actions or ""

    for label, text in [("CPPT", cppt_text), ("Resume medis", resume_text)]:
        if not diag:
            checks.append((f"Diagnosis pada {label}", "Belum dapat diperiksa", "Isi diagnosis akhir yang telah dikonfirmasi."))
            continue
        match, terms = find_diagnosis_in_text(diag, text)
        if match == "alias":
            checks.append((f"Diagnosis pada {label}", "Ditemukan (termasuk variasi istilah/singkatan)", "Periksa konteks, tanggal, dan apakah diagnosis merupakan diagnosis aktif/akhir."))
        elif match == "partial":
            checks.append((f"Diagnosis pada {label}", "Sebagian istilah ditemukan", "Periksa variasi istilah, singkatan, atau bagian dokumen yang belum terbaca."))
            findings.append(f"{label}: sebagian istilah diagnosis ditemukan ({', '.join(terms)}), tetapi belum cocok sebagai frasa/alias utuh. Perlu verifikasi.")
        else:
            checks.append((f"Diagnosis pada {label}", "Belum ditemukan setelah pencarian variasi istilah", "Periksa teks hasil ekstraksi/OCR dan bagian diagnosis pada dokumen asli; koreksi teks yang terbaca keliru."))
            findings.append(f"{label}: diagnosis belum ditemukan. Periksa apakah halaman/teks dokumen sudah dimasukkan dengan benar; status ini tidak membuktikan diagnosis salah.")

    # Bukti klinis: gabungkan kolom bukti dengan teks CPPT/resume agar tidak terlewat.
    evidence_sources = "\n".join([evidence_text, cppt_text, resume_text])
    evidence_terms = ["hasil", "pemeriksaan", "laboratorium", "radiologi", "gds", "gdp", "hba1c", "mmhg", "hemoglobin", "leukosit", "rontgen", "usg", "ekg", "kultur", "glukosa", "saturasi", "spo2", "suhu", "nadi", "tekanan darah"]
    evidence_hits = [t for t in evidence_terms if re.search(rf"(?<!\w){re.escape(t)}(?!\w)", evidence_sources.lower())]
    if evidence_hits:
        checks.append(("Bukti klinis", "Tersedia secara tekstual", "Istilah ditemukan: " + ", ".join(evidence_hits[:8]) + ". Tinjau nilai, satuan, waktu, dan relevansinya."))
    elif evidence_sources.strip():
        checks.append(("Bukti klinis", "Teks tersedia, tetapi bukti spesifik belum dikenali", "Periksa nilai pemeriksaan dan istilah lain pada dokumen sumber."))
        findings.append("Bukti klinis: teks ada, tetapi istilah bukti spesifik belum dikenali oleh aturan pencarian.")
    else:
        checks.append(("Bukti klinis", "Belum ditemukan", "Masukkan hasil pemeriksaan atau bukti klinis dari dokumen sumber."))
        findings.append("Bukti klinis belum tersedia pada teks yang dianalisis.")

    # Cari tindakan pada seluruh teks dokumen, bukan hanya kotak 'Tindakan medis'.
    all_text = "\n".join([cppt_text, resume_text, evidence_text, actions_text]).lower()
    categories = {
        "Pemeriksaan penunjang": ["laboratorium", "hasil lab", "darah lengkap", "hemoglobin", "leukosit", "trombosit", "gds", "gdp", "hba1c", "glukosa", "urinalisis", "urine", "kultur", "rontgen", "thorax", "foto dada", "radiologi", "usg", "ultrasonografi", "ct-scan", "ct scan", "mri", "ekg", "ecg", "elektrokardiografi", "echocardiography", "ekokardiografi", "spirometri"],
        "Terapi obat": ["metformin", "insulin", "amlodipine", "amlodipin", "captopril", "paracetamol", "parasetamol", "amoxicillin", "amoksisilin", "ceftriaxone", "omeprazole", "antibiotik", "analgesik", "obat diberikan", "pemberian obat", "terapi obat", "resep", "injeksi", "infus", "tablet", "kapsul"]
    }
    for category, terms in categories.items():
        hits = [term for term in terms if re.search(rf"(?<!\w){re.escape(term)}(?!\w)", all_text)]
        if hits:
            checks.append((category, "Petunjuk ditemukan di seluruh dokumen", "Istilah: " + ", ".join(hits[:8]) + ". Pastikan ada catatan pelaksanaan, waktu, hasil/dosis, dan sumbernya."))
        else:
            checks.append((category, "Belum teridentifikasi di seluruh teks", "Periksa kembali halaman PDF, hasil OCR, singkatan, dan catatan tindakan. Tidak ditemukan bukan berarti tindakan tidak dilakukan."))
            findings.append(f"{category}: belum teridentifikasi dalam seluruh teks yang dimasukkan; periksa dokumen asli dan hasil OCR.")

    if actions_text.strip():
        checks.append(("Prosedur medis", "Nama tindakan diisi oleh auditor", "Cocokkan nama tindakan yang dimasukkan dengan bukti klinis/hasil penunjang, tanggal, dan catatan pelaksanaan pada dokumen asli. Sistem tidak membaca atau menetapkan nama prosedur secara otomatis."))
    else:
        checks.append(("Prosedur medis", "Menunggu input auditor", "Tinjau bukti klinis/hasil penunjang yang teridentifikasi, lalu isi nama prosedur medis berdasarkan catatan pada dokumen asli. Bukti penunjang saja tidak otomatis membuktikan suatu prosedur telah dilakukan."))
        findings.append("Prosedur medis: nama tindakan belum diisi auditor setelah meninjau bukti klinis/hasil penunjang; periksa dokumen asli.")

    icd_result = validate_icd_diagnosis(diag, icd)
    checks.append(("Kesesuaian diagnosis dengan kode ICD-10", icd_result["status"], icd_result["reason"] + " " + icd_result["suggestion"]))
    if icd_result["status"] not in ("Sesuai dengan referensi lokal", "Sesuai istilah/sinonim lokal"):
        findings.append("Validasi ICD-10: " + icd_result["status"] + ". " + icd_result["reason"] + " " + icd_result["suggestion"])
    if not findings:
        findings.append("Tidak ditemukan masalah tekstual berdasarkan aturan pencarian. Verifikasi manual tetap diperlukan.")
    return checks, findings

def render_consistency_audit(cppt, resume, diagnosis, icd, evidence, actions):
    checks, findings = documentation_consistency_audit(cppt, resume, diagnosis, icd, evidence, actions)
    st.subheader('Audit kesesuaian dokumentasi')
    st.dataframe(pd.DataFrame(checks, columns=['Komponen audit','Hasil pemeriksaan','Saran tindak lanjut']), use_container_width=True, hide_index=True)
    st.markdown('**Temuan dan rekomendasi perbaikan**')
    for item in findings:
        st.write('• ' + item)
    st.caption('Pemeriksaan ICD-10 membandingkan diagnosis dengan master data lokal dan sinonim yang tersedia. Kemiripan istilah tidak dianggap cocok otomatis. Sistem tidak memvalidasi indikasi klinis, seluruh aturan tabular, atau menggantikan verifikasi coder/dokter.')
    return checks, findings


def calculate_two_scores(cppt, resume, primary_diag, primary_icd, secondary_diag, secondary_icd,
                         evidence, actions, action_code, action_source_text=""):
    """Dua skor risiko terpisah. Nilai tinggi berarti perlu perhatian lebih lanjut."""
    # Skor kelengkapan murni: hanya mengukur keberadaan/kecukupan dasar dokumen dan kolom wajib.
    completeness_score, completeness_findings = 0, []
    if not (cppt or "").strip():
        completeness_score += 25; completeness_findings.append("CPPT belum diisi.")
    elif len((cppt or "").strip()) < 80:
        completeness_score += 10; completeness_findings.append("CPPT relatif singkat; periksa kelengkapannya.")
    if not (resume or "").strip():
        completeness_score += 20; completeness_findings.append("Resume medis belum diisi.")
    elif len((resume or "").strip()) < 50:
        completeness_score += 8; completeness_findings.append("Resume medis relatif singkat; periksa kelengkapannya.")
    if not (primary_diag or "").strip():
        completeness_score += 20; completeness_findings.append("Diagnosis utama belum diisi.")
    if not (primary_icd or "").strip():
        completeness_score += 20; completeness_findings.append("Kode ICD-10 diagnosis utama belum diisi.")
    if not (evidence or "").strip():
        completeness_score += 15; completeness_findings.append("Bukti klinis/hasil penunjang belum dicantumkan.")
    completeness_score = min(100, completeness_score)
    completeness_category = "Risiko rendah" if completeness_score <= 30 else ("Risiko sedang" if completeness_score <= 60 else "Risiko tinggi")
    if not completeness_findings:
        completeness_findings = ["Elemen dasar dokumentasi terisi; tetap periksa isi dan mutu dokumentasi."]

    points, consistency_findings = 0, []
    secondary_diags = [x.strip() for x in (secondary_diag or "").splitlines() if x.strip()]
    secondary_codes = [x.strip() for x in (secondary_icd or "").splitlines() if x.strip()]
    diagnoses = [("Diagnosis utama", primary_diag or "")] + [(f"Diagnosis sekunder {i+1}", x) for i, x in enumerate(secondary_diags)]
    for label, diag in diagnoses:
        for doc_label, doc_text in [("CPPT", cppt or ""), ("Resume medis", resume or "")]:
            match, terms = find_diagnosis_in_text(diag, doc_text)
            if match == "alias":
                continue
            elif match == "partial":
                points += 7
                consistency_findings.append(f"{label} hanya ditemukan sebagian pada {doc_label}; cocokkan istilah dan konteks.")
            else:
                points += 14
                consistency_findings.append(f"{label} belum ditemukan pada {doc_label}; periksa hasil ekstraksi/OCR dan dokumen asli.")

    # Validasi kode setiap diagnosis terhadap master ICD-10.
    code_pairs = [("Diagnosis utama", primary_diag or "", primary_icd or "")]
    for i, diag in enumerate(secondary_diags):
        code = secondary_codes[i] if i < len(secondary_codes) else ""
        code_pairs.append((f"Diagnosis sekunder {i+1}", diag, code))
    if len(secondary_codes) > len(secondary_diags):
        points += 5 * (len(secondary_codes) - len(secondary_diags))
        consistency_findings.append("Jumlah kode ICD-10 sekunder lebih banyak daripada diagnosis sekunder; periksa pasangan diagnosis-kode.")
    for label, diag, code in code_pairs:
        if not diag.strip() and not code.strip():
            continue
        result = validate_icd_diagnosis(diag, code)
        status = result["status"]
        if status in ("Sesuai dengan referensi lokal", "Sesuai istilah/sinonim lokal"):
            pass
        elif status == "Tidak cocok dengan referensi lokal" or status == "Format kode tidak valid":
            points += 25
            consistency_findings.append(f"{label}: {status}. {result['reason']}")
        elif status == "Belum tersedia di master lokal":
            points += 8
            consistency_findings.append(f"{label}: kode belum tersedia di master lokal; perlu verifikasi manual, bukan otomatis salah.")
        elif status == "Kode belum diisi":
            points += 12
            consistency_findings.append(f"{label}: kode ICD-10 belum diisi.")
        else:
            points += 6
            consistency_findings.append(f"{label}: {status}. Perlu verifikasi coder.")

    # Bukti tekstual yang tidak terdeteksi ditandai sebagai kebutuhan verifikasi, bukan bukti diagnosis salah.
    all_clinical = "\n".join([cppt or "", resume or "", evidence or ""]).lower()
    evidence_terms = ["hasil", "pemeriksaan", "laboratorium", "radiologi", "gds", "gdp", "hba1c", "mmhg",
                      "hemoglobin", "leukosit", "rontgen", "usg", "ekg", "kultur", "glukosa", "saturasi", "spo2"]
    if (primary_diag or secondary_diag) and not any(re.search(rf"(?<!\w){re.escape(t)}(?!\w)", all_clinical) for t in evidence_terms):
        points += 8
        consistency_findings.append("Bukti klinis spesifik belum dikenali secara tekstual; periksa nilai dan konteks pada dokumen asli.")

    # Jika tindakan diisi sebagai hasil konfirmasi, cek apakah istilahnya juga muncul pada dokumen sumber.
    if (actions or "").strip():
        source = "\n".join([cppt or "", resume or "", evidence or "", action_source_text or ""]).lower()
        action_terms = [x.strip().lower() for x in re.split(r"[,;\n]", actions) if len(x.strip()) >= 4]
        unmatched = [x for x in action_terms if x not in source]
        if unmatched:
            points += min(12, 4 * len(unmatched))
            consistency_findings.append("Sebagian tindakan yang dikonfirmasi tidak ditemukan secara tekstual pada CPPT/resume/bukti: " + ", ".join(unmatched[:5]) + ". Periksa dokumen sumber.")
    # Kode tindakan ditampilkan terpisah, tetapi belum dinilai benar/salah tanpa master ICD-9-CM.
    if (action_code or "").strip():
        consistency_findings.append("Kode tindakan dicatat terpisah; belum divalidasi otomatis karena master ICD-9-CM belum tersedia.")

    consistency_score = min(100, points)
    consistency_category = "Risiko rendah" if consistency_score <= 20 else ("Risiko sedang" if consistency_score <= 50 else "Risiko tinggi")
    if not consistency_findings:
        consistency_findings = ["Tidak ditemukan ketidaksesuaian tekstual berdasarkan aturan yang tersedia. Verifikasi coder tetap diperlukan."]
    return (completeness_score, completeness_category, completeness_findings,
            consistency_score, consistency_category, consistency_findings)


def render_two_scores(completeness_score, completeness_category, consistency_score, consistency_category):
    left, right = st.columns(2)
    left.metric("Skor kelengkapan dokumentasi", f"{completeness_score}/100", completeness_category)
    right.metric("Skor ketidaksesuaian dokumentasi", f"{consistency_score}/100", consistency_category)
    st.caption("Kedua skor adalah indikator audit berbasis aturan. Skor ketidaksesuaian tinggi menunjukkan lebih banyak temuan yang perlu diverifikasi, bukan keputusan klinis.")


def risk_label(score, kind):
    score = int(score or 0)
    if kind == "completeness":
        return "Risiko rendah" if score <= 30 else ("Risiko sedang" if score <= 60 else "Risiko tinggi")
    return "Risiko rendah" if score <= 20 else ("Risiko sedang" if score <= 50 else "Risiko tinggi")


def migrate_legacy_audits():
    """Sinkronkan rekam audit lama ke struktur baru dan hitung ulang kedua skor."""
    with connect() as c:
        rows = c.execute("SELECT * FROM audits ORDER BY id").fetchall()
        visit_counts = {}
        for row in rows:
            patient_code = (row["patient"] or "PASIEN").strip()
            key = patient_code.upper()
            visit_counts[key] = visit_counts.get(key, 0) + 1
            visit_no = row["visit_number"] or visit_counts[key]
            visit_id = row["visit_id"] or f"{re.sub(r'[^A-Za-z0-9_-]+', '', patient_code).upper() or 'PASIEN'}-K{int(visit_no):02d}"
            primary_diag = (row["diagnosis_primary"] or row["diagnosis"] or "").strip()
            primary_icd = (row["icd_primary"] or row["icd"] or "").strip()
            secondary_diag = row["diagnosis_secondary"] or ""
            secondary_icd = row["icd_secondary"] or ""
            action_name = row["action_name"] or row["actions"] or ""
            action_code = row["action_code"] or ""
            (comp, comp_cat, comp_findings, cons, cons_cat, cons_findings) = calculate_two_scores(
                row["cppt"] or "", row["resume"] or "", primary_diag, primary_icd,
                secondary_diag, secondary_icd, row["evidence"] or "", action_name,
                action_code, "")
            combined_findings = list(dict.fromkeys((row["findings"] or "").splitlines() + comp_findings + cons_findings))
            c.execute("""UPDATE audits SET diagnosis_primary=?,icd_primary=?,diagnosis_secondary=?,icd_secondary=?,
                action_name=?,action_code=?,visit_id=?,visit_number=?,completeness_score=?,consistency_score=?,
                consistency_category=?,score=?,category=?,findings=? WHERE id=?""",
                (primary_diag, primary_icd, secondary_diag, secondary_icd, action_name, action_code,
                 visit_id, visit_no, comp, cons, cons_cat, comp, comp_cat, "\n".join(combined_findings), row["id"]))

# Jalankan migrasi sekali per sesi aplikasi; data lama tetap dipertahankan, hanya diselaraskan.
if "_legacy_audits_migrated" not in st.session_state:
    migrate_legacy_audits()
    st.session_state["_legacy_audits_migrated"] = True


def data():
    with connect() as c: return pd.read_sql_query("SELECT * FROM audits ORDER BY id DESC",c)

col_kiri, col_tengah, col_kanan = st.columns([1, 2, 1])

with col_tengah:
    # Mengatur jarak dari bagian atas
    st.write("")
    st.write("")
    st.write("")

col_logo, col_judul = st.columns([1, 12])

with col_logo:
    st.image("logo/Logo_CDG.png", width=100)

with col_judul:
    st.title("CodeGuard")

st.warning("DEMO: gunakan data dummy/anonymized. Validasi kode membandingkan diagnosis dengan master lokal yang tersedia; bukan pengganti indeks/tabular resmi atau keputusan coder.")


# =========================
# PROFIL DAN PENGATURAN AKUN
# =========================

username = st.session_state.get("username", "admin")
full_name = st.session_state.get("full_name", "Admin")
job_title = st.session_state.get("job_title", "Administrator")

# Membuat inisial profil
name_parts = full_name.strip().split()

if len(name_parts) >= 2:
    initials = name_parts[0][0] + name_parts[1][0]
else:
    initials = full_name[:2]

initials = initials.upper()

st.markdown("""
<style>
/* Tombol Pengaturan Akun */
div[data-testid="stPopover"] button {
    background-color: #167D8D !important;
    color: white !important;
    border: none !important;
}

/* Saat kursor diarahkan */
div[data-testid="stPopover"] button:hover {
    background-color: #126674 !important;
    color: white !important;
}

/* Ikon dan tulisan */
div[data-testid="stPopover"] button p {
    color: white !important;
}
</style>
""", unsafe_allow_html=True)

with st.sidebar:
    col_kiri, col_tengah, col_kanan = st.columns([1, 4, 1])
    with col_tengah:
        col_logo, col_nama = st.columns(
            [1, 2],
            vertical_alignment="center"
        )

    col_logo, col_title = st.columns([1, 3])

with col_logo:
    st.image("logo/Logo_CDG.png", width=75)

with col_title:
    st.markdown("## CodeGuard")

    # Profil pengguna
    st.markdown(
        f"""
        <div style="
            display:flex;
            align-items:center;
            gap:12px;
            padding:12px 4px;
            width:100%;
        ">
            <div style="
                width:54px;
                height:54px;
                min-width:54px;
                border-radius:50%;
                background:#2563EB;
                color:white;
                display:flex;
                align-items:center;
                justify-content:center;
                font-weight:bold;
                font-size:16px;
            ">
                {initials}
            </div>
             <div style="min-width:0; text-align:left;">
                <div style="
                    color:#FFFFFF;
                    font-weight:700;
                    font-size:14px;
                ">{full_name}</div>
                <div style="color:#CBD5E1;font-size:12px;">{job_title}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    # Menu pengaturan akun
    with st.popover("⚙️ Pengaturan Akun", use_container_width=True):

        st.markdown("### Pengaturan Akun")

        if st.button("👤 Profil Pengguna", use_container_width=True):
            st.session_state["account_page"] = "Profil Pengguna"
            st.rerun()

        if st.button("🔒 Ganti Kata Sandi", use_container_width=True):
            st.session_state["account_page"] = "Ganti Kata Sandi"
            st.rerun()

        st.divider()

        if st.button("🚪 Logout", use_container_width=True):
            st.session_state.authenticated = False
            st.session_state.pop("username", None)
            st.session_state.pop("full_name", None)
            st.session_state.pop("job_title", None)
            st.session_state.pop("account_page", None)
            st.rerun()

# =========================
# MENU NAVIGASI SIDEBAR
# =========================

menu_items = [
    ("Dashboard", ":material/dashboard:"),
    ("Scan Berkas RM", ":material/document_scanner:"),
    ("Input Data & Analisis", ":material/edit_note:"),
    ("Verifikasi Coder", ":material/fact_check:"),
    ("Riwayat Audit", ":material/history:"),
    ("Master ICD-10", ":material/database:")
]

if "current_page" not in st.session_state:
    st.session_state.current_page = "Dashboard"

with st.sidebar:
    st.markdown("### MENU")

    for menu_name, menu_icon in menu_items:
        if st.button(
            menu_name,
            key=f"menu_{menu_name}",
            icon=menu_icon,
            use_container_width=True,
            type="primary" if st.session_state.current_page == menu_name else "secondary"
        ):
            st.session_state.current_page = menu_name
            st.session_state.pop("account_page", None)
            st.rerun()

page = st.session_state.get(
    "account_page",
    st.session_state.current_page
)

# Menyimpan status tampilan dokumen
if "show_pdf_view" not in st.session_state:
    st.session_state.show_pdf_view = False

    # =========================
# HALAMAN PROFIL PENGGUNA
# =========================

if page == "Profil Pengguna":

    st.title("👤 Profil Pengguna")
    st.caption("Informasi akun pengguna CodeGuard.")

    with connect() as c:
        account = c.execute(
            "SELECT * FROM app_users WHERE username=?",
            (st.session_state.username,)
        ).fetchone()

    if account:

        with st.form("profile_form"):

            st.text_input(
                "Username",
                value=account["username"],
                disabled=True
            )

            name = st.text_input(
                "Nama Lengkap",
                value=account["full_name"] or ""
            )

            job = st.text_input(
                "Jabatan",
                value=account["job_title"] or ""
            )

            save_profile = st.form_submit_button(
                "💾 Simpan Perubahan Profil",
                type="primary",
                use_container_width=True
            )

        if save_profile:

            if not name.strip() or not job.strip():
                st.error("Nama lengkap dan jabatan wajib diisi.")

            else:
                with connect() as c:
                    c.execute(
                        """
                        UPDATE app_users
                        SET full_name=?, job_title=?
                        WHERE username=?
                        """,
                        (
                            name.strip(),
                            job.strip(),
                            st.session_state.username
                        )
                    )

                st.session_state.full_name = name.strip()
                st.session_state.job_title = job.strip()

                st.success("Profil berhasil diperbarui.")
                st.rerun()

    if st.button("← Kembali ke Dashboard"):
        st.session_state.pop("account_page", None)
        st.session_state.current_page = "Dashboard"
        st.rerun()


# =========================
# HALAMAN GANTI KATA SANDI
# =========================

elif page == "Ganti Kata Sandi":

    st.title("🔒 Ganti Kata Sandi")
    st.caption("Perbarui kata sandi akun CodeGuard.")

    with st.form("change_password_form"):

        old_password = st.text_input(
            "Kata Sandi Lama",
            type="password"
        )

        new_password = st.text_input(
            "Kata Sandi Baru",
            type="password"
        )

        confirm_password = st.text_input(
            "Konfirmasi Kata Sandi Baru",
            type="password"
        )

        submit_password = st.form_submit_button(
            "Simpan Kata Sandi",
            type="primary",
            use_container_width=True
        )

    if submit_password:

        if not old_password or not new_password or not confirm_password:
            st.error("Semua kolom wajib diisi.")

        elif not verify_password(
            old_password,
            get_user_password(st.session_state.username)
        ):
            st.error("Kata sandi lama tidak sesuai.")

        elif len(new_password) < 8:
            st.error("Kata sandi baru minimal 8 karakter.")

        elif new_password != confirm_password:
            st.error("Konfirmasi kata sandi baru tidak sama.")

        elif old_password == new_password:
            st.error("Kata sandi baru harus berbeda dari kata sandi lama.")

        else:

            with connect() as c:
                c.execute(
                    "UPDATE app_users SET password_hash=? WHERE username=?",
                    (
                        hash_password(new_password),
                        st.session_state.username
                    )
                )

            st.success("Kata sandi berhasil diperbarui!")

    if st.button("← Kembali ke Dashboard"):
        st.session_state.pop("account_page", None)
        st.session_state.current_page = "Dashboard"
        st.rerun()


# =========================
# DASHBOARD
# =========================

elif page == "Dashboard":
    d=data(); n=len(d)
    a,b,c,e,f=st.columns(5)
    a.metric("Total audit",n)
    for col,cat in zip([b,c,e],["Risiko rendah","Risiko sedang","Risiko tinggi"]):
        col.metric(cat,int((d.category==cat).sum()) if n else 0)
    f.metric("Menunggu verifikasi",int((d.status=="Menunggu verifikasi").sum()) if n else 0)
    if n:
        st.subheader("Distribusi risiko");st.bar_chart(d.category.value_counts())
        st.subheader("Audit terbaru")
        display_cols=[x for x in ["rm","patient","visit_id","visit_number","service_date","diagnosis_primary","icd_primary","completeness_score","consistency_score","status"] if x in d.columns]
        st.dataframe(d[display_cols],use_container_width=True,hide_index=True)
    else: st.info("Belum ada data. Tambahkan melalui Input Data & Analisis.") 

elif page=="Scan Berkas RM":
    st.subheader("Scan dan Audit Berkas Rekam Medis")
    st.caption("Unggah satu PDF gabungan. Sistem membaca seluruh halaman, mengelompokkan dokumen secara awal, lalu membantu menyiapkan bahan audit.")
    st.info("Gunakan hanya PDF dummy atau yang telah dianonimkan. Hasil OCR dan identifikasi dokumen wajib diperiksa manusia.")
    uploaded = st.file_uploader("Unggah satu berkas rekam medis (PDF). Pilih PDF lain untuk mengganti berkas.", type=["pdf"], accept_multiple_files=False, key="scan_pdf")
    if uploaded:
        st.button("Hapus berkas yang dipilih", key="delete_scan_pdf", on_click=lambda: st.session_state.pop("scan_pdf", None))
        if uploaded.size > 20 * 1024 * 1024:
            st.error("Ukuran PDF melebihi batas 20 MB. Kompres atau pecah dokumen terlebih dahulu.")
        else:
            try:
                
                import fitz
                pdf_bytes = uploaded.getvalue()

                # =================================
                # VIEW DOKUMEN PDF
                # =================================
                st.divider()
                col_view, col_name = st.columns([1, 2])

                with col_view:
                    if st.button(
                        "View Dokumen",
                        key="open_pdf_view"
                    ):
                        st.session_state.show_pdf_view = True

                with col_name:
                    st.caption(f"Berkas: {uploaded.name}")

                
                if st.session_state.show_pdf_view:
                    st.subheader("View Dokumen Rekam Medis")

                    # Tampilkan PDF menggunakan komponen Streamlit
                    try:
                        st.pdf(pdf_bytes, height=700)

                    except AttributeError:
                        st.warning(
                            "Komponen PDF belum tersedia pada versi Streamlit ini."
                        )

                        st.download_button(
                            "Buka / Unduh Dokumen PDF",
                            data=pdf_bytes,
                            file_name=uploaded.name,
                            mime="application/pdf"
                        )

                    if st.button(
                        "← Kembali ke Scan Berkas RM",
                        key="close_pdf_view"
                    ):
                        st.session_state.show_pdf_view = False
                        st.rerun()

                st.divider()

                # LANJUTKAN PROSES PEMBACAAN PDF
                doc = fitz.open(
                    stream=pdf_bytes,
                    filetype="pdf"
                )

                st.write(f"**Nama berkas:** {uploaded.name}  |  **Jumlah halaman:** {len(doc)}")
                if len(doc) > 150:
                    st.warning("PDF lebih dari 150 halaman. Pemrosesan mungkin membutuhkan waktu lebih lama.")
                page_records = []
                all_text = []
                ocr_pages = []
                with st.spinner("Membaca halaman PDF..."):
                    for page_no, page_obj in enumerate(doc, start=1):
                        text_page = page_obj.get_text("text").strip()
                        used_ocr = False
                        if len(text_page) < 30:
                            try:
                                import pytesseract
                                from PIL import Image
                                pix = page_obj.get_pixmap(matrix=fitz.Matrix(2, 2), alpha=False)
                                image = Image.open(io.BytesIO(pix.tobytes("png")))
                                text_page = pytesseract.image_to_string(image, lang="ind+eng").strip()
                                used_ocr = True
                                ocr_pages.append(page_no)
                            except Exception:
                                text_page = text_page or "[Teks tidak terbaca. OCR belum tersedia atau Tesseract belum terpasang.]"
                        low = text_page.lower()
                        labels = []
                        patterns = {
                            "CPPT": ["cppt", "catatan perkembangan pasien", "soap", "subjektif", "objektif", "asesmen", "assessment", "planning", "s:", "o:", "a:", "p:", "keluhan", "pemeriksaan fisik", "instruksi dokter", "perkembangan pasien"],
                            "Resume medis": ["resume medis", "resume pasien", "resume", "ringkasan pulang", "ringkasan medis", "keadaan waktu pulang", "diagnosis utama", "diagnosis sekunder", "diagnosis akhir", "diagnosis keluar", "keadaan keluar", "cara keluar", "kondisi pulang"],
                            "Laboratorium": ["laboratorium", "hasil pemeriksaan", "hemoglobin", "hematokrit", "leukosit", "trombosit", "glukosa", "gula darah", "gds", "gdp", "hba1c", "urinalisis", "kultur"],
                            "Radiologi": ["radiologi", "rontgen", "thorax", "ultrasonografi", "usg", "ct-scan", "ct scan", "mri"],
                            "Pemeriksaan penunjang": ["ekg", "ecg", "elektrokardiografi", "echocardiography", "ekokardiografi", "spirometri", "hasil lab", "hasil radiologi", "saturasi", "spo2"],
                            "Diagnosis/koding": ["diagnosis", "diagnosa", "icd-10", "kode diagnosis"],
                            "Laporan operasi": ["laporan operasi", "prosedur operasi", "operator", "anestesi"],
                            "Terapi obat": ["terapi obat", "pemberian obat", "resep", "antibiotik", "insulin", "infus", "injeksi"],
                        }
                        for label, words in patterns.items():
                            if any(word in low for word in words):
                                labels.append(label)
                        if not labels:
                            labels = ["Belum teridentifikasi"]
                        page_records.append({"Halaman": page_no, "Identifikasi awal": ", ".join(labels), "Teks": text_page, "OCR": used_ocr})
                        all_text.append(f"\n[HALAMAN {page_no} | {', '.join(labels)}]\n{text_page}")
                doc.close()
                combined = "\n".join(all_text)
                st.success(f"Pembacaan selesai: {len(page_records)} halaman diproses.")
                if ocr_pages:
                    st.warning(f"OCR digunakan pada halaman: {', '.join(map(str, ocr_pages))}. Periksa kembali hasil pengenalan teks.")
                else:
                    st.caption("Seluruh halaman terbaca sebagai teks digital; OCR tidak diperlukan.")
                summary = pd.DataFrame([{k:v for k,v in p.items() if k not in ["Teks","OCR"]} for p in page_records])
                st.markdown("**Identifikasi awal per halaman**")
                st.dataframe(summary, use_container_width=True, hide_index=True)
                with st.expander("Lihat teks hasil pembacaan seluruh halaman"):
                    for p in page_records:
                        st.markdown(f"**Halaman {p['Halaman']} — {p['Identifikasi awal']}**")
                        st.text_area(f"Teks halaman {p['Halaman']}", p["Teks"], height=130, key=f"scan_page_{p['Halaman']}")
                # Group pages by keyword-based classification; overlapping pages can appear in multiple groups.
                groups = {name: [] for name in ["CPPT", "Resume medis", "Bukti klinis/hasil penunjang", "Tindakan medis"]}
                for p in page_records:
                    labels = p["Identifikasi awal"]
                    if "CPPT" in labels: groups["CPPT"].append(p)
                    if "Resume medis" in labels: groups["Resume medis"].append(p)
                    if any(x in labels for x in ["Laboratorium", "Radiologi", "Pemeriksaan penunjang"]): groups["Bukti klinis/hasil penunjang"].append(p)
                    if any(x in labels for x in ["Terapi obat", "Laporan operasi"]): groups["Tindakan medis"].append(p)
                def group_text(items):
                    return "\n\n".join(f"[Halaman {p['Halaman']}]\n{p['Teks']}" for p in items)
                cppt_scan = group_text(groups["CPPT"])
                resume_scan = group_text(groups["Resume medis"])
                evidence_scan = group_text(groups["Bukti klinis/hasil penunjang"])
                actions_scan = group_text(groups["Tindakan medis"])
                st.markdown("**Periksa hasil pengelompokan sebelum analisis**")
                with st.form("scan_audit_form"):
                    rm_scan = st.text_input("Nomor RM (kode dummy)")
                    patient_scan = st.text_input("Kode pasien")
                    date_scan = st.date_input("Tanggal pelayanan", date.today(), key="scan_date")
                    cppt_edit = st.text_area("CPPT teridentifikasi (dapat dikoreksi)", cppt_scan, height=160)
                    resume_edit = st.text_area("Resume medis teridentifikasi (dapat dikoreksi)", resume_scan, height=120)
                    st.markdown("**Diagnosis utama**")
                    diagnosis_primary_scan = st.text_input("Nama diagnosis utama", placeholder="Contoh: Diabetes melitus tipe 2")
                    icd_primary_scan = st.text_input("Kode ICD-10 diagnosis utama", placeholder="Contoh: E11.9")
                    st.markdown("**Diagnosis sekunder (opsional)**")
                    diagnosis_secondary_scan = st.text_area("Nama diagnosis sekunder (satu diagnosis per baris)", height=75, placeholder="Contoh: Hipertensi\nContoh: Anemia")
                    icd_secondary_scan = st.text_area("Kode ICD-10 sekunder (urutannya mengikuti diagnosis; satu kode per baris)", height=75, placeholder="Contoh: I10\nContoh: D64.9")
                    evidence_edit = st.text_area("Bukti klinis/hasil penunjang teridentifikasi (dapat dikoreksi)", evidence_scan, height=150, help="Tinjau hasil laboratorium, radiologi, dan pemeriksaan penunjang yang ditemukan sistem. Cocokkan dengan halaman PDF asli.")
                    st.markdown("**Input tindakan/prosedur oleh auditor**")
                    st.caption("Gunakan bukti klinis/hasil penunjang di atas sebagai petunjuk peninjauan. Nama prosedur tidak dibaca otomatis oleh sistem. Auditor harus memastikan tindakan benar-benar tercatat dilakukan pada dokumen asli.")
                    action_name_scan = st.text_area("Nama tindakan/prosedur yang dikonfirmasi auditor (satu tindakan per baris)", "", height=100, placeholder="Contoh: pemasangan infus\nContoh: pemeriksaan EKG — isi hanya jika tercatat dilakukan")
                    action_code_scan = st.text_area("Kode tindakan (ICD-9-CM; diisi setelah nama tindakan diverifikasi)", height=75, placeholder="Contoh: kode ICD-9-CM sesuai tindakan yang diverifikasi")
                    scan_submit = st.form_submit_button("Analisis dan simpan hasil audit", type="primary")
                if scan_submit:
                    if not rm_scan.strip() or not patient_scan.strip():
                        st.error("Nomor RM dan kode pasien dummy wajib diisi.")
                    else:
                        # Identifikasi kesesuaian diagnosis dengan bukti klinis dari halaman PDF.
                        diagnosis_scan, icd_scan = diagnosis_primary_scan, icd_primary_scan
                        evidence_check = diagnosis_evidence_check(diagnosis_scan, page_records)
                        action_records = list(page_records)
                        if action_name_scan.strip():
                            action_records.append({"Halaman": "Input/koreksi pengguna", "Identifikasi awal": "Teks tindakan yang dikoreksi", "Teks": action_name_scan})
                        action_results = medical_action_check(action_records)
                        manual_procedures = [x.strip() for x in action_name_scan.splitlines() if x.strip()]
                        action_results["Prosedur medis"] = [
                            {"page": "Input auditor", "term": name, "snippet": "Nama tindakan dimasukkan manual oleh auditor; cocokkan dengan catatan pelaksanaan pada dokumen asli.", "labels": "Konfirmasi manual"}
                            for name in manual_procedures
                        ]
                        actions_text = action_name_scan.strip() or action_summary(action_results)
                        (completeness_score, completeness_cat, completeness_findings,
                         consistency_score, consistency_cat, consistency_findings2) = calculate_two_scores(
                            cppt_edit, resume_edit, diagnosis_primary_scan, icd_primary_scan,
                            diagnosis_secondary_scan, icd_secondary_scan, evidence_edit, action_name_scan, action_code_scan, combined)
                        # Kolom legacy diagnosis/icd menyimpan diagnosis/kode utama agar riwayat lama tetap kompatibel.
                        findings = completeness_findings
                        source_findings = []
                        source_findings.append("Analisis diagnosis-bukti: " + evidence_check["status"] + ".")
                        source_findings.append("Analisis tindakan medis:\n" + action_summary(action_results))
                        for hit in evidence_check["details"]:
                            source_findings.append(f"Bukti potensial halaman {hit['page']}: istilah {', '.join(hit['terms'])} — {hit['snippet']}")
                        if evidence_check["pages"]:
                            source_findings.append("Diagnosis ditemukan pada halaman: " + ", ".join(map(str, evidence_check["pages"])) + ".")
                        if not groups["CPPT"]: source_findings.append("CPPT tidak teridentifikasi otomatis; periksa seluruh halaman.")
                        if not groups["Resume medis"]: source_findings.append("Resume medis tidak teridentifikasi otomatis; periksa seluruh halaman.")
                        if not groups["Bukti klinis/hasil penunjang"]: source_findings.append("Bukti klinis/hasil penunjang tidak teridentifikasi otomatis; periksa seluruh halaman.")
                        if ocr_pages: source_findings.append("Sebagian halaman dibaca dengan OCR; cocokkan hasil teks dengan gambar asli.")
                        consistency_checks, consistency_findings = documentation_consistency_audit(cppt_edit,resume_edit,diagnosis_scan,icd_scan,evidence_edit,action_name_scan)
                        full_findings = source_findings + findings + ["Audit kesesuaian: " + x[0] + " — " + x[1] for x in consistency_checks] + consistency_findings + consistency_findings2
                        with connect() as c:
                            visit_id, visit_number = make_visit_identity(c, patient_scan)
                            c.execute("""INSERT INTO audits(rm,patient,service_date,cppt,resume,diagnosis,icd,evidence,actions,score,category,findings,created,
                            diagnosis_primary,icd_primary,diagnosis_secondary,icd_secondary,action_name,action_code,completeness_score,consistency_score,consistency_category,visit_id,visit_number)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            (rm_scan,patient_scan,date_scan.isoformat(),cppt_edit,resume_edit,diagnosis_scan,icd_scan,evidence_edit,action_name_scan,completeness_score,completeness_cat,"\n".join(full_findings),datetime.now().isoformat(timespec="seconds"),
                             diagnosis_primary_scan,icd_primary_scan,diagnosis_secondary_scan,icd_secondary_scan,action_name_scan,action_code_scan,completeness_score,consistency_score,consistency_cat,visit_id,visit_number))
                        st.success("Hasil audit dari PDF berhasil disimpan.")
                        st.write("ID kunjungan:", visit_id, f"(kunjungan ke-{visit_number})")
                        render_two_scores(completeness_score, completeness_cat, consistency_score, consistency_cat)
                        st.write("Temuan:")
                        for item in full_findings: st.write("- " + item)
                        st.subheader("Analisis kesesuaian diagnosis dengan bukti klinis")
                        st.write("**Status:** " + evidence_check["status"])
                        st.caption(evidence_check["note"])
                        if evidence_check["details"]:
                            for hit in evidence_check["details"]:
                                st.markdown(f"**Halaman {hit['page']}** · {hit['labels']}")
                                st.write("Istilah ditemukan: " + ", ".join(hit["terms"]))
                                st.code(hit["snippet"] or "Potongan teks tidak tersedia")
                        else:
                            st.warning("Belum ditemukan potongan bukti tekstual yang cocok. Periksa halaman PDF asli secara manual.")
                        st.subheader("Analisis tindakan medis")
                        for category, hits in action_results.items():
                            with st.expander(f"{category} — {len(hits)} petunjuk ditemukan", expanded=True):
                                if hits:
                                    for hit in hits:
                                        st.markdown(f"**Halaman {hit['page']}** · istilah: `{hit['term']}`")
                                        st.caption(hit["labels"])
                                        st.code(hit["snippet"] or "Kutipan tidak tersedia")
                                else:
                                    st.warning("Belum teridentifikasi secara tekstual. Ini tidak berarti tindakan tidak dilakukan; periksa dokumen asli.")
                        st.info("Analisis tindakan merupakan pencarian kata kunci pada dokumen, bukan penilaian indikasi, ketepatan terapi, atau validasi kode ICD-9-CM. Koder/tenaga klinis harus memeriksa konteks, dosis, waktu, pelaksana, dan dokumentasi sumber.")
                        render_consistency_audit(cppt_edit,resume_edit,diagnosis_primary_scan,icd_primary_scan,evidence_edit,action_name_scan)
                        st.info("Pemeriksaan ini adalah pencarian istilah berbasis aturan, bukan pemahaman klinis AI dan bukan validasi kode ICD-10 penuh. Temuan potensial tidak membuktikan diagnosis benar atau salah. Koder harus memeriksa PDF asli, konteks klinis, dan pedoman pengodean.")
            except Exception as e:
                st.error(f"PDF belum dapat diproses: {e}")
                st.caption("Pastikan file PDF tidak rusak. Untuk PDF hasil scan, pasang Tesseract OCR dan bahasa Indonesia (ind) agar pembacaan OCR dapat digunakan.")

elif page=="Input Data & Analisis":
    st.subheader("Input data rekam medis")
    with st.form("input"):
        x,y=st.columns(2)
        rm=x.text_input("Nomor RM (kode dummy)", key="input_rm")
        patient=y.text_input("Kode pasien", key="input_patient", placeholder="Contoh: P001")
        dt=st.date_input("Tanggal pelayanan",date.today(), key="input_date")
        cppt=st.text_area("CPPT",height=130, key="input_cppt")
        resume=st.text_area("Resume medis",height=100, key="input_resume")
        st.markdown("**Diagnosis utama**")
        diagnosis_primary=st.text_input("Nama diagnosis utama", key="input_diag_primary", placeholder="Contoh: Diabetes melitus tipe 2")
        icd_primary=st.text_input("Kode ICD-10 diagnosis utama", key="input_icd_primary", placeholder="Contoh: E11.9")
        st.markdown("**Diagnosis sekunder (opsional)**")
        diagnosis_secondary=st.text_area("Nama diagnosis sekunder (satu diagnosis per baris)",height=75, key="input_diag_secondary", placeholder="Contoh: Hipertensi\nContoh: Anemia")
        icd_secondary=st.text_area("Kode ICD-10 sekunder (urutannya mengikuti diagnosis; satu kode per baris)",height=75, key="input_icd_secondary", placeholder="Contoh: I10\nContoh: D64.9")
        evidence=st.text_area("Bukti klinis / hasil pemeriksaan penunjang",height=110, key="input_evidence", help="Masukkan atau koreksi hasil pemeriksaan yang menjadi petunjuk untuk meninjau tindakan pada dokumen asli.")
        st.markdown("**Input tindakan/prosedur oleh auditor**")
        st.caption("Nama prosedur tidak dibaca otomatis. Auditor mengisi nama tindakan setelah mencocokkan bukti klinis/hasil penunjang dengan catatan pelaksanaan pada dokumen asli.")
        action_name=st.text_area("Nama tindakan/prosedur yang dikonfirmasi auditor (satu tindakan per baris)",height=90, key="input_action_name", placeholder="Contoh: pemasangan infus\nContoh: pemeriksaan EKG — isi hanya jika tercatat dilakukan")
        action_code=st.text_area("Kode tindakan (ICD-9-CM; diisi setelah nama tindakan diverifikasi)",height=75, key="input_action_code", placeholder="Contoh: kode ICD-9-CM sesuai tindakan yang diverifikasi")
        submit=st.form_submit_button("Analisis dan simpan",type="primary")
        clear=st.form_submit_button("Kosongkan form", on_click=clear_input_form)
    if submit:
        if not rm.strip() or not patient.strip(): st.error("Nomor RM dan kode pasien wajib diisi.")
        else:
            (completeness_score, completeness_cat, completeness_findings,
             consistency_score, consistency_cat, consistency_findings2) = calculate_two_scores(
                cppt,resume,diagnosis_primary,icd_primary,diagnosis_secondary,icd_secondary,evidence,action_name,action_code)
            checks, consistency_findings = documentation_consistency_audit(cppt,resume,diagnosis_primary,icd_primary,evidence,action_name)
            all_findings = completeness_findings + ["Audit kesesuaian: " + x[0] + " — " + x[1] for x in checks] + consistency_findings + consistency_findings2
            with connect() as c:
                visit_id, visit_number = make_visit_identity(c, patient)
                c.execute("""INSERT INTO audits(rm,patient,service_date,cppt,resume,diagnosis,icd,evidence,actions,score,category,findings,created,
                diagnosis_primary,icd_primary,diagnosis_secondary,icd_secondary,action_name,action_code,completeness_score,consistency_score,consistency_category,visit_id,visit_number)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (rm,patient,dt.isoformat(),cppt,resume,diagnosis_primary,icd_primary,evidence,action_name,completeness_score,completeness_cat,"\n".join(dict.fromkeys(all_findings)),datetime.now().isoformat(timespec="seconds"),
                 diagnosis_primary,icd_primary,diagnosis_secondary,icd_secondary,action_name,action_code,completeness_score,consistency_score,consistency_cat,visit_id,visit_number))
            st.success("Data tersimpan dan dua jenis skor audit selesai dihitung.")
            render_two_scores(completeness_score, completeness_cat, consistency_score, consistency_cat)
            st.markdown("**Ringkasan data yang diaudit**")
            st.write("ID kunjungan:", visit_id, f"(kunjungan ke-{visit_number})")
            st.write("Diagnosis utama:", diagnosis_primary or "-")
            st.write("Kode ICD-10 utama:", icd_primary or "-")
            st.write("Diagnosis sekunder:", diagnosis_secondary or "-")
            st.write("Kode ICD-10 sekunder:", icd_secondary or "-")
            st.write("Nama tindakan:", action_name or "-")
            st.write("Kode tindakan:", action_code or "-")
            render_consistency_audit(cppt,resume,diagnosis_primary,icd_primary,evidence,action_name)
            st.markdown("**Temuan skor ketidaksesuaian**")
            for item in consistency_findings2: st.write("- " + item)
            st.info("Hasil validasi ICD-10 menggunakan master lokal. Pastikan master sesuai versi resmi rumah sakit; keputusan akhir tetap pada coder.")

elif page=="Verifikasi Coder":
    d=data()
    if d.empty: st.info("Belum ada data audit.")
    else:
        def option_label(r):
            comp = r.completeness_score if pd.notna(r.completeness_score) else r.score
            cons = r.consistency_score if pd.notna(r.consistency_score) else 0
            comp_label = risk_label(comp, "completeness")
            cons_label = risk_label(cons, "consistency")
            return f'ID {r.id} | {r.rm} | {r.patient} | Kelengkapan: {comp_label} | Ketidaksesuaian: {cons_label}'
        opts={option_label(r):int(r.id) for r in d.itertuples()}
        key=st.selectbox("Pilih data (menampilkan dua tingkat risiko)",list(opts)); aid=opts[key]
        with connect() as c: r=c.execute("SELECT * FROM audits WHERE id=?",(aid,)).fetchone()
        if r["completeness_score"] is not None or r["consistency_score"] is not None:
            comp_score = r["completeness_score"] if r["completeness_score"] is not None else r["score"]
            cons_score = r["consistency_score"] if r["consistency_score"] is not None else 0
            render_two_scores(comp_score, risk_label(comp_score, "completeness"), cons_score, risk_label(cons_score, "consistency"))
            st.caption("Label risiko pada pilihan data sekarang menampilkan kedua skor: kelengkapan dokumentasi dan ketidaksesuaian dokumentasi.")
        else:
            st.metric("Skor lama (kelengkapan)",f'{r["score"]}/100')
        st.write("ID kunjungan:",r["visit_id"] or "-", f"(kunjungan ke-{r['visit_number']})" if r["visit_number"] else "")
        st.write("Diagnosis utama:",r["diagnosis_primary"] or r["diagnosis"] or "-")
        st.write("Kode ICD-10 utama:",r["icd_primary"] or r["icd"] or "-")
        st.write("Diagnosis sekunder:",r["diagnosis_secondary"] or "-")
        st.write("Kode ICD-10 sekunder:",r["icd_secondary"] or "-")
        st.write("Nama tindakan:",r["action_name"] or r["actions"] or "-")
        st.write("Kode tindakan:",r["action_code"] or "-")
        st.write("Temuan:")
        findings_list = (r["findings"] or "").splitlines()
        if findings_list:
            for v in findings_list:
                st.write("- " + v)
        else:
            st.info("Belum ada temuan.")        
        with st.expander("Lihat CPPT, resume, dan bukti"):
            st.write("CPPT:", r["cppt"] or "-")
            st.write("Resume:", r["resume"] or "-")
            st.write("Bukti:", r["evidence"] or "-")
            st.write("Tindakan medis:", r["actions"] or "-")        
        with st.form("verify"):
            coder=st.text_input("Nama/kode coder")
            status=st.selectbox("Hasil verifikasi",["Sesuai","Perlu perbaikan","Rekomendasi AI tidak tepat","Perlu klarifikasi"])
            note=st.text_area("Catatan coder")
            ok=st.form_submit_button("Simpan verifikasi",type="primary")
        if ok:
            if not coder.strip(): st.error("Nama/kode coder wajib diisi.")
            else:
                with connect() as c: c.execute("UPDATE audits SET status=?,coder=?,note=?,verified=? WHERE id=?",(status,coder,note,datetime.now().isoformat(timespec="seconds"),aid))
                st.success("Verifikasi tersimpan. Buka kembali menu untuk melihat status.")

elif page=="Riwayat Audit":
    d=data()
    if d.empty: st.info("Belum ada riwayat.")
    else:
        s=st.text_input("Cari nomor RM, kode pasien, atau diagnosis")
        if s:
            m=d.rm.fillna("").str.contains(s,case=False)|d.patient.fillna("").str.contains(s,case=False)|d.diagnosis.fillna("").str.contains(s,case=False)
            d=d[m]
        cols=["id","rm","patient","visit_id","visit_number","service_date","diagnosis_primary","icd_primary","diagnosis_secondary","icd_secondary","action_name","action_code","completeness_score","consistency_score","consistency_category","status","coder","note","created","verified"]
        cols=[x for x in cols if x in d.columns]
        st.dataframe(d[cols],use_container_width=True,hide_index=True)
        st.download_button("Unduh CSV",d[cols].to_csv(index=False).encode("utf-8-sig"),"riwayat_codeguard.csv","text/csv")


else:  # Master ICD-10
    st.subheader("Master data ICD-10")
    st.caption("Master lokal menjadi referensi pencocokan otomatis. Data awal yang disertakan hanya contoh terbatas, bukan keseluruhan klasifikasi ICD-10.")
    with connect() as c:
        master_df = pd.read_sql_query("SELECT code,description,synonyms,source,updated FROM icd10_master ORDER BY code", c)
    st.metric("Jumlah kode dalam master lokal", len(master_df))
    st.dataframe(master_df, use_container_width=True, hide_index=True)
    st.warning("Master bawaan hanya data awal terbatas. Jika kode tidak tersedia, hasilnya Belum tersedia di master lokal—bukan otomatis salah. Impor master ICD-10 resmi sesuai versi rumah sakit.")
    template = pd.DataFrame([
        {"code":"E11.9","description":"Type 2 diabetes mellitus without complications","synonyms":"Diabetes melitus tipe 2 tanpa komplikasi; Diabetes mellitus tipe 2 tanpa komplikasi"}
    ])
    st.download_button("Unduh template CSV master ICD-10", template.to_csv(index=False).encode("utf-8-sig"),
                       "template_master_icd10.csv", "text/csv")
    uploaded_master = st.file_uploader("Impor master ICD-10 (CSV)", type=["csv"], key="master_icd_upload")
            

    if uploaded_master is not None:
        try:
            raw_csv = uploaded_master.getvalue()

            incoming = None
            last_error = None

            for encoding in ("utf-8-sig", "utf-16", "cp1252", "latin1"):
                try:
                    incoming = pd.read_csv(
                        io.BytesIO(raw_csv),
                        encoding=encoding
                    ).fillna("")
                    break
                except UnicodeDecodeError as exc:
                    last_error = exc

            if incoming is None:
                raise ValueError(
                    f"Encoding CSV tidak dikenali: {last_error}"
                )

            required = {"code", "description"}

            if not required.issubset(set(incoming.columns)):
                st.error(
                    "Kolom wajib CSV: code dan description. "
                    "Kolom synonyms bersifat opsional; "
                    "pisahkan sinonim dengan titik koma (;)."
                )
            else:
                st.write("Pratinjau data yang akan diimpor:")
                st.dataframe(
                    incoming.head(20),
                    use_container_width=True,
                    hide_index=True
                )

                if st.button(
                    "Impor / perbarui master ICD-10",
                    type="primary"
                ):
                    saved = 0

                    with connect() as c:
                        for _, row in incoming.iterrows():
                            code = re.sub(
                                r"\s+", "",
                                str(row["code"]).upper()
                            )
                            desc = str(row["description"]).strip()
                            syn = str(row.get("synonyms", "")).strip()

                            if re.fullmatch(
                                r"[A-Z][0-9]{2}(?:\.[A-Z0-9]{1,4})?",
                                code
                            ) and desc:
                                c.execute(
                                    """INSERT INTO icd10_master
                                    (code,description,synonyms,source,updated)
                                    VALUES(?,?,?,?,?)
                                    ON CONFLICT(code) DO UPDATE SET
                                    description=excluded.description,
                                    synonyms=excluded.synonyms,
                                    source=excluded.source,
                                    updated=excluded.updated""",
                                    (
                                        code,
                                        desc,
                                        syn,
                                        "Impor pengguna",
                                        datetime.now().isoformat(
                                            timespec="seconds"
                                        )
                                    )
                                )
                                saved += 1

                    st.success(
                        f"{saved} kode berhasil ditambahkan/diperbarui. "
                        "Jalankan audit kembali untuk memakai master terbaru."
                    )

        except Exception as exc:
            st.error(f"CSV tidak dapat dibaca: {exc}")

        if incoming is None:
            raise ValueError(
                f"Encoding CSV tidak dikenali: {last_error}"
            )

        # Lanjutkan kode validasi kolom dan proses import
        required = {"code", "description"}
        if not required.issubset(incoming.columns):
            st.error("CSV harus memiliki kolom code dan description.")
        else:
            # Pertahankan proses import Anda yang sudah ada di sini
            pass

    except Exception as exc:
            st.error(f"CSV tidak dapat dibaca: {exc}")

incoming = None
last_error = None

for encoding in ("utf-8-sig", "utf-16", "cp1252", "latin1"):
    try:
        incoming = pd.read_csv(
            io.BytesIO(raw_csv),
            encoding=encoding
        ).fillna("")
        break
    except UnicodeDecodeError as exc:
        last_error = exc

if incoming is None:
    raise ValueError(
        f"Encoding CSV tidak dikenali: {last_error}"
    )
required = {"code","description"}
            if not required.issubset(set(incoming.columns)):
                st.error("Kolom wajib CSV: code dan description. Kolom synonyms bersifat opsional; pisahkan sinonim dengan titik koma (;).")
            else:
                st.write("Pratinjau data yang akan diimpor:")
                st.dataframe(incoming.head(20), use_container_width=True, hide_index=True)
                if st.button("Impor / perbarui master ICD-10", type="primary"):
                    saved = 0
                    with connect() as c:
                        for _, row in incoming.iterrows():
                            code = re.sub(r"\s+", "", str(row["code"]).upper())
                            desc = str(row["description"]).strip()
                            syn = str(row.get("synonyms","")).strip()
                            if re.fullmatch(r"[A-Z][0-9]{2}(?:\.[A-Z0-9]{1,4})?", code) and desc:
                                c.execute("""INSERT INTO icd10_master(code,description,synonyms,source,updated)
                                    VALUES(?,?,?,?,?)
                                    ON CONFLICT(code) DO UPDATE SET description=excluded.description,
                                    synonyms=excluded.synonyms,source=excluded.source,updated=excluded.updated""",
                                    (code,desc,syn,"Impor pengguna",datetime.now().isoformat(timespec="seconds")))
                                saved += 1
                    st.success(f"{saved} kode berhasil ditambahkan/diperbarui. Jalankan audit kembali untuk memakai master terbaru.")
        except Exception as exc:
            st.error(f"CSV tidak dapat dibaca: {exc}")


