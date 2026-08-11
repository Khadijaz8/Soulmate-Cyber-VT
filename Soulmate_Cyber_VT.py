import io
import ipaddress
import time
import uuid
import zipfile
from datetime import datetime, timezone

import pandas as pd
import requests
import streamlit as st
from openpyxl import load_workbook
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side


# ============================================================
# SOULMATE CYBER V2
# VIRUSTOTAL IP REPUTATION SCANNER
# ============================================================

APP_NAME = "SOULMATE CYBER V2"
APP_SUBTITLE = "VIRUSTOTAL // IP REPUTATION // THREAT INTELLIGENCE // SECURE CONSOLE"
VT_BASE = "https://www.virustotal.com/api/v3/ip_addresses/{}"

RESULT_COLUMNS = [
    "IP Address", "Status", "Risk Score", "Risk Level", "Detection Rate",
    "Malicious", "Suspicious", "Harmless", "Undetected", "Timeout",
    "Reputation", "Organization", "ASN", "Country", "Continent",
    "Network", "RIR", "JARM", "Tags", "Last Analysis (UTC)",
    "Scan Time (UTC)"
]

ERROR_COLUMNS = [
    "IP Address", "Error Type", "HTTP Status", "Error Message",
    "Retry Count", "Timestamp (UTC)"
]


# ============================================================
# PAGE / THEME
# ============================================================

st.set_page_config(
    page_title="Soulmate Cyber V2 | VirusTotal IP Scanner",
    page_icon="shield",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@500;600;700;800&family=Share+Tech+Mono&display=swap');

:root {
    --bg: #020609;
    --panel: #061016;
    --panel2: #081820;
    --cyan: #00f6ff;
    --cyan2: #00a8b5;
    --green: #39ff88;
    --red: #ff3158;
    --amber: #ffc857;
    --text: #d9faff;
    --muted: #5d8390;
    --line: #12343d;
}

.stApp {
    background:
        radial-gradient(circle at 50% -10%, rgba(0,246,255,.13), transparent 32%),
        radial-gradient(circle at 0% 100%, rgba(57,255,136,.035), transparent 25%),
        repeating-linear-gradient(
            0deg,
            rgba(0,246,255,.018) 0px,
            rgba(0,246,255,.018) 1px,
            transparent 1px,
            transparent 4px
        ),
        var(--bg);
    color: var(--text);
}

.stApp::before {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background:
        linear-gradient(rgba(0,246,255,.025) 1px, transparent 1px),
        linear-gradient(90deg, rgba(0,246,255,.025) 1px, transparent 1px);
    background-size: 36px 36px;
    mask-image: linear-gradient(to bottom, black, transparent 90%);
    z-index: 0;
}

.block-container {
    max-width: 1600px;
    padding: 20px 26px 36px;
    position: relative;
    z-index: 1;
}

header[data-testid="stHeader"] {
    background: transparent;
}

.cyber-header {
    position: relative;
    overflow: hidden;
    background:
        linear-gradient(135deg, rgba(5,18,25,.97), rgba(2,8,12,.97));
    border: 1px solid var(--cyan2);
    border-radius: 2px;
    padding: 20px 24px;
    box-shadow:
        0 0 22px rgba(0,246,255,.08),
        inset 0 0 30px rgba(0,246,255,.025);
    clip-path: polygon(
        0 0, calc(100% - 18px) 0, 100% 18px,
        100% 100%, 18px 100%, 0 calc(100% - 18px)
    );
}

.cyber-header::after {
    content: "SOULMATE // SECURE CONSOLE";
    position: absolute;
    right: 18px;
    bottom: 7px;
    color: rgba(0,246,255,.24);
    font: 8px 'Share Tech Mono', monospace;
    letter-spacing: 2px;
}

.brand {
    color: var(--cyan);
    font: 800 30px 'Orbitron', sans-serif;
    letter-spacing: 2px;
    text-shadow: 0 0 14px rgba(0,246,255,.65);
}

.subtitle {
    color: #6da5b2;
    font: 700 10px 'Share Tech Mono', monospace;
    letter-spacing: 2px;
    margin-top: 7px;
}

.system-status {
    color: var(--green);
    font: 800 10px 'Share Tech Mono', monospace;
    text-align: right;
    line-height: 1.8;
    text-shadow: 0 0 8px rgba(57,255,136,.35);
}

.section {
    color: var(--text);
    font: 800 11px 'Orbitron', sans-serif;
    letter-spacing: 1.8px;
    border-bottom: 1px solid var(--line);
    padding-bottom: 9px;
    margin: 18px 0 12px;
    position: relative;
}

.section::after {
    content: "";
    position: absolute;
    left: 0;
    bottom: -1px;
    width: 82px;
    height: 2px;
    background: var(--cyan);
    box-shadow: 0 0 8px var(--cyan);
}

.section .num {
    color: var(--cyan);
    margin-right: 10px;
    text-shadow: 0 0 8px rgba(0,246,255,.7);
}

.kpi {
    position: relative;
    overflow: hidden;
    background:
        linear-gradient(145deg, rgba(6,22,29,.96), rgba(3,12,17,.96));
    border: 1px solid #17434d;
    border-radius: 2px;
    min-height: 92px;
    padding: 13px 15px;
    box-shadow: inset 0 0 22px rgba(0,246,255,.025);
}

.kpi::before {
    content: "";
    position: absolute;
    top: 0;
    left: 0;
    width: 35%;
    height: 2px;
    background: var(--cyan);
    box-shadow: 0 0 10px var(--cyan);
}

.kpi::after {
    content: "";
    position: absolute;
    right: 8px;
    bottom: 7px;
    width: 22px;
    height: 22px;
    border-right: 1px solid rgba(0,246,255,.35);
    border-bottom: 1px solid rgba(0,246,255,.35);
}

.kpi-label {
    color: #618895;
    font: 800 8px 'Share Tech Mono', monospace;
    letter-spacing: 1.8px;
}

.kpi-value {
    font: 800 27px 'Orbitron', sans-serif;
    margin-top: 8px;
    text-shadow: 0 0 11px currentColor;
}

.cyan { color: var(--cyan); }
.green { color: var(--green); }
.red { color: var(--red); }
.amber { color: var(--amber); }

.panel,
.notice,
.status {
    background: linear-gradient(145deg, rgba(6,20,27,.97), rgba(3,11,16,.97));
    border: 1px solid var(--line);
    border-radius: 2px;
    box-shadow: inset 0 0 18px rgba(0,246,255,.018);
}

.panel {
    padding: 14px;
}

.meta {
    color: #5f8996;
    font: 700 9px 'Share Tech Mono', monospace;
    letter-spacing: .8px;
}

.notice {
    padding: 11px 13px;
    color: #7fa9b4;
    font: 9px/1.7 'Share Tech Mono', monospace;
}

.status {
    color: var(--cyan);
    font: 800 10px 'Share Tech Mono', monospace;
    padding: 10px 13px;
    margin-bottom: 10px;
    border-left: 3px solid var(--cyan);
    box-shadow: 0 0 12px rgba(0,246,255,.05);
}

.console {
    position: relative;
    background:
        linear-gradient(rgba(0,246,255,.018) 50%, transparent 50%),
        #010608;
    background-size: 100% 4px;
    border: 1px solid #17434d;
    border-radius: 2px;
    color: #83f7ff;
    font: 10px/1.65 'Share Tech Mono', monospace;
    min-height: 300px;
    max-height: 410px;
    overflow-y: auto;
    padding: 15px;
    white-space: pre-wrap;
    box-shadow:
        inset 0 0 30px rgba(0,246,255,.035),
        0 0 14px rgba(0,246,255,.025);
}

.stButton > button,
.stDownloadButton > button {
    background: linear-gradient(180deg, #0a2028, #06131a) !important;
    color: #a9faff !important;
    border: 1px solid #1b6572 !important;
    border-radius: 2px !important;
    font: 800 10px 'Share Tech Mono', monospace !important;
    letter-spacing: 1px !important;
    min-height: 39px !important;
    box-shadow:
        inset 0 0 14px rgba(0,246,255,.035),
        0 0 0 rgba(0,246,255,0);
    transition: all .15s ease;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    color: #ffffff !important;
    border-color: var(--cyan) !important;
    box-shadow:
        0 0 12px rgba(0,246,255,.22),
        inset 0 0 18px rgba(0,246,255,.08);
    transform: translateY(-1px);
}

.stButton > button[kind="primary"] {
    background:
        linear-gradient(90deg, #032b34, #06434d, #032b34) !important;
    border-color: var(--cyan) !important;
    color: var(--cyan) !important;
    box-shadow:
        0 0 14px rgba(0,246,255,.18),
        inset 0 0 18px rgba(0,246,255,.07);
    text-shadow: 0 0 7px rgba(0,246,255,.65);
}

.stButton > button[kind="primary"]:hover {
    box-shadow:
        0 0 22px rgba(0,246,255,.35),
        inset 0 0 22px rgba(0,246,255,.12);
}

div[data-testid="stFileUploader"] {
    background: #040c12;
    border: 1px dashed #1b6572;
    border-radius: 2px;
    padding: 5px;
}

div[data-testid="stFileUploader"]:hover {
    border-color: var(--cyan);
}

div[data-testid="stTextInput"] input,
div[data-testid="stNumberInput"] input {
    background: #02080d !important;
    border: 1px solid #16434d !important;
    border-radius: 2px !important;
    color: #d9faff !important;
    font-family: 'Share Tech Mono', monospace !important;
}

div[data-testid="stTextInput"] input:focus,
div[data-testid="stNumberInput"] input:focus {
    border-color: var(--cyan) !important;
    box-shadow: 0 0 9px rgba(0,246,255,.16) !important;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #17434d;
    border-radius: 2px;
}

div[data-testid="stProgress"] > div > div > div {
    background: var(--cyan);
    box-shadow: 0 0 10px rgba(0,246,255,.55);
}

.stAlert {
    border-radius: 2px !important;
}

details {
    border-color: var(--line) !important;
}

.footer {
    border-top: 1px solid var(--line);
    color: #456a74;
    font: 8px 'Share Tech Mono', monospace;
    margin-top: 25px;
    padding-top: 11px;
    letter-spacing: 1px;
}
</style>
""",
    unsafe_allow_html=True,
)


# ============================================================
# SESSION STATE
# ============================================================

def init_state():
    defaults = {
        "api_slots": [f"vt_key_{uuid.uuid4().hex}" for _ in range(3)],
        "results_rows": [],
        "error_rows": [],
        "logs": [],
        "scan_done": False,
        "scan_error": "",
        "total": 0,
        "scanned": 0,
        "malicious": 0,
        "suspicious": 0,
        "clean": 0,
        "unknown": 0,
        "errors": 0,
        "duplicates": 0,
        "invalid": 0,
        "ip_bytes": None,
        "error_bytes": None,
        "zip_bytes": None,
        "scan_start": None,
        "input_name": "",
    }

    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def reset_results():
    st.session_state.results_rows = []
    st.session_state.error_rows = []
    st.session_state.logs = []
    st.session_state.scan_done = False
    st.session_state.scan_error = ""
    st.session_state.total = 0
    st.session_state.scanned = 0
    st.session_state.malicious = 0
    st.session_state.suspicious = 0
    st.session_state.clean = 0
    st.session_state.unknown = 0
    st.session_state.errors = 0
    st.session_state.duplicates = 0
    st.session_state.invalid = 0
    st.session_state.ip_bytes = None
    st.session_state.error_bytes = None
    st.session_state.zip_bytes = None
    st.session_state.scan_start = None


def add_log(message, level="INFO"):
    timestamp = datetime.now().strftime("%H:%M:%S")
    st.session_state.logs.append(
        f"[{timestamp}] {level:<5} // {message}"
    )


def mask_key(key):
    if len(key) <= 10:
        return "â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢"
    return f"{key[:6]}â€¢â€¢â€¢â€¢{key[-4:]}"


# ============================================================
# DATA / VT ENGINE
# ============================================================

def normalize_ip(value):
    text = str(value).strip()

    if not text or text.lower() in {"nan", "none", "null"}:
        return None

    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def classify_risk(malicious, suspicious, reputation):
    malicious = int(malicious or 0)
    suspicious = int(suspicious or 0)
    reputation = int(reputation or 0)

    if malicious >= 10 or reputation <= -20:
        return 95, "CRITICAL"

    if malicious >= 5 or reputation <= -5:
        return 80, "HIGH"

    if malicious > 0 or suspicious >= 3 or reputation < 0:
        return 60, "MEDIUM"

    if suspicious > 0:
        return 35, "LOW"

    return 0, "CLEAN"


def utc_from_epoch(value):
    if not value:
        return "Unknown"

    try:
        return datetime.fromtimestamp(
            int(value),
            tz=timezone.utc,
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return "Unknown"


def query_vt(session, ip, api_key, retries):
    url = VT_BASE.format(ip)
    headers = {
        "accept": "application/json",
        "x-apikey": api_key,
    }

    last_error = "Unknown error"

    for attempt in range(retries + 1):
        try:
            response = session.get(
                url,
                headers=headers,
                timeout=30,
            )

            status = response.status_code

            if status == 200:
                attrs = (
                    response.json()
                    .get("data", {})
                    .get("attributes", {})
                )

                stats = attrs.get("last_analysis_stats") or {}

                malicious = int(stats.get("malicious", 0) or 0)
                suspicious = int(stats.get("suspicious", 0) or 0)
                harmless = int(stats.get("harmless", 0) or 0)
                undetected = int(stats.get("undetected", 0) or 0)
                timeout_count = int(stats.get("timeout", 0) or 0)

                total = (
                    malicious
                    + suspicious
                    + harmless
                    + undetected
                    + timeout_count
                )

                reputation = int(
                    attrs.get("reputation", 0) or 0
                )

                score, risk = classify_risk(
                    malicious,
                    suspicious,
                    reputation,
                )

                if malicious > 0:
                    state = "MALICIOUS"
                elif suspicious > 0:
                    state = "SUSPICIOUS"
                elif total == 0:
                    state = "UNKNOWN"
                else:
                    state = "CLEAN"

                row = {
                    "IP Address": ip,
                    "Status": state,
                    "Risk Score": score,
                    "Risk Level": risk,
                    "Detection Rate": f"{malicious}/{total}",
                    "Malicious": malicious,
                    "Suspicious": suspicious,
                    "Harmless": harmless,
                    "Undetected": undetected,
                    "Timeout": timeout_count,
                    "Reputation": reputation,
                    "Organization": attrs.get("as_owner") or "Unknown",
                    "ASN": attrs.get("asn") or "Unknown",
                    "Country": attrs.get("country") or "Unknown",
                    "Continent": attrs.get("continent") or "Unknown",
                    "Network": attrs.get("network") or "Unknown",
                    "RIR": attrs.get("regional_internet_registry") or "Unknown",
                    "JARM": attrs.get("jarm") or "Unknown",
                    "Tags": ", ".join(attrs.get("tags") or []) or "None",
                    "Last Analysis (UTC)": utc_from_epoch(
                        attrs.get("last_analysis_date")
                    ),
                    "Scan Time (UTC)": datetime.now(
                        timezone.utc
                    ).strftime("%Y-%m-%d %H:%M:%S UTC"),
                }

                return row, None

            if status == 401:
                return None, {
                    "error_type": "INVALID_API_KEY",
                    "http_status": 401,
                    "message": "VirusTotal rejected the API key",
                    "retry": attempt,
                }

            if status == 404:
                row = {
                    column: "Unknown"
                    for column in RESULT_COLUMNS
                }

                row.update({
                    "IP Address": ip,
                    "Status": "UNKNOWN",
                    "Risk Score": 0,
                    "Risk Level": "UNKNOWN",
                    "Detection Rate": "0/0",
                    "Scan Time (UTC)": datetime.now(
                        timezone.utc
                    ).strftime("%Y-%m-%d %H:%M:%S UTC"),
                })

                return row, None

            if status == 429:
                last_error = "HTTP 429 - rate limited"

                if attempt < retries:
                    wait = min(
                        60 * (attempt + 1),
                        180,
                    )

                    add_log(
                        f"RATE LIMIT // {mask_key(api_key)} // "
                        f"BACKOFF {wait}s",
                        "WARN",
                    )

                    time.sleep(wait)
                    continue

                return None, {
                    "error_type": "RATE_LIMIT",
                    "http_status": 429,
                    "message": last_error,
                    "retry": attempt,
                }

            if status in (408, 500, 502, 503, 504):
                last_error = f"HTTP {status}"

                if attempt < retries:
                    wait = min(
                        2 ** attempt * 3,
                        30,
                    )

                    add_log(
                        f"TRANSIENT ERROR // HTTP {status} // "
                        f"RETRY {attempt + 1}/{retries}",
                        "WARN",
                    )

                    time.sleep(wait)
                    continue

            return None, {
                "error_type": "HTTP_ERROR",
                "http_status": status,
                "message": (
                    response.text[:500]
                    or f"HTTP {status}"
                ),
                "retry": attempt,
            }

        except requests.Timeout:
            last_error = "Request timeout"

            if attempt < retries:
                time.sleep(
                    min(2 ** attempt * 2, 20)
                )
                continue

        except requests.RequestException as exc:
            last_error = str(exc)

            if attempt < retries:
                time.sleep(
                    min(2 ** attempt * 2, 20)
                )
                continue

        except Exception as exc:
            last_error = str(exc)
            break

    return None, {
        "error_type": "REQUEST_ERROR",
        "http_status": "N/A",
        "message": last_error,
        "retry": retries,
    }


# ============================================================
# EXCEL EXPORT
# ============================================================

def workbook_bytes(dataframe, sheet_title):
    raw = io.BytesIO()
    dataframe.to_excel(
        raw,
        index=False,
    )
    raw.seek(0)

    workbook = load_workbook(raw)
    worksheet = workbook.active
    worksheet.title = sheet_title

    header_fill = PatternFill(
        "solid",
        fgColor="0D1322",
    )

    header_font = Font(
        color="19E6FF",
        bold=True,
    )

    thin = Side(
        style="thin",
        color="1C3555",
    )

    for cell in worksheet[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(
            horizontal="center",
            vertical="center",
        )
        cell.border = Border(
            bottom=thin,
        )

    worksheet.freeze_panes = "A2"
    worksheet.auto_filter.ref = worksheet.dimensions

    for column_cells in worksheet.columns:
        max_len = max(
            len(str(cell.value or ""))
            for cell in list(column_cells)[:300]
        )

        worksheet.column_dimensions[
            column_cells[0].column_letter
        ].width = min(
            max(max_len + 2, 12),
            42,
        )

    headers = [
        cell.value
        for cell in worksheet[1]
    ]

    if "Status" in headers:
        status_column = (
            headers.index("Status") + 1
        )

        letter = worksheet.cell(
            1,
            status_column,
        ).column_letter

        end_row = max(
            worksheet.max_row,
            2,
        )

        worksheet.conditional_formatting.add(
            f"{letter}2:{letter}{end_row}",
            CellIsRule(
                operator="equal",
                formula=['"MALICIOUS"'],
                fill=PatternFill(
                    "solid",
                    fgColor="5A1422",
                ),
            ),
        )

        worksheet.conditional_formatting.add(
            f"{letter}2:{letter}{end_row}",
            CellIsRule(
                operator="equal",
                formula=['"SUSPICIOUS"'],
                fill=PatternFill(
                    "solid",
                    fgColor="5A4210",
                ),
            ),
        )

    final = io.BytesIO()
    workbook.save(final)

    return final.getvalue()


def make_zip(ip_bytes, error_bytes):
    output = io.BytesIO()

    with zipfile.ZipFile(
        output,
        "w",
        zipfile.ZIP_DEFLATED,
    ) as archive:
        archive.writestr(
            "IP_Results.xlsx",
            ip_bytes,
        )

        archive.writestr(
            "Error_Results.xlsx",
            error_bytes,
        )

    return output.getvalue()


# ============================================================
# GUI HELPERS
# ============================================================

def render_kpis(boxes):
    values = [
        ("TARGETS", st.session_state.total, "cyan"),
        ("SCANNED", st.session_state.scanned, "cyan"),
        ("MALICIOUS", st.session_state.malicious, "red"),
        ("SUSPICIOUS", st.session_state.suspicious, "amber"),
        ("CLEAN", st.session_state.clean, "green"),
        ("ERRORS", st.session_state.errors, "red"),
    ]

    for box, (label, value, color) in zip(
        boxes,
        values,
    ):
        box.markdown(
            f"""
            <div class="kpi">
                <div class="kpi-label">{label}</div>
                <div class="kpi-value {color}">{value}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_console(box):
    if not st.session_state.logs:
        text = (
            "SYSTEM ONLINE\n"
            "WAITING FOR IP EXCEL + VIRUSTOTAL API KEY(S)..."
        )
    else:
        text = "\n".join(
            st.session_state.logs[-120:]
        )

    safe_text = (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

    box.markdown(
        f'<div class="console">{safe_text}</div>',
        unsafe_allow_html=True,
    )


def render_status(box, text, color="#19e6ff"):
    box.markdown(
        f"""
        <div class="status"
             style="color:{color};">
            {text}
        </div>
        """,
        unsafe_allow_html=True,
    )


# ============================================================
# SCAN ENGINE
# ============================================================

def run_scan(
    uploaded_file,
    api_keys,
    cooldown,
    retries,
    progress_box,
    status_box,
    console_box,
    kpi_boxes,
):
    reset_results()

    st.session_state.scan_start = time.time()
    st.session_state.input_name = uploaded_file.name

    add_log(
        f"INPUT // {uploaded_file.name}",
        "INFO",
    )

    add_log(
        f"API INVENTORY // {len(api_keys)} UNIQUE KEY(S)",
        "INFO",
    )

    try:
        dataframe = pd.read_excel(
            uploaded_file
        )

        dataframe.columns = (
            dataframe.columns
            .astype(str)
            .str.strip()
        )

        if "IP Address" not in dataframe.columns:
            raise ValueError(
                "Required column 'IP Address' was not found."
            )

        seen = set()
        targets = []

        for raw_ip in dataframe["IP Address"]:
            ip = normalize_ip(raw_ip)

            if not ip:
                st.session_state.invalid += 1
                continue

            if ip in seen:
                st.session_state.duplicates += 1
                continue

            seen.add(ip)
            targets.append(ip)

        st.session_state.total = len(targets)

        render_kpis(kpi_boxes)

        if not targets:
            raise ValueError(
                "No valid IP addresses were found in 'IP Address'."
            )

        add_log(
            f"TARGETS // {len(targets)} VALID UNIQUE IP(S)",
            "GOOD",
        )

        add_log(
            f"SKIPPED // INVALID {st.session_state.invalid} "
            f"// DUPLICATES {st.session_state.duplicates}",
            "INFO",
        )

        session = requests.Session()

        invalid_keys = set()
        last_used = {
            key: 0.0
            for key in api_keys
        }

        for index, ip in enumerate(
            targets,
            start=1,
        ):
            available = [
                key
                for key in api_keys
                if key not in invalid_keys
            ]

            if not available:
                raise RuntimeError(
                    "No valid VirusTotal API keys remain."
                )

            while True:
                available = [
                    key
                    for key in api_keys
                    if key not in invalid_keys
                ]

                if not available:
                    raise RuntimeError(
                        "No valid VirusTotal API keys remain."
                    )

                key = min(
                    available,
                    key=lambda item: last_used[item],
                )

                elapsed = (
                    time.time()
                    - last_used[key]
                )

                wait_time = cooldown - elapsed

                if wait_time <= 0:
                    break

                time.sleep(
                    min(wait_time, 0.5)
                )

            last_used[key] = time.time()

            render_status(
                status_box,
                f"SCANNING {index}/{len(targets)} "
                f"// {ip} // KEY {mask_key(key)}",
            )

            add_log(
                f"[{index}/{len(targets)}] QUERY // {ip}",
                "INFO",
            )

            render_console(console_box)

            result, error = query_vt(
                session,
                ip,
                key,
                retries,
            )

            # If a key is rejected, remove it from rotation and retry
            # the same IP with another available key.
            if (
                error
                and error.get("error_type")
                == "INVALID_API_KEY"
            ):
                invalid_keys.add(key)

                add_log(
                    f"INVALID API KEY // "
                    f"{mask_key(key)} // ROTATING",
                    "ERROR",
                )

                replacement_keys = [
                    item
                    for item in api_keys
                    if item not in invalid_keys
                ]

                if replacement_keys:
                    replacement = min(
                        replacement_keys,
                        key=lambda item: last_used[item],
                    )

                    last_used[replacement] = time.time()

                    result, error = query_vt(
                        session,
                        ip,
                        replacement,
                        retries,
                    )

            if result:
                st.session_state.results_rows.append(
                    result
                )

                state = result["Status"]

                if state == "MALICIOUS":
                    st.session_state.malicious += 1

                    add_log(
                        f"THREAT DETECTED // {ip} // "
                        f"{result['Detection Rate']} // "
                        f"{result['Risk Level']}",
                        "ERROR",
                    )

                elif state == "SUSPICIOUS":
                    st.session_state.suspicious += 1

                    add_log(
                        f"SUSPICIOUS // {ip} // "
                        f"{result['Detection Rate']}",
                        "WARN",
                    )

                elif state == "CLEAN":
                    st.session_state.clean += 1

                    add_log(
                        f"CLEAN // {ip} // "
                        f"{result['Detection Rate']}",
                        "GOOD",
                    )

                else:
                    st.session_state.unknown += 1

                    add_log(
                        f"UNKNOWN // {ip}",
                        "WARN",
                    )

            else:
                st.session_state.errors += 1

                error = error or {}

                st.session_state.error_rows.append({
                    "IP Address": ip,
                    "Error Type": error.get(
                        "error_type",
                        "ERROR",
                    ),
                    "HTTP Status": error.get(
                        "http_status",
                        "N/A",
                    ),
                    "Error Message": error.get(
                        "message",
                        "Unknown error",
                    ),
                    "Retry Count": error.get(
                        "retry",
                        0,
                    ),
                    "Timestamp (UTC)": datetime.now(
                        timezone.utc
                    ).strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    ),
                })

                add_log(
                    f"ERROR // {ip} // "
                    f"{error.get('error_type', 'ERROR')}",
                    "ERROR",
                )

            st.session_state.scanned += 1

            render_kpis(kpi_boxes)

            progress_box.progress(
                st.session_state.scanned
                / len(targets),
                text=(
                    f"SCAN PROGRESS // "
                    f"{st.session_state.scanned}/"
                    f"{len(targets)}"
                ),
            )

            render_console(console_box)

        # Build exports after the complete scan.
        results_df = pd.DataFrame(
            st.session_state.results_rows,
            columns=RESULT_COLUMNS,
        )

        errors_df = pd.DataFrame(
            st.session_state.error_rows,
            columns=ERROR_COLUMNS,
        )

        st.session_state.ip_bytes = workbook_bytes(
            results_df,
            "IP RESULTS",
        )

        st.session_state.error_bytes = workbook_bytes(
            errors_df,
            "ERROR RESULTS",
        )

        st.session_state.zip_bytes = make_zip(
            st.session_state.ip_bytes,
            st.session_state.error_bytes,
        )

        elapsed = (
            time.time()
            - st.session_state.scan_start
        )

        st.session_state.scan_done = True

        add_log(
            f"SCAN COMPLETE // "
            f"{st.session_state.scanned} PROCESSED // "
            f"{elapsed:.1f}s",
            "GOOD",
        )

        render_kpis(kpi_boxes)

        progress_box.progress(
            1.0,
            text="SCAN COMPLETE // 100%",
        )

        render_status(
            status_box,
            "COMPLETE // REPORTS READY FOR EXPORT",
            "#39ff88",
        )

        render_console(console_box)

    except Exception as exc:
        st.session_state.scan_error = str(exc)

        add_log(
            f"FATAL // {exc}",
            "ERROR",
        )

        render_status(
            status_box,
            "HALTED // REVIEW ERROR",
            "#ff4d6d",
        )

        render_console(console_box)


# ============================================================
# INITIALIZE
# ============================================================

init_state()


# ============================================================
# HEADER
# ============================================================

header_left, header_right = st.columns(
    [4, 1]
)

with header_left:
    st.markdown(
        f"""
        <div class="cyber-header">
            <div class="brand">â—ˆ {APP_NAME}</div>
            <div class="subtitle">
                {APP_SUBTITLE} // SOC EDITION
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with header_right:
    st.markdown(
        f"""
        <div class="cyber-header">
            <div class="system-status">
                â— SYSTEM ONLINE<br>
                {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ============================================================
# CYBER COMMAND BAR
# ============================================================

st.markdown(
    """
    <div style="
        display:flex;
        justify-content:space-between;
        align-items:center;
        background:#020b10;
        border:1px solid #12343d;
        border-left:3px solid #00f6ff;
        padding:9px 13px;
        margin:0 0 14px;
        font:9px 'Share Tech Mono',monospace;
        color:#5f9aa7;
        letter-spacing:1px;">
        <span>
            [SECURE CHANNEL] :: VIRUSTOTAL API LINK ESTABLISHED
        </span>
        <span style="color:#39ff88;">
            â— READY
        </span>
    </div>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# KPI DASHBOARD
# ============================================================

kpi_columns = st.columns(6)
kpi_boxes = [
    column.empty()
    for column in kpi_columns
]

render_kpis(kpi_boxes)


# ============================================================
# MAIN CONTROL AREA
# ============================================================

control_col, engine_col = st.columns(
    [1.0, 2.0],
    gap="large",
)


# ------------------------------------------------------------
# LEFT: INPUT / API / SETTINGS
# ------------------------------------------------------------

with control_col:
    st.markdown(
        """
        <div class="section">
            <span class="num">01</span>INPUT IP FILE
        </div>
        """,
        unsafe_allow_html=True,
    )

    uploaded_file = st.file_uploader(
        "Upload Excel",
        type=["xlsx", "xls"],
        key="ip_file_upload",
        label_visibility="collapsed",
        help="Excel must contain a column named IP Address.",
    )

    if uploaded_file:
        st.markdown(
            f"""
            <div class="panel">
                <div class="meta">INPUT FILE</div>
                <div style="font:800 11px Consolas,monospace;
                            color:#e8f1ff;margin-top:5px;">
                    {uploaded_file.name}
                </div>
                <div class="meta" style="margin-top:5px;">
                    SIZE // {uploaded_file.size / 1024:.1f} KB
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown(
        """
        <div class="notice" style="margin-top:8px;">
            REQUIRED EXCEL COLUMN<br>
            <b style="color:#19e6ff;">IP Address</b><br>
            IPv4 and IPv6 addresses are supported.
            Duplicate and invalid entries are skipped.
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="section">
            <span class="num">02</span>VIRUSTOTAL API KEYS
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="meta">MULTI-KEY ROTATION // MASKED CREDENTIALS</div>',
        unsafe_allow_html=True,
    )

    slots = list(
        st.session_state.api_slots
    )

    entered_keys = []

    for number, slot in enumerate(
        slots,
        start=1,
    ):
        field_col, remove_col = st.columns(
            [7, 1]
        )

        with field_col:
            value = st.text_input(
                f"VirusTotal API Key {number}",
                type="password",
                key=slot,
                placeholder=(
                    "Paste VirusTotal API key"
                ),
                label_visibility="collapsed",
            )

            if value.strip():
                entered_keys.append(
                    value.strip()
                )

        with remove_col:
            if st.button(
                "Ã—",
                key=f"remove_api_{slot}",
                help=f"Remove API key {number}",
                disabled=len(slots) == 1,
                use_container_width=True,
            ):
                st.session_state.api_slots = [
                    item
                    for item in slots
                    if item != slot
                ]
                st.rerun()

    add_col, clear_col = st.columns(2)

    with add_col:
        if st.button(
            "+ ADD API KEY",
            key="add_api_key_final",
            use_container_width=True,
            disabled=len(slots) >= 20,
        ):
            st.session_state.api_slots.append(
                f"vt_key_{uuid.uuid4().hex}"
            )
            st.rerun()

    with clear_col:
        if st.button(
            "[ X ] CLEAR KEY SLOTS",
            key="clear_api_keys_final",
            use_container_width=True,
        ):
            st.session_state.api_slots = [
                f"vt_key_{uuid.uuid4().hex}"
                for _ in range(3)
            ]
            st.rerun()

    unique_keys = list(
        dict.fromkeys(
            entered_keys
        )
    )

    st.markdown(
        f"""
        <div class="meta" style="margin-top:8px;">
            ACTIVE KEY SLOTS // {len(slots)}
            &nbsp;&nbsp;|&nbsp;&nbsp;
            UNIQUE KEYS READY // {len(unique_keys)}
            &nbsp;&nbsp;|&nbsp;&nbsp;
            MAX // 20
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="section">
            <span class="num">03</span>SCAN SETTINGS
        </div>
        """,
        unsafe_allow_html=True,
    )

    settings_left, settings_right = st.columns(2)

    with settings_left:
        cooldown = st.number_input(
            "KEY COOLDOWN",
            min_value=0,
            max_value=120,
            value=15,
            step=1,
            key="final_cooldown",
        )

    with settings_right:
        retries = st.number_input(
            "RETRIES",
            min_value=0,
            max_value=10,
            value=3,
            step=1,
            key="final_retries",
        )

    st.markdown("")

    start_scan = st.button(
        "[ EXECUTE ] SCAN IP FILE",
        key="start_vt_ip_scan_final",
        type="primary",
        use_container_width=True,
    )


# ------------------------------------------------------------
# RIGHT: ENGINE / LIVE CONSOLE
# ------------------------------------------------------------

with engine_col:
    st.markdown(
        """
        <div class="section">
            <span class="num">04</span>VIRUSTOTAL SCAN ENGINE
        </div>
        """,
        unsafe_allow_html=True,
    )

    status_box = st.empty()
    progress_box = st.empty()
    console_box = st.empty()

    if start_scan:
        if not uploaded_file:
            st.error(
                "Upload the IP Excel file first."
            )

        elif not unique_keys:
            st.error(
                "Enter at least one VirusTotal API key."
            )

        else:
            render_status(
                status_box,
                "INITIALIZING // VALIDATING INPUT",
            )

            progress_box.progress(
                0,
                text="SCAN PROGRESS // INITIALIZING",
            )

            run_scan(
                uploaded_file,
                unique_keys,
                int(cooldown),
                int(retries),
                progress_box,
                status_box,
                console_box,
                kpi_boxes,
            )

    else:
        if st.session_state.scan_done:
            render_status(
                status_box,
                "COMPLETE // REPORTS READY FOR EXPORT",
                "#39ff88",
            )
        else:
            render_status(
                status_box,
                "READY // WAITING FOR IP FILE + API KEY(S)",
            )

        render_console(console_box)

    if st.session_state.scan_error:
        st.error(
            st.session_state.scan_error
        )


# ============================================================
# RESULTS
# ============================================================

st.markdown(
    """
    <div class="section">
        <span class="num">05</span>SCAN RESULTS
    </div>
    """,
    unsafe_allow_html=True,
)

if st.session_state.results_rows:
    results_df = pd.DataFrame(
        st.session_state.results_rows,
        columns=RESULT_COLUMNS,
    )

    preview_columns = [
        "IP Address",
        "Status",
        "Risk Level",
        "Detection Rate",
        "ASN",
        "Country",
        "Organization",
    ]

    st.dataframe(
        results_df[preview_columns],
        use_container_width=True,
        hide_index=True,
    )

    with st.expander(
        "[ + ] VIEW FULL TELEMETRY",
        expanded=False,
    ):
        st.dataframe(
            results_df,
            use_container_width=True,
            hide_index=True,
        )

else:
    st.markdown(
        '<div class="meta">NO SCAN RESULTS AVAILABLE</div>',
        unsafe_allow_html=True,
    )


if st.session_state.error_rows:
    with st.expander(
        "[ ! ] SCAN ERROR LOG",
        expanded=False,
    ):
        errors_df = pd.DataFrame(
            st.session_state.error_rows,
            columns=ERROR_COLUMNS,
        )

        st.dataframe(
            errors_df,
            use_container_width=True,
            hide_index=True,
        )


# ============================================================
# EXPORT CENTER
# ============================================================

if (
    st.session_state.scan_done
    and st.session_state.zip_bytes
):
    st.markdown(
        """
        <div class="section">
            <span class="num">06</span>EXPORT CENTER
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="notice">
            SCAN COMPLETE // REPORTS HAVE BEEN GENERATED.
            Download individual reports or the complete result package.
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("")

    export_1, export_2, export_3 = st.columns(3)

    with export_1:
        st.download_button(
            "[ â†“ ] IP RESULTS",
            data=st.session_state.ip_bytes,
            file_name="IP_Results.xlsx",
            mime=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            ),
            key="download_ip_results_final",
            use_container_width=True,
        )

    with export_2:
        st.download_button(
            "[ â†“ ] ERROR LOG",
            data=st.session_state.error_bytes,
            file_name="Error_Results.xlsx",
            mime=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            ),
            key="download_error_results_final",
            use_container_width=True,
        )

    with export_3:
        st.download_button(
            "[ â†“ ] FULL PACKAGE",
            data=st.session_state.zip_bytes,
            file_name="Soulmate_VT_Results.zip",
            mime="application/zip",
            key="download_complete_package_final",
            use_container_width=True,
        )


# ============================================================
# FOOTER
# ============================================================

st.markdown(
    """
    <div class="footer">
        SOULMATE CYBER V2 // VIRUSTOTAL IP REPUTATION SCANNER
        <span style="float:right;">
            IP INTELLIGENCE // MULTI-KEY ROTATION // EXCEL REPORTING
        </span>
    </div>
    """,
    unsafe_allow_html=True,
)