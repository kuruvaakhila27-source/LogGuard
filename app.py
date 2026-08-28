import streamlit as st
import pandas as pd
import sqlite3
import re
import json
import io
from datetime import datetime
from collections import Counter
import requests

# ============================================================
# LOGGUARD - AI POWERED SYSTEM LOG ANALYZER
# ============================================================

DB_NAME = "logguard.db"

st.set_page_config(
    page_title="LogGuard",
    page_icon="🚨",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================================
# PROFESSIONAL UI
# ============================================================

st.markdown("""
<style>
    .main {
        background-color: #f8fafc;
    }

    .block-container {
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    .hero {
        padding: 1.5rem;
        border-radius: 18px;
        background: linear-gradient(135deg, #0f172a, #1e293b);
        color: white;
        margin-bottom: 1.5rem;
    }

    .hero h1 {
        margin-bottom: 0.3rem;
        font-size: 2.5rem;
    }

    .hero p {
        color: #cbd5e1;
        margin-bottom: 0;
    }

    .metric-card {
        padding: 1.2rem;
        border-radius: 15px;
        background: white;
        border: 1px solid #e2e8f0;
        box-shadow: 0 3px 12px rgba(0,0,0,0.05);
        text-align: center;
    }

    .metric-title {
        font-size: 0.9rem;
        color: #64748b;
    }

    .metric-value {
        font-size: 2rem;
        font-weight: 700;
        color: #0f172a;
    }

    .section-title {
        font-size: 1.5rem;
        font-weight: 700;
        margin-top: 1.5rem;
        margin-bottom: 1rem;
    }

    .danger-box {
        padding: 1rem;
        border-radius: 12px;
        background: #fee2e2;
        border-left: 5px solid #dc2626;
    }

    .warning-box {
        padding: 1rem;
        border-radius: 12px;
        background: #fef3c7;
        border-left: 5px solid #f59e0b;
    }

    .success-box {
        padding: 1rem;
        border-radius: 12px;
        background: #dcfce7;
        border-left: 5px solid #16a34a;
    }

    .info-box {
        padding: 1rem;
        border-radius: 12px;
        background: #dbeafe;
        border-left: 5px solid #2563eb;
    }

    .footer {
        text-align: center;
        color: #64748b;
        margin-top: 3rem;
        padding: 1rem;
    }
</style>
""", unsafe_allow_html=True)


# ============================================================
# DATABASE
# ============================================================

def init_db():
    conn = sqlite3.connect(DB_NAME)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS analysis_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            analyzed_at TEXT,
            total_logs INTEGER,
            errors INTEGER,
            warnings INTEGER,
            info INTEGER,
            health_score REAL,
            critical_errors INTEGER
        )
    """)

    conn.commit()
    conn.close()


init_db()


# ============================================================
# LOG PARSER
# ============================================================

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s+"
    r"(?P<level>INFO|ERROR|WARNING|WARN|DEBUG|CRITICAL|CRIT)\s+"
    r"(?P<message>.*)$",
    re.IGNORECASE
)


def normalize_level(level):
    level = level.upper()

    if level == "WARN":
        return "WARNING"

    if level == "CRIT":
        return "CRITICAL"

    return level


def parse_logs(text, filename="uploaded.log"):
    rows = []

    for line_number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()

        if not line:
            continue

        match = LOG_PATTERN.match(line)

        if match:
            timestamp = match.group("timestamp")
            level = normalize_level(match.group("level"))
            message = match.group("message").strip()

            rows.append({
                "timestamp": timestamp,
                "level": level,
                "message": message,
                "source": filename,
                "line": line_number
            })

    df = pd.DataFrame(rows)

    if not df.empty:
        df["timestamp"] = pd.to_datetime(
            df["timestamp"],
            errors="coerce"
        )

    return df


# ============================================================
# HEALTH SCORE
# ============================================================

def calculate_health_score(df):
    if df.empty:
        return 100

    total = len(df)

    errors = len(df[df["level"] == "ERROR"])
    critical = len(df[df["level"] == "CRITICAL"])
    warnings = len(df[df["level"] == "WARNING"])

    score = 100

    score -= (errors / total) * 45
    score -= (critical / total) * 70
    score -= (warnings / total) * 15

    return round(max(0, min(100, score)), 1)


def health_status(score):
    if score >= 85:
        return "🟢 Healthy", "success"

    if score >= 65:
        return "🟠 Needs Attention", "warning"

    return "🔴 Critical", "danger"


# ============================================================
# ERROR NORMALIZATION / GROUPING
# ============================================================

def normalize_error(message):
    msg = message.lower()

    # Replace IDs / numbers / paths to group similar errors
    msg = re.sub(r"\b\d+\b", "<num>", msg)
    msg = re.sub(r"[a-f0-9]{8,}", "<id>", msg)
    msg = re.sub(r"c:\\[^ ]+", "<path>", msg)
    msg = re.sub(r"/[^ ]+", "<path>", msg)

    return msg.strip()


def get_error_groups(df):
    errors = df[df["level"].isin(["ERROR", "CRITICAL"])].copy()

    if errors.empty:
        return pd.DataFrame(
            columns=["error_type", "count", "severity", "example"]
        )

    errors["error_type"] = errors["message"].apply(normalize_error)

    grouped = (
        errors.groupby("error_type")
        .agg(
            count=("error_type", "size"),
            example=("message", "first")
        )
        .reset_index()
    )

    def severity(count):
        if count >= 5:
            return "CRITICAL"
        if count >= 3:
            return "HIGH"
        return "MEDIUM"

    grouped["severity"] = grouped["count"].apply(severity)

    return grouped.sort_values("count", ascending=False)


# ============================================================
# RULE BASED AI EXPLANATION
# ============================================================

def rule_based_explanation(error):
    text = error.lower()

    if "database connection" in text:
        return {
            "meaning": "The application could not establish a connection with the database.",
            "cause": "Database server may be unavailable, overloaded, unreachable, or connection settings may be incorrect.",
            "impact": "Database-dependent operations may fail.",
            "fix": "Check database availability, credentials, connection string, network connectivity, and connection pool limits."
        }

    if "authentication" in text or "login failed" in text:
        return {
            "meaning": "An authentication attempt was unsuccessful.",
            "cause": "Invalid credentials, expired session, incorrect permissions, or a security configuration issue.",
            "impact": "Users may be unable to access the application.",
            "fix": "Verify credentials, authentication configuration, account status, and access permissions."
        }

    if "memory" in text:
        return {
            "meaning": "The system or application is using a high amount of memory.",
            "cause": "Large workloads, memory leaks, too many processes, or insufficient available RAM.",
            "impact": "Application performance may decrease and crashes may occur.",
            "fix": "Inspect memory-consuming processes, check for leaks, reduce workload, and increase available memory if necessary."
        }

    if "disk" in text or "space" in text:
        return {
            "meaning": "Available disk storage is becoming low.",
            "cause": "Large files, logs, caches, temporary files, or insufficient disk capacity.",
            "impact": "Applications may fail to write files or databases may become unstable.",
            "fix": "Remove unnecessary files, rotate logs, clear caches, and monitor disk usage."
        }

    if "file not found" in text:
        return {
            "meaning": "The application attempted to access a file that could not be located.",
            "cause": "Incorrect path, deleted file, renamed file, or missing deployment resource.",
            "impact": "The operation depending on that file may fail.",
            "fix": "Verify the file path, permissions, deployment package, and file existence."
        }

    return {
        "meaning": "The application reported an error condition.",
        "cause": "The exact root cause requires additional application context.",
        "impact": "The operation associated with this log entry may have failed.",
        "fix": "Inspect surrounding logs, reproduce the issue, and check the related application component."
    }


# ============================================================
# OLLAMA AI
# ============================================================

def ollama_explanation(error, model="llama3.2:3b"):
    prompt = f"""
You are a senior system administrator.

Analyze this system log error:

{error}

Return exactly four sections:

Meaning:
Cause:
Impact:
Recommended Fix:

Keep the answer practical and concise.
"""

    try:
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False
            },
            timeout=30
        )

        if response.status_code == 200:
            data = response.json()
            return data.get("response", "")

    except Exception:
        pass

    return None


# ============================================================
# SAVE HISTORY
# ============================================================

def save_history(filename, df, score):
    errors = int((df["level"] == "ERROR").sum())
    warnings = int((df["level"] == "WARNING").sum())
    info = int((df["level"] == "INFO").sum())
    critical = int((df["level"] == "CRITICAL").sum())

    conn = sqlite3.connect(DB_NAME)

    conn.execute("""
        INSERT INTO analysis_history
        (filename, analyzed_at, total_logs, errors, warnings, info,
         health_score, critical_errors)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        filename,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        len(df),
        errors,
        warnings,
        info,
        score,
        critical
    ))

    conn.commit()
    conn.close()


def load_history():
    conn = sqlite3.connect(DB_NAME)

    df = pd.read_sql_query(
        "SELECT * FROM analysis_history ORDER BY id DESC",
        conn
    )

    conn.close()

    return df


# ============================================================
# EXPORT
# ============================================================

def dataframe_to_csv(df):
    return df.to_csv(index=False).encode("utf-8")


def create_json_report(df, score):
    report = {
        "generated_at": datetime.now().isoformat(),
        "total_logs": len(df),
        "health_score": score,
        "level_counts": df["level"].value_counts().to_dict(),
        "logs": df.astype(str).to_dict(orient="records")
    }

    return json.dumps(report, indent=4).encode("utf-8")


def create_text_report(df, score):
    counts = df["level"].value_counts()

    lines = []

    lines.append("LOGGUARD SYSTEM LOG ANALYSIS REPORT")
    lines.append("=" * 50)
    lines.append("")
    lines.append(f"Generated: {datetime.now()}")
    lines.append(f"Total Logs: {len(df)}")
    lines.append(f"Health Score: {score}/100")
    lines.append("")
    lines.append("LOG LEVEL STATISTICS")
    lines.append("-" * 30)

    for level, count in counts.items():
        lines.append(f"{level}: {count}")

    lines.append("")
    lines.append("TOP ERRORS")
    lines.append("-" * 30)

    groups = get_error_groups(df)

    for _, row in groups.head(10).iterrows():
        lines.append(
            f"{row['count']}x | {row['severity']} | {row['example']}"
        )

    return "\n".join(lines).encode("utf-8")


# ============================================================
# SESSION STATE
# ============================================================

if "df" not in st.session_state:
    st.session_state.df = pd.DataFrame()

if "filename" not in st.session_state:
    st.session_state.filename = ""

if "analysis_saved" not in st.session_state:
    st.session_state.analysis_saved = False


# ============================================================
# SIDEBAR
# ============================================================

st.sidebar.markdown("## 🚨 LogGuard")
st.sidebar.caption("AI-Powered System Log Analyzer")

st.sidebar.markdown("---")

page = st.sidebar.radio(
    "Navigation",
    [
        "📊 Dashboard",
        "📁 Upload Logs",
        "🔍 Log Explorer",
        "🚨 Error Analysis",
        "🤖 AI Explanation",
        "💾 History",
        "📥 Export"
    ]
)

st.sidebar.markdown("---")

st.sidebar.caption("LogGuard v1.0")
st.sidebar.caption("System monitoring & diagnostics platform")


# ============================================================
# HERO
# ============================================================

st.markdown("""
<div class="hero">
    <h1>🚨 LogGuard</h1>
    <p>AI-Powered System Log Analyzer</p>
    <p>Upload logs, detect problems, analyze patterns, and generate actionable insights.</p>
</div>
""", unsafe_allow_html=True)


# ============================================================
# UPLOAD PAGE
# ============================================================

if page == "📁 Upload Logs":

    st.markdown("## 📁 Upload System Logs")

    uploaded = st.file_uploader(
        "Choose a log file",
        type=["log", "txt"]
    )

    if uploaded:

        text = uploaded.read().decode(
            "utf-8",
            errors="ignore"
        )

        df = parse_logs(text, uploaded.name)

        if df.empty:

            st.error(
                "No valid log entries found. "
                "Expected format: YYYY-MM-DD HH:MM:SS LEVEL message"
            )

        else:

            st.session_state.df = df
            st.session_state.filename = uploaded.name
            st.session_state.analysis_saved = False

            score = calculate_health_score(df)

            save_history(
                uploaded.name,
                df,
                score
            )

            st.session_state.analysis_saved = True

            st.success(
                f"Successfully analyzed {len(df)} log entries!"
            )

            st.markdown("### 📊 Analysis Result")

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

            st.markdown("### ⚡ Quick Statistics")

            c1, c2, c3, c4 = st.columns(4)

            c1.metric(
                "🔴 Errors",
                int((df["level"] == "ERROR").sum())
            )

            c2.metric(
                "🟠 Warnings",
                int((df["level"] == "WARNING").sum())
            )

            c3.metric(
                "🔵 Info",
                int((df["level"] == "INFO").sum())
            )

            c4.metric(
                "💚 Health",
                f"{score}/100"
            )


# ============================================================
# CHECK DATA
# ============================================================

df = st.session_state.df


# ============================================================
# DASHBOARD
# ============================================================

if page == "📊 Dashboard":

    if df.empty:

        st.info(
            "No logs available yet. Go to **Upload Logs** to add a log file."
        )

    else:

        score = calculate_health_score(df)
        status, box_type = health_status(score)

        st.markdown("## 📊 System Overview")

        c1, c2, c3, c4, c5 = st.columns(5)

        c1.metric("📄 Total Logs", len(df))
        c2.metric("🔴 Errors", int((df["level"] == "ERROR").sum()))
        c3.metric("🟠 Warnings", int((df["level"] == "WARNING").sum()))
        c4.metric("🔵 Info", int((df["level"] == "INFO").sum()))
        c5.metric("💚 Health Score", f"{score}/100")

        st.markdown("---")

        if box_type == "success":
            st.markdown(
                f'<div class="success-box"><b>{status}</b><br>'
                f'System appears to be operating normally.</div>',
                unsafe_allow_html=True
            )

        elif box_type == "warning":
            st.markdown(
                f'<div class="warning-box"><b>{status}</b><br>'
                f'Some issues require attention.</div>',
                unsafe_allow_html=True
            )

        else:
            st.markdown(
                f'<div class="danger-box"><b>{status}</b><br>'
                f'Critical problems detected in the logs.</div>',
                unsafe_allow_html=True
            )

        st.markdown("## 📈 Log Distribution")

        counts = df["level"].value_counts()

        st.bar_chart(counts)

        st.markdown("## 📈 Activity Over Time")

        time_df = (
            df.set_index("timestamp")
            .resample("1min")
            .size()
            .rename("log_count")
        )

        st.line_chart(time_df)

        st.markdown("## 🧩 Most Common Errors")

        groups = get_error_groups(df)

        if groups.empty:
            st.success("No errors detected 🎉")

        else:
            st.dataframe(
                groups.head(10),
                use_container_width=True,
                hide_index=True
            )


# ============================================================
# LOG EXPLORER
# ============================================================

if page == "🔍 Log Explorer":

    st.markdown("## 🔍 Log Explorer")

    if df.empty:

        st.info("Upload a log file first.")

    else:

        c1, c2, c3 = st.columns(3)

        with c1:
            levels = st.multiselect(
                "Filter by Level",
                sorted(df["level"].unique()),
                default=sorted(df["level"].unique())
            )

        with c2:
            search = st.text_input(
                "🔎 Search message"
            )

        with c3:
            source = st.multiselect(
                "Filter by Source",
                sorted(df["source"].unique()),
                default=sorted(df["source"].unique())
            )

        filtered = df[
            df["level"].isin(levels) &
            df["source"].isin(source)
        ]

        if search:
            filtered = filtered[
                filtered["message"]
                .str.contains(
                    search,
                    case=False,
                    na=False
                )
            ]

        st.write(
            f"Showing **{len(filtered)}** of **{len(df)}** logs"
        )

        st.dataframe(
            filtered,
            use_container_width=True,
            hide_index=True
        )


# ============================================================
# ERROR ANALYSIS
# ============================================================

if page == "🚨 Error Analysis":

    st.markdown("## 🚨 Error Analysis")

    if df.empty:

        st.info("Upload a log file first.")

    else:

        groups = get_error_groups(df)

        if groups.empty:

            st.success("🎉 No errors detected.")

        else:

            st.markdown("### 🧩 Grouped Errors")

            st.dataframe(
                groups,
                use_container_width=True,
                hide_index=True
            )

            st.markdown("### 🔥 Error Frequency")

            st.bar_chart(
                groups.set_index("example")["count"].head(10)
            )

            st.markdown("### 🧠 Root-Cause Style Insights")

            for _, row in groups.head(10).iterrows():

                explanation = rule_based_explanation(
                    row["example"]
                )

                with st.expander(
                    f"{row['severity']} | "
                    f"{row['count']} occurrences | "
                    f"{row['example']}"
                ):

                    st.write(
                        "**Meaning:**",
                        explanation["meaning"]
                    )

                    st.write(
                        "**Possible Cause:**",
                        explanation["cause"]
                    )

                    st.write(
                        "**Impact:**",
                        explanation["impact"]
                    )

                    st.write(
                        "**Recommended Fix:**",
                        explanation["fix"]
                    )


# ============================================================
# AI EXPLANATION
# ============================================================

if page == "🤖 AI Explanation":

    st.markdown("## 🤖 AI Error Explanation")

    if df.empty:

        st.info("Upload a log file first.")

    else:

        errors = df[
            df["level"].isin(["ERROR", "CRITICAL"])
        ]

        if errors.empty:

            st.success("No errors available for AI analysis.")

        else:

            selected = st.selectbox(
                "Select an error",
                errors["message"].unique()
            )

            st.markdown("### Selected Error")

            st.code(selected)

            ai_enabled = st.checkbox(
                "Use local Ollama AI if available",
                value=True
            )

            if st.button(
                "🤖 Explain Error",
                type="primary"
            ):

                result = None

                if ai_enabled:
                    result = ollama_explanation(selected)

                if result:

                    st.markdown("### 🧠 AI Analysis")
                    st.write(result)

                else:

                    st.info(
                        "Ollama AI is not available. "
                        "Showing LogGuard rule-based analysis."
                    )

                    explanation = rule_based_explanation(
                        selected
                    )

                    st.markdown("### Meaning")
                    st.write(explanation["meaning"])

                    st.markdown("### Possible Cause")
                    st.write(explanation["cause"])

                    st.markdown("### Impact")
                    st.write(explanation["impact"])

                    st.markdown("### Recommended Fix")
                    st.write(explanation["fix"])


# ============================================================
# HISTORY
# ============================================================

if page == "💾 History":

    st.markdown("## 💾 Analysis History")

    history = load_history()

    if history.empty:

        st.info("No previous analyses found.")

    else:

        st.dataframe(
            history,
            use_container_width=True,
            hide_index=True
        )

        st.markdown("### 📊 Historical Health Scores")

        chart_df = history[
            ["analyzed_at", "health_score"]
        ].copy()

        chart_df["analyzed_at"] = pd.to_datetime(
            chart_df["analyzed_at"]
        )

        chart_df = chart_df.set_index(
            "analyzed_at"
        )

        st.line_chart(chart_df)


# ============================================================
# EXPORT
# ============================================================

if page == "📥 Export":

    st.markdown("## 📥 Export Analysis")

    if df.empty:

        st.info("Upload and analyze a log file first.")

    else:

        score = calculate_health_score(df)

        st.success(
            f"Analysis ready for export — Health Score: {score}/100"
        )

        st.markdown("### 📄 CSV")

        st.download_button(
            "⬇️ Download CSV",
            data=dataframe_to_csv(df),
            file_name="logguard_analysis.csv",
            mime="text/csv"
        )

        st.markdown("### 🧾 JSON")

        st.download_button(
            "⬇️ Download JSON",
            data=create_json_report(df, score),
            file_name="logguard_analysis.json",
            mime="application/json"
        )

        st.markdown("### 📋 Text Report")

        st.download_button(
            "⬇️ Download Report",
            data=create_text_report(df, score),
            file_name="logguard_report.txt",
            mime="text/plain"
        )

        st.markdown("---")

        st.markdown("### 📊 Report Preview")

        st.code(
            create_text_report(df, score).decode("utf-8")
        )


# ============================================================
# FOOTER
# ============================================================

st.markdown("""
<div class="footer">
    🚨 <b>LogGuard</b> — AI-Powered System Log Analyzer<br>
    Built with Python • Streamlit • Pandas • SQLite • Ollama
</div>
""", unsafe_allow_html=True)