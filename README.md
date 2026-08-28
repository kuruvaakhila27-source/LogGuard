# 🚨 LogGuard — AI-Powered System Log Analyzer

LogGuard is a Python-based system log analysis platform that helps users
upload, analyze, filter, and understand application/system logs.

It automatically detects errors and warnings, groups recurring problems,
calculates a system health score, stores analysis history, and generates
actionable troubleshooting insights.

[🚀 Live Demo](https://logguard-jqgz4xtuw4sdnpmsdp23vf.streamlit.app/)


## ✨ Features

- 📊 Interactive monitoring dashboard
- 🔍 Log search and filtering
- 🚨 Error grouping and severity analysis
- 🤖 AI-powered error explanation with Ollama
- 🧠 Rule-based fallback when local AI is unavailable
- 📈 Time-based log activity analysis
- 🧩 Most common error detection
- 🟢🟠🔴 System health score
- 💾 SQLite analysis history
- 📥 CSV, JSON and text report export
- 🖥️ Professional Streamlit interface

## 🛠️ Tech Stack

- Python
- Streamlit
- Pandas
- SQLite
- Requests
- Ollama
- Regular Expressions

## 🏗️ Architecture

```text
Log File
   ↓
Log Parser
   ↓
Log Analysis Engine
   ↓
┌───────────────┬────────────────┐
│ Error Analysis│ Health Scoring  │
└───────────────┴────────────────┘
        ↓
 Dashboard + Explorer
        ↓
 AI Explanation
        ↓
 SQLite History
        ↓
 CSV / JSON / Report
📋 Supported Log Format
LogGuard currently supports log entries in this format:
YYYY-MM-DD HH:MM:SS LEVEL MESSAGE
Example:
2026-08-28 09:20:15 ERROR Database connection failed
2026-08-28 09:25:47 WARNING Disk space running low
2026-08-28 09:29:54 INFO User login successful
🚀 Installation
Clone the repository:
git clone https://github.com/YOUR-USERNAME/LogGuard.git
cd LogGuard
Create a virtual environment:
python -m venv venv
Activate it on Windows:
venv\Scripts\activate
Install dependencies:
pip install -r requirements.txt
▶️ Run the Application
streamlit run app.py
The application will open in your browser.
🤖 Optional AI Support
LogGuard can use Ollama for local AI-powered error explanations.
If Ollama is unavailable, LogGuard automatically uses its built-in
rule-based troubleshooting system.
📊 Example Analysis
For a sample log containing:
ERROR Database connection failed
ERROR Authentication failed
WARNING High memory usage detected
LogGuard can provide:
- Error statistics
- Recurring error detection
- Severity classification
- Health score
- Possible causes
- Recommended fixes
- Historical analysis
- Exportable reports
🔐 Privacy
LogGuard is designed to analyze uploaded logs locally.
When Ollama is configured, AI analysis can be performed using a local
Ollama model instead of sending log contents to an external AI service.
🔮 Future Improvements
- Real-time log monitoring
- Support for additional log formats
- Advanced anomaly detection
- Email/notification alerts
- Docker deployment
- Cloud deployment
- More AI-powered root-cause analysis
