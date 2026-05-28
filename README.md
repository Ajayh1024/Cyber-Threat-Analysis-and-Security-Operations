# 🛡️ Cyber Threat Analysis & Security Operations Console

[![Python Version](https://img.shields.io/badge/python-3.8%20%7C%203.9%20%7C%203.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![Flask Version](https://img.shields.io/badge/flask-3.0%2B-green.svg)](https://flask.palletsprojects.com/)
[![Scikit-Learn](https://img.shields.io/badge/scikit--learn-1.3%2B-orange.svg)](https://scikit-learn.org/)
[![Bootstrap](https://img.shields.io/badge/bootstrap-5.3-purple.svg)](https://getbootstrap.com/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

An advanced, integrated, web-based **Security Operations Center (SOC) Dashboard & Threat Analysis Platform**. Designed to showcase real-world cybersecurity methodologies, this platform integrates machine learning URL classification, pattern-matching log analysis, firewall/IP blocklist audits, role-based access control (RBAC), and interactive canvas visualizations inside a modern, hacker-themed dark dashboard.

---

## 🗺️ System Architecture

Examiners and project panels can refer to the diagram below to understand the internal flow of data and security controls:

```mermaid
graph TD
    User([Analyst Browser]) -->|HTTPS Requests| RouteAuth[auth.py Blueprint]
    User -->|AJAX / JSON / Websockets| RouteDash[dashboard.py Blueprint]
    User -->|Log File Uploads| RouteDetect[detection.py Blueprint]
    User -->|PDF Export Request| RouteReport[reports.py Blueprint]
    
    subgraph Security Middleware
        CSRF{CSRF Verification}
        RBAC{RBAC Filter}
        SessionHandler[Session Hardener HttpOnly/SameSite]
    end
    
    RouteAuth --> CSRF
    RouteDash --> CSRF
    RouteDetect --> CSRF
    
    CSRF --> RBAC
    RBAC --> SessionHandler
    
    subgraph Core Engines
        DB[(SQLite Database)]
        ML[Random Forest URL Classifier]
        Parser[Regex Ingestor & Analyzer]
        ReportLab[PDF Compiler]
    end
    
    SessionHandler --> DB
    RouteDetect -->|Extract Features| ML
    RouteDetect -->|Rename UUID & Scan| Parser
    RouteReport -->|Aggregate Metrics| ReportLab
```

---

## 🚀 Key Modules & Features

### 1. Unified Dashboard Command Center
- **Real-Time Visualizations**: Interactive telemetry powered by **Chart.js** displaying threat type distributions (doughnut chart), severity spread (bar chart), and daily log ingestion frequencies (line chart).
- **Alerts Command Feed**: Instant, filterable dashboard notification feed to display security breaches. Analysts can clear and acknowledge alerts dynamically without reloading the page.

### 2. SOC Operations & Incident Triage
- **Incident Queue Table**: An interactive incident tracking matrix with role-based state transitions. Analysts can change ticket states (`New` ➡️ `In Progress` ➡️ `Resolved`) directly in the UI.
- **Canvas-Animated Attack Simulation**: A beautiful HTML5 canvas-animated global attack matrix that visually maps threat pathways from simulated global vectors (Beijing, Moscow, London, etc.) targeting the host server.

### 3. Machine Learning URL Classifier
- **Random Forest Model**: Trained locally on startup using domain parameters. It translates URL structures into an 8-dimension feature vector:
  - Total URL Length
  - Count of Slashes, Hyphens, and Semicolons
  - Excess Dot counts (indicative of subdomain hijacking)
  - Raw IP address presence (e.g. bypass hosts)
  - Phishing keyword triggers (e.g., `login`, `bank`, `verify` outside trusted namespaces)
- **Heuristic Overrides**: Cross-references predictions against regex validation lists.

### 4. Firewall & IP Audits
- **Malicious IP Checker**: Runs target IPv4 parameters against threat intelligence blacklists (e.g., botnets, SSH brute-forcers, malicious scrapers) and reports CISA recommended actions.

### 5. Safe Log Parser & Ingestion Engine
- **Sandboxed Log Analyzer**: Ingests server logs (`.txt`, `.log`, `.csv`) up to 1MB. Safe parsing rules automatically extract, classify, and database anomalies:
  - **Critical**: Trojan, Backdoor, Ransomware signatures.
  - **High**: SQLi (`UNION SELECT`, database drops) and XSS (`<script>`) payloads.
  - **Medium**: Failed login indicators, `403 Forbidden`, `401 Unauthorized` sequences.
  - **Low**: Network scans (`nmap`, port scans).

### 6. AI Threat Copilot Assistant
- **Safe HTML Appending**: An integrated chatbot answering questions about common OWASP Top 10 vulnerabilities (SQLi, CSRF, XSS, Phishing). Uses safe DOM parsing structures (avoiding dangerous `innerHTML` tags) to render structured replies safely.

### 7. PDF Report Generator
- **ReportLab PDF Exporter**: Compiles database logs, incident states, and severity aggregates into a clean, presentation-ready PDF report on demand.

---

## 🔒 Implemented Security Hardening

This application follows strict, secure-by-default coding standards:

| Security Threat | Technical Countermeasure | Code implementation |
| :--- | :--- | :--- |
| **SQL Injection (SQLi)** | Parameterized Queries | Database parameters are executed separately: `cursor.execute("SELECT * FROM users WHERE username = ?", (user,))`. Never concatenated as strings. |
| **Cross-Site Request Forgery (CSRF)** | Synchronizer Token Pattern | A cryptographically secure random token (`secrets.token_hex(32)`) is generated on login. Every state-changing form includes this token, validated by a Flask `before_request` middleware. |
| **Cross-Site Scripting (XSS)** | Jinja2 Escaping + Text Content | Frontend strictly appends chatbot text using `textContent` and a structured `DOMParser` script, rendering markup safely without script-execution vectors. |
| **Path Traversal / RCE** | Renaming & Extension Whitelists | Uploaded log files are renamed to unpredictable UUIDs (`uuid.uuid4()`), checked against a strict file extension list, and sandboxed outside the templates directory. |
| **Credential Storage Theft** | Memory-hard Cryptographic Hashing | Passwords are hashed using the **Scrypt** key derivation function (`generate_password_hash` with `scrypt` method) preventing rainbow table/brute-force decryption. |
| **Session劫持 / Theft** | Hardened Session Cookies | Cookie values are secured with `HTTPOnly=True` (blocks JavaScript access) and `SameSite='Lax'` (mitigates CSRF/Clickjacking cross-origin leakage). |

---

## 📁 Repository Structure

```
/
├── app.py                     # Main application configuration & startup file
├── secret_key.txt             # Auto-generated Flask cryptographic session secret
├── requirements.txt           # Verified python dependencies
├── README.md                  # Detailed system manual
│
├── database/
│   ├── db.py                  # Database driver & seed loader
│   ├── schema.sql             # SQL database table definitions
│   └── cyber_security.db      # Local SQLite database file (created on startup)
│
├── models/
│   ├── ml_model.py            # Feature extractor & Random Forest model training
│   └── phishing_url_model.pkl # Pickled/saved Random Forest classifier (created on startup)
│
├── routes/
│   ├── auth.py                # Signup, login, logout, and credential auditing
│   ├── dashboard.py           # Metrics data aggregator, chat backend, and SOC triages
│   ├── detection.py           # IP checkers, URL classifiers, and Log uploads
│   └── reports.py             # ReportLab PDF compilation and download
│
├── static/
│   ├── css/
│   │   └── styles.css         # Custom dark cyber console styling
│   └── js/
│       └── dashboard.js       # Chart wiring, Live canvas map, and secure chatbot append
│
├── templates/
│   ├── base.html              # Core navigation layout framework
│   ├── login.html             # Login credentials page
│   ├── signup.html            # User signup portal
│   ├── dashboard.html         # Live alerts and Chart.js metrics grid
│   ├── soc.html               # Live Attack Map, CVE bulletins, incidents, and Chatbot
│   ├── detection.html         # Threat scanners and password audit tool
│   ├── logs.html              # Log upload form and parsed anomalies list
│   └── errors.html            # Error (400, 403, 404, 500) fallback view
│
├── logs/
│   └── sample_logs.txt        # Mock log files for testing the parser
│
└── logs_uploads/              # Target storage for uploaded user logs (created dynamically)
```

---

## ⚙️ Quick Start Guide

### 1. Prerequisites
- **Python 3.8+** installed. You can check your version by running:
  ```bash
  python3 --version
  ```

### 2. Setup Virtual Environment
Clone or copy this repository to your local drive. Navigate to the root folder in your terminal and run:
```bash
# Create the virtual environment
python3 -m venv venv

# Activate the virtual environment
source venv/bin/activate  # macOS / Linux
# venv\Scripts\activate   # Windows
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Execute the Application
```bash
python app.py
```

### 5. Access the Web Dashboard
Open your web browser and navigate to:
```
http://127.0.0.1:5000
```
On the first run, the platform will automatically seed the database schema and train the Random Forest machine learning classifier.

#### Default Access Credentials:
- **Administrator Console**: Username `admin` / Password `AdminPass123!`
- **Analyst Console**: Username `analyst` / Password `AnalystPass123!`

---

## 🎓 Viva & Technical Q&A Preparation

Use this guide to confidently explain the project implementation to examiners or technical reviewers:

### Q1: What is the primary business logic/goal of this project?
**A**: To implement a secure, simulated Security Operations Center (SOC) telemetry board. It demonstrates how security analysts ingest logs, classify threat severity (Low ➡️ Critical), triage incident escalation queues, check URL threat confidence via machine learning models, and export PDF summaries for auditing.

### Q2: How does the Random Forest URL classifier make predictions?
**A**:
1. **Feature Extraction**: In `models/ml_model.py`, the URL string is converted into a list of 8 numerical features: length, slash count, dot count, hyphen count, parameter counts, keyword matches, IP hosting presence, and HTTP protocol flags.
2. **Classifier Model**: These numeric metrics are evaluated by a Scikit-Learn `RandomForestClassifier` trained on a balanced synthetic dataset.
3. **Outcome**: The model calculates a "Malicious" or "Safe" prediction alongside a confidence percentage score.

### Q3: Why did you choose Random Forest instead of deep learning (e.g. CNNs or LSTMs)?
**A**: Random Forest classifiers are ideal for real-time feature-based classification. They prevent overfitting via ensemble decision tree voting, run with low CPU overhead (critical for development on a local Flask server), do not require heavy GPU hardware, and provide excellent predictability on tabular feature metrics.

### Q4: How is CSRF prevention implemented, and why not use Flask-WTF?
**A**: To demonstrate raw security engineering, we built a custom **Synchronizer Token Pattern** middleware.
1. When a user's session is created, the server writes a cryptographically secure random token (`secrets.token_hex(32)`) to `session['csrf_token']`.
2. All POST forms render this token in a hidden HTML field.
3. A `@app.before_request` hook intercepts all state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`). If the form token matches the session token, the database write proceeds; otherwise, the request is instantly aborted with a 400 Bad Request error.

### Q5: How do you prevent SQL Injection vulnerabilities?
**A**: The database layer (`database/db.py`) entirely avoids query string concatenation (e.g. `SELECT * FROM users WHERE name = '` + user + `'`). Instead, we use parameterized query execution. The query string and values are sent to SQLite separately: `cursor.execute("SELECT * FROM users WHERE username = ?", (username,))`. The SQLite driver automatically escapes parameters, ensuring raw inputs cannot manipulate database operations.

### Q6: How does the log parser identify intrusion vectors safely?
**A**:
1. **Denial of Service (DoS) Hardening**: The server enforces a maximum upload payload of 1MB and restricts input extensions to `.txt`, `.log`, and `.csv`.
2. **Arbitrary Execution Containment**: The files are renamed to unpredictable UUIDs (`uuid.uuid4()`) and saved in a sandbox subdirectory outside the templates directory, ensuring that an attacker cannot execute uploaded scripts.
3. **Keyword Parsing**: The server inspects lines for signature patterns:
   - *Malware signatures* (e.g., `trojan`, `backdoor`) ➡️ **Critical**
   - *Exploitation keywords* (e.g., `UNION SELECT`, `<script>`) ➡️ **High**
   - *Auth issues* (e.g., `failed login`, `unauthorized`) ➡️ **Medium**
   - *Scans* (e.g., `nmap`, `port scan`) ➡️ **Low**

### Q7: Explain the Role-Based Access Control (RBAC) mechanism.
**A**: Users are stored with roles `admin` or `analyst` in the SQLite `users` table. Access control is enforced using Python decorators (`@login_required` and `@admin_required`) which wrap Flask routes. If an unauthenticated user or an analyst attempts to access administrative endpoints, they are redirected or presented with a standard `403 Forbidden` error template.
