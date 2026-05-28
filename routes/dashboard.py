from functools import wraps
from flask import Blueprint, render_template, request, redirect, url_for, session, jsonify, flash, abort
from database.db import get_db_connection

dashboard_bp = Blueprint('dashboard', __name__)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for('auth.login'))
        if session.get('role') != 'admin':
            abort(403, "Access denied: Admins only.")
        return f(*args, **kwargs)
    return decorated_function

@dashboard_bp.route('/')
@login_required
def home():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Query summary statistics
    cursor.execute("SELECT COUNT(*) FROM threat_logs")
    total_threats = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM threat_logs WHERE type = 'Malware Sample'")
    malware_alerts = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM threat_logs WHERE type = 'Phishing URL'")
    phishing_attempts = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM threat_logs WHERE type = 'Failed Login'")
    failed_logins = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM threat_logs WHERE type = 'Malicious IP'")
    suspicious_ips = cursor.fetchone()[0]
    
    # Fetch recent unread/read alerts
    cursor.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 5")
    recent_alerts = [dict(row) for row in cursor.fetchall()]
    
    # Fetch recent threat logs
    cursor.execute("SELECT * FROM threat_logs ORDER BY timestamp DESC LIMIT 6")
    recent_logs = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    
    return render_template(
        'dashboard.html',
        total_threats=total_threats,
        malware_alerts=malware_alerts,
        phishing_attempts=phishing_attempts,
        failed_logins=failed_logins,
        suspicious_ips=suspicious_ips,
        recent_alerts=recent_alerts,
        recent_logs=recent_logs
    )

@dashboard_bp.route('/api/chart-data')
@login_required
def chart_data():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Threat counts by type
    cursor.execute("SELECT type, COUNT(*) as count FROM threat_logs GROUP BY type")
    types_data = {row['type']: row['count'] for row in cursor.fetchall()}
    
    # 2. Threat counts by severity
    cursor.execute("SELECT severity, COUNT(*) as count FROM threat_logs GROUP BY severity")
    severity_data = {row['severity']: row['count'] for row in cursor.fetchall()}
    
    # 3. Aggregated Timeline (Grouped by date)
    cursor.execute("""
        SELECT date(timestamp) as log_date, COUNT(*) as count 
        FROM threat_logs 
        GROUP BY log_date 
        ORDER BY log_date ASC 
        LIMIT 10
    """)
    timeline_rows = cursor.fetchall()
    timeline_data = {
        "labels": [row['log_date'] for row in timeline_rows],
        "values": [row['count'] for row in timeline_rows]
    }
    
    conn.close()
    
    # Ensure zero values are represented for charts
    all_types = ["Phishing URL", "Malicious IP", "Failed Login", "Malware Sample", "Authentication"]
    for t in all_types:
        types_data.setdefault(t, 0)
        
    all_severities = ["Low", "Medium", "High", "Critical"]
    for s in all_severities:
        severity_data.setdefault(s, 0)
        
    return jsonify({
        "types": types_data,
        "severities": severity_data,
        "timeline": timeline_data
    })

@dashboard_bp.route('/soc', methods=['GET', 'POST'])
@login_required
def soc():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    if request.method == 'POST':
        # Update incident status (state transition)
        incident_id = request.form.get('incident_id')
        new_status = request.form.get('status')
        
        if incident_id and new_status in ['New', 'In Progress', 'Resolved']:
            # Parameterized SQL write to prevent SQLi
            cursor.execute(
                "UPDATE incidents SET status = ? WHERE id = ?",
                (new_status, incident_id)
            )
            # Log the action in threat logs
            cursor.execute(
                "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
                ("Incident Update", f"Incident #{incident_id}", "Low", f"Status changed to {new_status} by user '{session.get('username')}'")
            )
            conn.commit()
            flash(f"Incident #{incident_id} updated successfully.", "success")
            
    # Fetch all incidents
    cursor.execute("SELECT * FROM incidents ORDER BY created_at DESC")
    incidents = [dict(row) for row in cursor.fetchall()]
    
    # Fetch all alerts
    cursor.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 10")
    alerts = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    
    return render_template('soc.html', incidents=incidents, alerts=alerts)

@dashboard_bp.route('/api/chatbot', methods=['POST'])
@login_required
def chatbot():
    data = request.get_json() or {}
    message = data.get('message', '').strip().lower()
    
    if not message:
        return jsonify({"reply": "System Error: Empty query received."})
        
    # Pre-configured secure answers for the viva presentation / bot assistant
    if "sql injection" in message or "sqli" in message:
        reply = (
            "<strong>SQL Injection (SQLi)</strong> is a vulnerability where an attacker manipulates SQL "
            "queries by injecting malicious input. <br><br>"
            "<strong>Mitigation:</strong> Our application completely prevents SQLi by utilizing <em>parameterized "
            "queries</em> (prepared statements) in <code>db.py</code>. We never concatenate strings directly into SQL."
        )
    elif "phishing" in message or "url" in message:
        reply = (
            "<strong>Phishing URLs</strong> lure users to enter sensitive credentials. <br><br>"
            "<strong>Mitigation:</strong> This application implements URL analysis via standard regex filters and "
            "a custom <em>Random Forest Machine Learning model</em> in <code>ml_model.py</code>, trained on URL length, "
            "special chars, and protocol structures to assign safety confidence scores."
        )
    elif "malware" in message or "virus" in message:
        reply = (
            "<strong>Malware Detection:</strong> Attacks are identified using signatures and behavioral logs. <br><br>"
            "<strong>Log Analyzer:</strong> When log files are uploaded, our engine searches for malicious keywords "
            "(e.g., Trojan, backdoor, downloader, shellcode) and parses them by severity (Critical, High, Medium, Low)."
        )
    elif "csrf" in message:
        reply = (
            "<strong>Cross-Site Request Forgery (CSRF)</strong> forces users to submit unauthorized commands. <br><br>"
            "<strong>Mitigation:</strong> We implement custom <em>Synchronizer Tokens</em>. A secure random CSRF token "
            "is generated and bound to the user's session. Every state-changing request (POST) must supply this token, "
            "which is verified before database updates."
        )
    elif "incident" in message or "soc" in message:
        reply = (
            "<strong>Security Operations Center (SOC):</strong> The SOC interface is used to track and triage threats. <br><br>"
            "<strong>Incident Life Cycle:</strong> 1. Detection (Dashboard/ML) -> 2. Triage (New/In Progress) -> "
            "3. Containment & Remediation (e.g. blocking IP, deleting file) -> 4. Resolution (Resolved status)."
        )
    elif "xss" in message:
        reply = (
            "<strong>Cross-Site Scripting (XSS):</strong> Attacks inject malicious scripts into trusted websites. <br><br>"
            "<strong>Mitigation:</strong> In addition to Jinja2 auto-escaping on the backend, our frontend JavaScript "
            "(<code>dashboard.js</code>) strictly uses <code>textContent</code> to dynamic element insertion. We avoid "
            "using unsafe properties like <code>innerHTML</code>."
        )
    else:
        reply = (
            "Greetings! I am the <strong>SOC Copilot Assistant</strong>. <br><br>"
            "Ask me about: <br>"
            "- <em>SQL Injection</em> (mitigation details)<br>"
            "- <em>Phishing Detection</em> (ML model features)<br>"
            "- <em>XSS / CSRF</em> (dashboard security mechanisms)<br>"
            "- <em>Incident Response</em> (how the SOC panel organizes alerts)"
        )
        
    return jsonify({"reply": reply})

@dashboard_bp.route('/api/alerts/read', methods=['POST'])
@login_required
def mark_alerts_read():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE alerts SET status = 'Read' WHERE status = 'Unread'")
    conn.commit()
    conn.close()
    return jsonify({"status": "success"})
