import os
import re
import uuid
# pyrefly: ignore [missing-import]
from flask import Blueprint, render_template, request, redirect, url_for, session, jsonify, flash
# pyrefly: ignore [missing-import]
from werkzeug.utils import secure_filename
from database.db import get_db_connection
from models.ml_model import predict_url
from routes.dashboard import login_required

detection_bp = Blueprint('detection', __name__)

# Sandbox folder for logs - outside the web-root template and static directories
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'logs_uploads')
ALLOWED_EXTENSIONS = {'txt', 'log', 'csv'}

# Pre-defined IP blacklist
IP_BLACKLIST = {
    '198.51.100.22': {'type': 'Botnet Command & Control', 'severity': 'High'},
    '203.0.113.5': {'type': 'SSH Brute Force Source', 'severity': 'High'},
    '185.220.101.5': {'type': 'Tor Exit Node / Anonymizer', 'severity': 'Medium'},
    '45.227.254.12': {'type': 'Malicious Scanner', 'severity': 'Medium'},
    '198.51.100.12': {'type': 'Brute Force / Credential Stuffing', 'severity': 'High'}
}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@detection_bp.route('/detection')
@login_required
def scan_home():
    return render_template('detection.html')

@detection_bp.route('/detection/url', methods=['POST'])
@login_required
def scan_url():
    url = request.form.get('url', '').strip()
    if not url:
        return jsonify({"status": "error", "message": "No URL provided."}), 400
        
    # Standard URL validation check
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
        
    # Heuristics/regex analysis
    regex_flagged = False
    reasons = []
    
    # 1. Check for IP address in URL host
    host_match = re.search(r'https?://([^/]+)', url)
    if host_match:
        host = host_match.group(1).split(':')[0]
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', host):
            regex_flagged = True
            reasons.append("Hostname is a direct IP address (frequently used in bypass attempts).")
            
    # 2. Check for suspicious keywords in the path
    suspicious_keywords = ['login', 'verify', 'update', 'secure', 'bank', 'paypal', 'account', 'signin']
    url_lower = url.lower()
    for kw in suspicious_keywords:
        if kw in url_lower and not any(ok in url_lower for ok in ['paypal.com', 'chase.com', 'bankofamerica.com', 'google.com', 'github.com']):
            regex_flagged = True
            reasons.append(f"Contains phishing keyword '{kw}' outside trusted domain boundaries.")
            
    # 3. Check for excess dots
    if url_lower.count('.') > 3:
        regex_flagged = True
        reasons.append("High number of dots in domain (subdomain hijacking indicator).")
        
    # ML Prediction
    ml_res = predict_url(url)
    is_malicious = (ml_res['prediction'] == 'Malicious') or regex_flagged
    confidence = ml_res['confidence']
    
    severity = "Low"
    if is_malicious:
        severity = "Critical" if confidence > 85 else ("High" if confidence > 70 else "Medium")
        
    # Write to database if identified as malicious
    if is_malicious:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Log to threat logs
        details = f"ML Prediction: Malicious ({confidence}% confidence). " + " ".join(reasons)
        cursor.execute(
            "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
            ("Phishing URL", url, severity, details)
        )
        
        # Create user notification alert
        alert_msg = f"Critical Security Alert: User accessed suspected phishing URL: {url[:50]}..."
        cursor.execute(
            "INSERT INTO alerts (message, type, status) VALUES (?, ?, ?)",
            (alert_msg, "Threat", "Unread")
        )
        conn.commit()
        conn.close()
        
    return jsonify({
        "status": "success",
        "url": url,
        "regex_flagged": regex_flagged,
        "reasons": reasons,
        "ml_prediction": ml_res['prediction'],
        "ml_confidence": confidence,
        "final_classification": "Malicious" if is_malicious else "Safe",
        "severity": severity,
        "recommendation": "Block domain access on edge DNS servers." if is_malicious else "Safe to proceed."
    })

@detection_bp.route('/detection/ip', methods=['POST'])
@login_required
def scan_ip():
    ip = request.form.get('ip', '').strip()
    if not ip:
        return jsonify({"status": "error", "message": "No IP address provided."}), 400
        
    # Validate IPv4 format
    if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
        return jsonify({"status": "error", "message": "Invalid IPv4 format."}), 400
        
    parts = ip.split('.')
    if any(int(p) > 255 or int(p) < 0 for p in parts):
        return jsonify({"status": "error", "message": "Invalid IP octets."}), 400
        
    is_blocked = ip in IP_BLACKLIST
    
    if is_blocked:
        threat_info = IP_BLACKLIST[ip]
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Insert threat log
        details = f"Known Blacklisted IP. Type: {threat_info['type']}"
        cursor.execute(
            "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
            ("Malicious IP", ip, threat_info['severity'], details)
        )
        
        # Create Alert
        alert_msg = f"Warning: Connection attempt from malicious blacklisted IP: {ip}"
        cursor.execute(
            "INSERT INTO alerts (message, type, status) VALUES (?, ?, ?)",
            (alert_msg, "Threat", "Unread")
        )
        
        conn.commit()
        conn.close()
        
        return jsonify({
            "status": "success",
            "ip": ip,
            "blacklisted": True,
            "type": threat_info['type'],
            "severity": threat_info['severity'],
            "recommendation": "Apply null route rule in firewall settings."
        })
    else:
        return jsonify({
            "status": "success",
            "ip": ip,
            "blacklisted": False,
            "recommendation": "No threat indicators found."
        })

@detection_bp.route('/logs', methods=['GET', 'POST'])
@login_required
def logs_analyzer():
    anomalies = []
    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    total_lines = 0
    filename_saved = ""
    
    if request.method == 'POST':
        # Check if file exists in request
        if 'logfile' not in request.files:
            flash("No file upload requested.", "danger")
            return redirect(request.url)
            
        file = request.files['logfile']
        if file.filename == '':
            flash("No file selected.", "danger")
            return redirect(request.url)
            
        if file and allowed_file(file.filename):
            # Enforce 1MB limit in python as second-tier protection
            file.seek(0, os.SEEK_END)
            file_length = file.tell()
            file.seek(0) # Reset pointer
            
            if file_length > 1 * 1024 * 1024:
                flash("File size exceeds the 1MB limit.", "danger")
                return redirect(request.url)
                
            # Rename file to a random UUID to avoid directory traversal
            # Do NOT use secure_filename(file.filename) directly since user controls it
            file_ext = file.filename.rsplit('.', 1)[1].lower()
            random_filename = f"{uuid.uuid4()}.{file_ext}"
            
            os.makedirs(UPLOAD_FOLDER, exist_ok=True)
            file_path = os.path.join(UPLOAD_FOLDER, random_filename)
            file.save(file_path)
            filename_saved = file.filename
            
            # Analyze log contents
            conn = get_db_connection()
            cursor = conn.cursor()
            
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    for line_num, line in enumerate(f, 1):
                        total_lines += 1
                        line_lower = line.lower()
                        
                        # Match rules for threat severity
                        matched = False
                        severity = None
                        threat_type = None
                        details = None
                        
                        if any(kw in line_lower for kw in ['trojan', 'backdoor', 'shellcode', 'ransomware', 'malware']):
                            matched = True
                            severity = "Critical"
                            threat_type = "Malware Sample"
                            details = f"Malware signature match found at line {line_num}."
                        elif any(kw in line_lower for kw in ['union select', 'drop table', 'select * from users', 'script>', 'javascript:']):
                            matched = True
                            severity = "High"
                            threat_type = "Web Exploitation"
                            details = f"SQL Injection/XSS pattern identified at line {line_num}."
                        elif any(kw in line_lower for kw in ['failed login', 'unauthorized', 'access denied', '403 forbidden', '401 unauthorized']):
                            matched = True
                            severity = "Medium"
                            threat_type = "Failed Login"
                            details = f"Authentication failure code found at line {line_num}."
                        elif any(kw in line_lower for kw in ['nmap', 'port scan', 'connection refused']):
                            matched = True
                            severity = "Low"
                            threat_type = "Network Scan"
                            details = f"Network mapping activity suspected at line {line_num}."
                            
                        if matched:
                            severity_counts[severity] += 1
                            anomaly_detail = {
                                "line": line_num,
                                "content": line.strip()[:120], # truncate to prevent rendering lag
                                "type": threat_type,
                                "severity": severity,
                                "description": details
                            }
                            anomalies.append(anomaly_detail)
                            
                            # Insert into database
                            cursor.execute(
                                "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
                                (threat_type, f"Uploaded Log: {filename_saved}", severity, f"Line {line_num}: {line.strip()[:200]}")
                            )
                            
                            # Create alerts for Critical and High threats
                            if severity in ["High", "Critical"]:
                                cursor.execute(
                                    "INSERT INTO alerts (message, type, status) VALUES (?, ?, ?)",
                                    (f"Log Analyzer: Found {severity} threat ({threat_type}) in {filename_saved}", "Threat", "Unread")
                                )
                conn.commit()
                flash("Log file uploaded and parsed successfully.", "success")
            except Exception as e:
                print(f"Log analysis error: {e}")
                flash("Error parsing log file.", "danger")
            finally:
                conn.close()
        else:
            flash("Invalid file format. Please upload .txt, .log, or .csv files.", "danger")
            
    return render_template(
        'logs.html',
        anomalies=anomalies,
        severity_counts=severity_counts,
        total_lines=total_lines,
        filename=filename_saved
    )
