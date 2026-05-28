import os
import sqlite3
# pyrefly: ignore [missing-import]
from werkzeug.security import generate_password_hash

DATABASE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cyber_security.db')
SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'schema.sql')

def get_db_connection():
    """Establish a connection to the SQLite database with row factory enabled."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize the database schema and seed it with initial admin/analyst users and sample data."""
    # Ensure database directory exists
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Read and execute schema
    with open(SCHEMA_PATH, 'r') as f:
        schema_sql = f.read()
    cursor.executescript(schema_sql)
    conn.commit()
    
    # Seed default users if table is empty
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        # Default Admin credentials: admin / AdminPass123!
        # Default Analyst credentials: analyst / AnalystPass123!
        # Both passwords satisfy the 8+ char rule, containing multiple char types for strength.
        admin_hash = generate_password_hash("AdminPass123!", method="scrypt")
        analyst_hash = generate_password_hash("AnalystPass123!", method="scrypt")
        
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("admin", admin_hash, "admin")
        )
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("analyst", analyst_hash, "analyst")
        )
        conn.commit()
        print("Database seeded with default users: 'admin' and 'analyst'")

    # Seed default incidents if table is empty
    cursor.execute("SELECT COUNT(*) FROM incidents")
    if cursor.fetchone()[0] == 0:
        sample_incidents = [
            ("SQL Injection Attempt", "Detected SQL injection signatures in URL parameter on login endpoint.", "High", "New", "192.168.1.45"),
            ("Phishing URL Clicked", "Analyst workstation visited malicious domain: signin-verify-paypal.com", "Critical", "In Progress", "10.0.2.15"),
            ("Multiple Failed Logins", "Brute-force pattern detected: 10 failed login attempts from IP 198.51.100.12 within 30 seconds.", "Medium", "New", "198.51.100.12"),
            ("Port Scanning Incident", "Host scanning multiple external ports on target firewall.", "Low", "Resolved", "203.0.113.88")
        ]
        cursor.executemany(
            "INSERT INTO incidents (title, description, severity, status, source_ip) VALUES (?, ?, ?, ?, ?)",
            sample_incidents
        )
        conn.commit()

    # Seed default threat logs if table is empty
    cursor.execute("SELECT COUNT(*) FROM threat_logs")
    if cursor.fetchone()[0] == 0:
        sample_threat_logs = [
            ("Phishing URL", "http://update-secure-login-chasebank.com/signin", "Critical", "User submitted credentials on a detected phishing URL."),
            ("Malicious IP", "198.51.100.22", "High", "IP matching global feed listing for known botnet Command and Control (C2)."),
            ("Failed Login", "admin", "Low", "Failed login attempt on '/login' route from IP 192.168.1.102."),
            ("Malware Sample", "system-update.exe", "High", "File upload match for Trojan horse signature (Win32.Trojan.Downloader)."),
            ("Phishing URL", "http://win-free-giftcard-now.info/promotions", "Medium", "Suspicious spam redirect found in client logs."),
            ("Malicious IP", "203.0.113.5", "High", "IP address flagged for continuous SSH brute force attempts.")
        ]
        cursor.executemany(
            "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
            sample_threat_logs
        )
        conn.commit()

    # Seed default alerts if table is empty
    cursor.execute("SELECT COUNT(*) FROM alerts")
    if cursor.fetchone()[0] == 0:
        sample_alerts = [
            ("Critical Threat Alert: User accessed verified phishing domain.", "Threat", "Unread"),
            ("Failed login threshold exceeded for user 'admin' from 198.51.100.12.", "Authentication", "Unread"),
            ("System Warning: Memory usage exceeded 90% on main log analyzer daemon.", "System", "Read")
        ]
        cursor.executemany(
            "INSERT INTO alerts (message, type, status) VALUES (?, ?, ?)",
            sample_alerts
        )
        conn.commit()

    conn.close()

if __name__ == "__main__":
    init_db()
