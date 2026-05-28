import re
from flask import Blueprint, request, redirect, url_for, session, flash, render_template, abort
from werkzeug.security import generate_password_hash, check_password_hash
from database.db import get_db_connection

auth_bp = Blueprint('auth', __name__)

def check_password_strength(password):
    """
    Validates password strength according to secure design requirements:
    - Minimum 8 characters
    - Must contain uppercase, lowercase, numbers, and special characters
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one number."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "Password must contain at least one special character."
    return True, "Strong password."

@auth_bp.route('/signup', methods=['GET', 'POST'])
def signup():
    if 'user_id' in session:
        return redirect(url_for('dashboard.home'))
        
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            flash("All fields are required.", "danger")
            return render_template('signup.html')
            
        # Validate username (alphanumeric, 3-20 characters)
        if not re.match(r"^[a-zA-Z0-9_]{3,20}$", username):
            flash("Username must be 3-20 characters and contain only letters, numbers, and underscores.", "danger")
            return render_template('signup.html')
            
        # Validate password strength
        is_strong, msg = check_password_strength(password)
        if not is_strong:
            flash(msg, "danger")
            return render_template('signup.html')
            
        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
            if cursor.fetchone():
                flash("Username already exists.", "danger")
                return render_template('signup.html')
                
            # Hashing credentials with memory-hard scrypt
            pwd_hash = generate_password_hash(password, method='scrypt')
            
            # Default role is analyst; admin must be seeded.
            cursor.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, pwd_hash, 'analyst')
            )
            conn.commit()
            
            # Add security audit log
            cursor.execute(
                "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
                ("Authentication", username, "Low", f"New user account registered successfully with analyst role.")
            )
            conn.commit()
            
            flash("Signup successful! Please login.", "success")
            return redirect(url_for('auth.login'))
        except Exception as e:
            # Generic message for user, details logged internally
            print(f"Signup error: {e}")
            flash("An error occurred during sign up. Please try again.", "danger")
        finally:
            conn.close()
            
    return render_template('signup.html')

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard.home'))
        
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            flash("All fields are required.", "danger")
            return render_template('login.html')
            
        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()
            
            if user and check_password_hash(user['password_hash'], password):
                # Regenerate session on login to prevent session fixation
                session.clear()
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['role'] = user['role']
                
                # Register security audit log
                cursor.execute(
                    "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
                    ("Authentication", username, "Low", f"User logged in successfully. Role: {user['role']}.")
                )
                conn.commit()
                
                flash("Logged in successfully!", "success")
                return redirect(url_for('dashboard.home'))
            else:
                # Log failed login attempt without recording password!
                cursor.execute(
                    "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
                    ("Failed Login", username or request.remote_addr, "Medium", f"Failed authentication attempt for username: '{username}' from IP {request.remote_addr}")
                )
                # Create an alert if multiple failed logins occur
                cursor.execute(
                    "SELECT COUNT(*) FROM threat_logs WHERE type = 'Failed Login' AND source = ? AND timestamp > datetime('now', '-5 minutes')",
                    (username or request.remote_addr,)
                )
                failed_count = cursor.fetchone()[0]
                if failed_count >= 3:
                    cursor.execute(
                        "INSERT INTO alerts (message, type, status) VALUES (?, ?, ?)",
                        (f"Multiple failed login attempts ({failed_count}) detected for '{username}'", "Authentication", "Unread")
                    )
                conn.commit()
                
                flash("Invalid username or password.", "danger")
        except Exception as e:
            print(f"Login error: {e}")
            flash("An error occurred. Please try again.", "danger")
        finally:
            conn.close()
            
    return render_template('login.html')

@auth_bp.route('/logout', methods=['POST'])
def logout():
    # Invalidate session
    username = session.get('username', 'Unknown')
    session.clear()
    
    # Audit log the logout event
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO threat_logs (type, source, severity, details) VALUES (?, ?, ?, ?)",
        ("Authentication", username, "Low", f"User logged out successfully.")
    )
    conn.commit()
    conn.close()
    
    flash("You have been logged out.", "success")
    return redirect(url_for('auth.login'))
