import os
import secrets
import logging
# pyrefly: ignore [missing-import]
from flask import Flask, session, request, abort, render_template

from database.db import init_db
from models.ml_model import get_model
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.detection import detection_bp
from routes.reports import reports_bp

# Set up logging configuration
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def get_secret_key():
    """
    Retrieves secret key following secure multi-tiered fallback.
    Environment Variable -> Local secret_key.txt file -> Ephemeral Cryptographic Random.
    """
    if os.environ.get('FLASK_SECRET_KEY'):
        return os.environ.get('FLASK_SECRET_KEY')
        
    key_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'secret_key.txt')
    if os.path.exists(key_file):
        try:
            with open(key_file, 'r') as f:
                return f.read().strip()
        except Exception as e:
            logging.error(f"Error reading existing secret key file: {e}")
            
    # Fallback to random generation
    logging.warning("Generating ephemeral secret. Instance-isolated!")
    new_key = secrets.token_hex(32)
    try:
        with open(key_file, 'w') as f:
            f.write(new_key)
    except Exception as e:
        logging.error(f"Failed to write generated secret key to file: {e}")
    return new_key

app = Flask(__name__)

# Security Hardened Configuration
app.config['SECRET_KEY'] = get_secret_key()
app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024  # Max 1MB file uploads to prevent Denial of Service

# Hardening session cookies against theft
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,    # Blocks javascript from reading session cookie (mitigates XSS)
    SESSION_COOKIE_SAMESITE='Lax',     # Mitigates Clickjacking / CSRF
    SESSION_COOKIE_SECURE=False       # Set to True in production (requires HTTPS)
)

# Initialize database schema and training models on startup
logging.info("Initializing database...")
init_db()

logging.info("Loading Phishing URL detection Machine Learning model...")
get_model()

# Register routes/blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(dashboard_bp)
app.register_blueprint(detection_bp)
app.register_blueprint(reports_bp)

# --- Security Controls ---

@app.context_processor
def inject_csrf_token():
    """Generates and injects a synchronizer CSRF token into all templates."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return dict(csrf_token=session['csrf_token'])

@app.before_request
def verify_csrf_token():
    """
    Validates CSRF token on all state-changing requests (POST, PUT, DELETE, PATCH).
    Excludes check if request is not state-changing.
    """
    if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
        # Retrieve token from form or custom request headers
        token = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token')
        session_token = session.get('csrf_token')
        
        if not token or not session_token or token != session_token:
            logging.warning(f"CSRF verification failed from IP {request.remote_addr}")
            abort(400, "CSRF verification failed: Token missing or invalid.")

# --- Custom Error Handlers ---

@app.errorhandler(400)
def bad_request_error(error):
    return render_template('errors.html', code=400, message=str(error.description)), 400

@app.errorhandler(403)
def forbidden_error(error):
    return render_template('errors.html', code=403, message="Access Denied: You do not have permissions for this resource."), 403

@app.errorhandler(404)
def not_found_error(error):
    return render_template('errors.html', code=404, message="Resource not found."), 404

@app.errorhandler(500)
def internal_server_error(error):
    logging.error(f"Internal server error occurred: {error}")
    return render_template('errors.html', code=500, message="An internal database or server error occurred. Analysts have been notified."), 500

if __name__ == '__main__':
    # LISTEN ONLY ON LOCALHOST (127.0.0.1) FOR SECURITY
    app.run(host='127.0.0.1', port=5000, debug=True)
