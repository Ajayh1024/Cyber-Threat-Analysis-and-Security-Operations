import os
import pickle
import re
# pyrefly: ignore [missing-import]
import numpy as np

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'phishing_url_model.pkl')

def extract_features(url):
    """
    Extracts numerical features from a URL for machine learning classification.
    Features returned:
    1. Length of URL
    2. Count of dots '.'
    3. Count of hyphens '-'
    4. Count of slashes '/'
    5. Count of parameters ('?', '=', '&')
    6. Contains IP address in hostname (1/0)
    7. Count of phishing keywords ('paypal', 'login', 'bank', 'secure', 'verify', 'account', 'update', 'signin', 'free', 'giftcard', 'support')
    8. Uses HTTP instead of HTTPS (1/0)
    """
    url_lower = url.lower()
    
    url_length = len(url)
    count_dots = url_lower.count('.')
    count_hyphens = url_lower.count('-')
    count_slash = url_lower.count('/')
    count_params = url_lower.count('?') + url_lower.count('=') + url_lower.count('&')
    
    # Check for IP address in host
    contains_ip = 0
    host_part = url_lower.split('://')[-1].split('/')[0]
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', host_part):
        contains_ip = 1
        
    keywords = ['paypal', 'login', 'bank', 'secure', 'verify', 'account', 'update', 'signin', 'free', 'giftcard', 'support', 'ebay', 'netflix']
    count_keywords = sum(1 for kw in keywords if kw in url_lower)
    
    # HTTP vs HTTPS
    is_http = 1 if url_lower.startswith('http://') else 0
    
    return [url_length, count_dots, count_hyphens, count_slash, count_params, contains_ip, count_keywords, is_http]

def train_model():
    """Trains a simple Random Forest classifier on synthetic data representing phishing and legitimate URLs."""
    # pyrefly: ignore [missing-import]
    from sklearn.ensemble import RandomForestClassifier
    
    print("Training phishing URL detection model...")
    
    # Let's define some clear training samples
    # Format: (url, label) where 0 = Safe/Legitimate, 1 = Malicious/Phishing
    training_urls = [
        # Legitimate (Safe) URLs
        ("https://www.google.com", 0),
        ("https://github.com/features", 0),
        ("https://en.wikipedia.org/wiki/Main_Page", 0),
        ("https://stackoverflow.com/questions", 0),
        ("https://www.amazon.com/gp/goldbox", 0),
        ("https://www.netflix.com/browse", 0),
        ("https://www.microsoft.com/en-us", 0),
        ("https://www.apple.com/macbook-pro", 0),
        ("https://python.org/downloads", 0),
        ("https://www.youtube.com/watch", 0),
        ("https://www.nytimes.com", 0),
        ("https://medium.com", 0),
        ("https://zoom.us/join", 0),
        ("https://twitter.com/home", 0),
        ("https://www.linkedin.com/feed", 0),
        
        # Phishing (Malicious) URLs
        ("http://secure-paypal-login-update.com/signin", 1),
        ("http://verify-bankofamerica.net/secure-account", 1),
        ("http://chase-bank-verify-profile.info/login.php", 1),
        ("http://signin-apple-icloud-security.support/auth", 1),
        ("http://198.51.100.42/paypal/index.html", 1),
        ("http://free-walmart-giftcard.online/claim", 1),
        ("http://netflix-billing-update.info/login", 1),
        ("http://amazon-account-security-alert.org", 1),
        ("http://update-secure-chase-banking.com/verify", 1),
        ("http://ebay-login-verification-portal.com", 1),
        ("http://login-google-drive-doc-viewer.support/login", 1),
        ("http://192.168.99.112/banking/login.html", 1),
        ("http://wells-fargo-verify-customer.info/auth", 1),
        ("http://run-free-lottery-tickets.xyz/claims", 1),
        ("http://get-instagram-followers-free.biz", 1)
    ]
    
    # Generate features
    X = []
    y = []
    for url, label in training_urls:
        features = extract_features(url)
        X.append(features)
        y.append(label)
        
    X = np.array(X)
    y = np.array(y)
    
    # Train the Random Forest Classifier
    clf = RandomForestClassifier(n_estimators=50, random_state=42)
    clf.fit(X, y)
    
    # Save the trained model to disk
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    with open(MODEL_PATH, 'wb') as f:
        pickle.dump(clf, f)
    print(f"Model trained and saved to {MODEL_PATH}")
    return clf

def get_model():
    """Loads the model from disk, training it first if not present."""
    if not os.path.exists(MODEL_PATH):
        return train_model()
    try:
        with open(MODEL_PATH, 'rb') as f:
            model = pickle.load(f)
        return model
    except Exception as e:
        print(f"Error loading model: {e}. Retraining...")
        return train_model()

def predict_url(url):
    """
    Predicts whether a URL is malicious/phishing or safe.
    Returns:
        dict: {'prediction': 'Malicious' or 'Safe', 'confidence': float}
    """
    model = get_model()
    features = np.array(extract_features(url)).reshape(1, -1)
    
    prediction_class = model.predict(features)[0]
    probabilities = model.predict_proba(features)[0]
    confidence = float(probabilities[prediction_class])
    
    return {
        'prediction': 'Malicious' if prediction_class == 1 else 'Safe',
        'confidence': round(confidence * 100, 2)
    }

if __name__ == '__main__':
    # Test execution
    test_urls = [
        "https://www.google.com",
        "http://secure-login-paypal.com/signin"
    ]
    for test_url in test_urls:
        res = predict_url(test_url)
        print(f"URL: {test_url} => Result: {res['prediction']} (Confidence: {res['confidence']}%)")
