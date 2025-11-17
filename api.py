import joblib
import pandas as pd
from flask import Flask, request, jsonify
from urllib.parse import urlparse
import os
import tldextract # <-- NEW IMPORT

# --- 1. Load Model and Features (No change) ---
try:
    model = joblib.load('phishing_model.pkl')
    feature_names = joblib.load('feature_names.pkl')
    print("Model and features loaded successfully.")
except FileNotFoundError:
    print("Error: Model files not found. Run model_builder.py.")
    exit()

# --- 2. NEW: Load the Whitelist (Your 'top-1m.csv') ---
BENIGN_CSV = 'top-1m.csv' # <-- Make sure this filename is correct
try:
    # Load just the domain column, which has no header
    benign_df = pd.read_csv(BENIGN_CSV, header=None, names=['rank', 'domain'])
    # Create a fast-lookup "set" of all good domains
    g_whitelist = set(benign_df['domain'])
    print(f"Whitelist loaded with {len(g_whitelist)} domains.")
except Exception as e:
    print(f"Error loading whitelist {BENIGN_CSV}: {e}")
    print("API will run without whitelist.")
    g_whitelist = set() # Create an empty set so the app doesn't crash

# --- 3. Feature Extraction Function (No change) ---
def extract_features(url):
    features = {}
    if not isinstance(url, str): return [0] * 6
    features['url_length'] = len(url)
    features['dot_count'] = url.count('.')
    features['hyphen_count'] = url.count('-')
    suspicious_keywords = ['login', 'verify', 'secure', 'account', 'banking']
    features['suspicious_keywords'] = sum(url.count(keyword) for keyword in suspicious_keywords)
    features['at_symbol'] = 1 if '@' in url else 0
    try:
        domain = urlparse(url).netloc
        if all(part.isdigit() for part in domain.split('.')):
            features['is_ip'] = 1
        else:
            features['is_ip'] = 0
    except:
        features['is_ip'] = 0
    return [
        features['url_length'],
        features['dot_count'],
        features['hyphen_count'],
        features['suspicious_keywords'],
        features['at_symbol'],
        features['is_ip']
    ]

# --- 4. API and API Key (No change) ---
app = Flask(__name__)
SECRET_KEY = os.environ.get('PHISHING_API_KEY', 'my-local-secret-key')


# --- 5. UPDATED Endpoint with Whitelist Logic ---
@app.route('/check-url', methods=['POST'])
def check_url():
    # API Key check
    received_key = request.headers.get('X-API-Key')
    if not received_key or received_key != SECRET_KEY:
        return jsonify({'error': 'Unauthorized'}), 401

    # Get URL
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'error': 'No URL provided'}), 400

    url_to_check = data['url']

    try:
        # --- NEW WHITELIST LOGIC ---
        # Extract the root domain (e.g., 'gemini.google.com' -> 'google.com')
        extracted = tldextract.extract(url_to_check)
        root_domain = f"{extracted.domain}.{extracted.suffix}" # e.g., "google.com"

        # Check if this root domain is in our "good list"
        if root_domain in g_whitelist:
            print(f"WHITELIST HIT: {root_domain}. Returning safe score.")
            return jsonify({
                'url': url_to_check,
                'phishing_score': 0.0 # Override score to 0%
            })
        # --- END WHITELIST LOGIC ---


        # If not on whitelist, proceed with AI model
        print(f"Whitelist miss. Checking {root_domain} with AI model...")
        features = extract_features(url_to_check)
        features_df = pd.DataFrame([features], columns=feature_names)
        
        prediction_proba = model.predict_proba(features_df)
        phishing_score = prediction_proba[0][1]

        return jsonify({
            'url': url_to_check,
            'phishing_score': phishing_score
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

# --- 6. Run Server (No change) ---
if __name__ == '__main__':
    app.run(debug=True)