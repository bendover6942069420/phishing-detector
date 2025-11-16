import joblib
import pandas as pd
from flask import Flask, request, jsonify
from urllib.parse import urlparse

# --- 1. Load the Model and Feature Names ---
# Make sure these files are in the same folder
try:
    model = joblib.load('phishing_model.pkl')
    feature_names = joblib.load('feature_names.pkl')
    print("Model and features loaded successfully.")
except FileNotFoundError:
    print("Error: 'phishing_model.pkl' or 'feature_names.pkl' not found.")
    print("Please run 'model_builder.py' first to create these files.")
    exit()

# --- 2. Copy the EXACT same feature extraction function ---
def extract_features(url):
    features = {}

    # Feature 1: Length of URL
    features['url_length'] = len(url)

    # Feature 2: Number of dots
    features['dot_count'] = url.count('.')

    # Feature 3: Number of hyphens
    features['hyphen_count'] = url.count('-')

    # Feature 4: Number of suspicious keywords
    suspicious_keywords = ['login', 'verify', 'secure', 'account', 'banking']
    features['suspicious_keywords'] = sum(url.count(keyword) for keyword in suspicious_keywords)

    # Feature 5: Use of '@' symbol
    features['at_symbol'] = 1 if '@' in url else 0

    # Feature 6: Use of IP Address (simplified)
    try:
        domain = urlparse(url).netloc
        # Check if domain is just digits and dots (like 192.168.1.1)
        if all(part.isdigit() for part in domain.split('.')):
            features['is_ip'] = 1
        else:
            features['is_ip'] = 0
    except:
        features['is_ip'] = 0 # Failed to parse

    # Return a list of feature values in a consistent order
    return [
        features['url_length'],
        features['dot_count'],
        features['hyphen_count'],
        features['suspicious_keywords'],
        features['at_symbol'],
        features['is_ip']
    ]

# --- 3. Initialize the Flask API ---
app = Flask(__name__)

# --- 4. Create the /check-url endpoint ---
@app.route('/check-url', methods=['POST'])
def check_url():
    # Get the URL from the JSON data sent by the extension
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'error': 'No URL provided'}), 400

    url_to_check = data['url']

    try:
        # 1. Extract features from the new URL
        features = extract_features(url_to_check)

        # 2. Put features into a DataFrame with the correct column names
        # The model expects feature names, this is a crucial step!
        features_df = pd.DataFrame([features], columns=feature_names)

        # 3. Predict the *probability* of it being phishing
        # We use predict_proba() to get the score, not just 0 or 1
        # It returns [[prob_safe, prob_phishing]]
        prediction_proba = model.predict_proba(features_df)

        # Get the probability of class 1 (phishing)
        phishing_score = prediction_proba[0][1]

        # 4. Return the score as JSON
        return jsonify({
            'url': url_to_check,
            'phishing_score': phishing_score
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

# --- 5. Run the API server ---
if __name__ == '__main__':
    # Runs the server on http://127.0.0.1:5000
    app.run(debug=True)