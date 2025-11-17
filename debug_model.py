import joblib
import pandas as pd
from urllib.parse import urlparse

# --- 1. Load the Model and Feature Names ---
try:
    model = joblib.load('phishing_model.pkl')
    feature_names = joblib.load('feature_names.pkl')
    print("--- Model and features loaded successfully ---")
except Exception as e:
    print(f"Error loading model: {e}")
    exit()

# --- 2. Copy the EXACT same feature extraction function ---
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

# --- 3. Test our URLs ---
urls_to_test = [
    'https://google.com',
    'https://gemini.com',
    'https://gemini.google.com/',
    'http://login-verify-account-bank.com/',
    'https://github.com' 
    # A fake bad one
]

print("\n--- RUNNING PREDICTIONS ---")
for url in urls_to_test:
    # 1. Extract features
    features = extract_features(url)
    
    # 2. Put into a DataFrame
    features_df = pd.DataFrame([features], columns=feature_names)
    
    # 3. Get probability
    prediction_proba = model.predict_proba(features_df)
    phishing_score = prediction_proba[0][1] # Get the "phishing" probability
    
    print(f"URL: {url}")
    print(f"  Features: {features}")
    print(f"  SCORE (RAW): {phishing_score:.4f}  (This is {phishing_score*100:.0f}% malicious)")
    print("---")