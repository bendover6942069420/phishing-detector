import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import joblib # Used to save our model
from urllib.parse import urlparse
import numpy as np # Import numpy

# --- 1. Feature Extraction Function (No changes) ---
def extract_features(url):
    # Make sure URL is a string
    if not isinstance(url, str):
        return [0] * 6 # Return a default, "empty" feature list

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

# --- 2. Load and Process Data (This part is new) ---
print("Loading data from CSVs...")

# --- CHECK THESE FILENAMES ---
PHISHING_CSV = 'verified_online.csv' # <-- Change this to your file
BENIGN_CSV = 'top-1m.csv'      # <-- Change this to your file

try:
    # Load phishing URLs
    # --- CHECK THIS COLUMN NAME ---
    phishing_df = pd.read_csv(PHISHING_CSV)
    phishing_urls = phishing_df['url'].tolist() # <-- Change 'url' if your column is different

    # Load benign URLs
    # --- CHECK THIS COLUMN NAME ---
    # Load benign URLs
    # --- THIS IS THE FIX ---
    # header=None tells pandas there's no header row
    # names=['rank', 'domain'] tells pandas to name the columns for us
    benign_df = pd.read_csv(BENIGN_CSV, header=None, names=['rank', 'domain'])
    
    # We can now correctly grab the 'domain' column
    benign_domains = benign_df['domain'].tolist()

except FileNotFoundError as e:
    print(f"Error: Could not find file {e.filename}")
    print("Please check your file names and try again.")
    exit()
except KeyError as e:
    print(f"Error: Column {e} not found.")
    print("Please check the 'url' or 'domain' column names in your CSVs.")
    exit()


print(f"Loaded {len(phishing_urls)} phishing URLs.")
print(f"Loaded {len(benign_domains)} benign URLs.")

print("Cleaning phishing data...")
# Create a fast-lookup set of benign domains
benign_set = set(benign_domains) 

cleaned_phishing_urls = []
for url in phishing_urls:
    if not isinstance(url, str):
        continue # Skip bad data
    try:
        # Get the main domain (e.g., 'google.com' from 'http://www.google.com/mail')
        domain = urlparse(url).netloc
        # Remove 'www.' if it exists
        if domain.startswith('www.'):
            domain = domain[4:]

        # If this domain is in our "good" list, DON'T add it
        if domain not in benign_set:
            cleaned_phishing_urls.append(url)
    except Exception:
        continue # Skip bad/malformed URLs

print(f"Data cleaning removed {len(phishing_urls) - len(cleaned_phishing_urls)} overlapping URLs.")
phishing_urls = cleaned_phishing_urls # Overwrite with the clean list
# --- END NEW CLEANING STEP ---
# --- Balance the dataset ---
sample_size = len(phishing_urls)
if len(benign_domains) > sample_size:
    print(f"Down-sampling benign URLs to {sample_size} (from {len(benign_domains)})...")
    # Take a random sample of benign domains
    benign_domains_sampled = np.random.choice(benign_domains, sample_size, replace=False)
else:
    print("Warning: You have fewer benign URLs than phishing URLs. Try to get more benign data.")
    benign_domains_sampled = benign_domains

# Tranco list is domains (e.g., google.com), let's make them full URLs
benign_urls = ['http://' + domain for domain in benign_domains_sampled]

# Create final combined data and labels
data = phishing_urls + benign_urls
labels = [1] * len(phishing_urls) + [0] * len(benign_urls)

print(f"Total dataset size: {len(data)} URLs ({len(phishing_urls)} phishing, {len(benign_urls)} benign)")

# --- 3. Extract Features for all URLs ---
print("Extracting features... (This may take a few minutes)")
feature_list = [extract_features(url) for url in data]

# Define feature names for clarity
feature_names = ['url_length', 'dot_count', 'hyphen_count', 'suspicious_keywords', 'at_symbol', 'is_ip']

# Create a DataFrame
df = pd.DataFrame(feature_list, columns=feature_names)
df['label'] = labels

# Drop any rows that failed feature extraction (e.g., non-string URLs)
df = df.dropna()

# --- 4. Train the Model ---
print("Training model...")

# Split data into training and testing sets
X = df.drop('label', axis=1)
y = df['label']
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=69)

# Initialize and train the Random Forest Classifier
model = RandomForestClassifier(n_estimators=100, random_state=69, n_jobs=-1) # n_jobs=-1 uses all cores
model.fit(X_train, y_train)

# --- 5. Evaluate and Save ---
print("Evaluating model...")

# Predict on test data
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)

print(f"Model Accuracy: {accuracy * 100:.2f}%")

# Save the trained model to a file
joblib.dump(model, 'phishing_model.pkl')
# Save the feature names (we need this for the API)
joblib.dump(feature_names, 'feature_names.pkl')

print("Model saved as 'phishing_model.pkl'!")