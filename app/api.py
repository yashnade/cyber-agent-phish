# app/api.py
from flask import Flask, request, jsonify
from pathlib import Path
import joblib
import pandas as pd
from features.url_features import extract_url_features
from features.email_features import extract_email_features
from scipy import sparse

ROOT = Path(__file__).resolve().parents[1]
MODELS_DIR = ROOT / 'models'
app = Flask(__name__)

# load models if present
url_model = None
email_artifacts = None
try:
    url_model = joblib.load(MODELS_DIR / 'url_model.joblib')
except Exception as e:
    print("URL model not found:", e)
try:
    email_artifacts = joblib.load(MODELS_DIR / 'email_model.joblib')
except Exception as e:
    print("Email model not found:", e)

def predict_url(url):
    feats = extract_url_features(url)
    df = pd.DataFrame([feats]).select_dtypes(include='number').fillna(0)
    if url_model:
        prob = float(url_model.predict_proba(df)[0][1])
        label = int(prob > 0.5)
    else:
        # fallback heuristic
        prob = 0.6 if feats.get('has_ip') or feats.get('suspicious_token_count',0)>0 else 0.1
        label = int(prob>0.5)
    reasons = []
    if feats.get('has_ip'): reasons.append('IP address used as host')
    if feats.get('suspicious_token_count',0)>0: reasons.append('Contains suspicious token')
    if feats.get('url_length',0)>100: reasons.append('Very long URL')
    return {'url': url, 'phishing_prob': prob, 'label': label, 'reasons': reasons}

def predict_email(raw_email):
    feats, text = extract_email_features(raw_email)
    num_df = pd.DataFrame([feats]).fillna(0)
    if email_artifacts:
        vec = email_artifacts['vectorizer']
        clf = email_artifacts['model']
        X_text = vec.transform([text])
        X_num = sparse.csr_matrix(num_df.values)
        X = sparse.hstack([X_text, X_num])
        prob = float(clf.predict_proba(X)[0][1])
        label = int(prob > 0.5)
    else:
        # fallback heuristics
        prob = 0.7 if feats.get('domain_mismatch') or feats.get('suspicious_word_count',0)>1 else 0.1
        label = int(prob>0.5)
    reasons = []
    if feats.get('domain_mismatch'): reasons.append('Sender and link domains mismatch')
    if feats.get('suspicious_word_count',0)>0: reasons.append('Suspicious words detected')
    if feats.get('has_attachment'): reasons.append('Has attachment')
    return {'phishing_prob': prob, 'label': label, 'reasons': reasons, 'features': feats}

@app.route('/predict_url', methods=['POST'])
def api_predict_url():
    data = request.json or {}
    url = data.get('url','')
    return jsonify(predict_url(url))

@app.route('/predict_email', methods=['POST'])
def api_predict_email():
    data = request.json or {}
    raw_email = data.get('email','')
    return jsonify(predict_email(raw_email))

if __name__ == "__main__":
    app.run(port=8080, debug=True)
