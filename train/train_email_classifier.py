
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from scipy.sparse import hstack
from sklearn.metrics import classification_report, roc_auc_score
import joblib
from features.email_features import extract_email_features

ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = ROOT / 'data' / 'raw' / 'emails.csv'
MODELS_DIR = ROOT / 'models'
MODELS_DIR.mkdir(exist_ok=True)

def featurize_emails(series):
    feats_list = []
    texts = []
    for raw in series.fillna('').astype(str):
        feats, text = extract_email_features(raw)
        feats_list.append(feats)
        texts.append(text)
    df_feats = pd.DataFrame(feats_list).fillna(0)
    return df_feats, texts

def main():
    df = pd.read_csv(DATA_FILE)
    if 'email_text' not in df.columns or 'label' not in df.columns:
        raise ValueError("emails.csv must contain columns 'email_text' and 'label'")
    num_feats, texts = featurize_emails(df['email_text'])
    vec = TfidfVectorizer(max_features=5000, ngram_range=(1,2))
    X_text = vec.fit_transform(texts)
    from scipy import sparse
    X_num = sparse.csr_matrix(num_feats.values)
    X = hstack([X_text, X_num])
    y = df['label'].astype(int)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    clf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1, class_weight='balanced')
    clf.fit(X_train, y_train)
    preds = clf.predict(X_test)
    probs = clf.predict_proba(X_test)[:,1]
    print(classification_report(y_test, preds))
    try:
        print("AUC:", roc_auc_score(y_test, probs))
    except:
        pass
    joblib.dump({'model': clf, 'vectorizer': vec, 'num_columns': list(num_feats.columns)}, MODELS_DIR / 'email_model.joblib')
    print("Saved email model to", MODELS_DIR / 'email_model.joblib')

if __name__ == "__main__":
    main()
