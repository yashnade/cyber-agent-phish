
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, roc_auc_score
import joblib
from features.url_features import extract_url_features

ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = ROOT / 'data' / 'raw' / 'phishing_urls.csv'
MODELS_DIR = ROOT / 'models'
MODELS_DIR.mkdir(exist_ok=True)

def featurize_series(url_series):
    feats = [extract_url_features(str(u)) for u in url_series.fillna('')]
    df = pd.DataFrame(feats).fillna(0)
    return df

def main():
    df = pd.read_csv(DATA_FILE)
    if 'label' not in df.columns or 'url' not in df.columns:
        raise ValueError("phishing_urls.csv must contain columns 'url' and 'label'")
    X = featurize_series(df['url'])
    y = df['label'].astype(int)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    clf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1, class_weight='balanced')
    clf.fit(X_train, y_train)
    preds = clf.predict(X_test)
    probs = clf.predict_proba(X_test)[:,1]
    print(classification_report(y_test, preds))
    try:
        print("AUC:", roc_auc_score(y_test, probs))
    except:
        pass
    joblib.dump(clf, MODELS_DIR / 'url_model.joblib')
    print("Saved URL model to", MODELS_DIR / 'url_model.joblib')

if __name__ == "__main__":
    main()
