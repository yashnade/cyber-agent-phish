# CyberAgent — Phishing URL & Email Detector

## Overview
CyberAgent inspects URLs and emails and returns a phishing risk score with simple explainability.

## Quickstart
1. Install dependencies: `pip install -r requirements.txt`
2. Prepare data in `data/raw/` (phishing_urls.csv with columns `url,label`)
3. Train: `python train/train_url_classifier.py`
4. Run API: `python app/api.py`
5. Run UI: `streamlit run app/ui.py`

## Repo Structure
(see top-level explanation)

## Datasets
- Kaggle Phishing Websites dataset
- PhishTank (community list)
- Enron email dataset (for legitimate email samples)

## Evaluation
- Metrics: Precision / Recall / F1 / ROC-AUC

## Notes & Next steps
- Add WHOIS, SSL checks for better host-based features.
- Integrate real-time domain reputation API (optional).
- Add email header validation (SPF/DKIM/DMARC checks).
