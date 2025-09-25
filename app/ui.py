
import streamlit as st
import requests
from pathlib import Path
import joblib
from features.url_features import extract_url_features
from features.email_features import extract_email_features

st.set_page_config(page_title="CyberAgent", page_icon="🛡️")
st.title("CyberAgent — Phishing URL & Email Detector")

api_url = st.text_input("Flask API URL (default http://localhost:8080)", value="http://localhost:8080")

st.header("Scan a URL")
url = st.text_input("Enter URL to scan")
if st.button("Scan URL"):
    if not url:
        st.warning("Enter URL")
    else:
        try:
            resp = requests.post(f"{api_url}/predict_url", json={"url": url}, timeout=5).json()
            st.write("Phishing probability:", round(resp['phishing_prob'],3))
            st.write("Label:", "Phishing" if resp['label']==1 else "Legitimate")
            if resp.get('reasons'):
                st.markdown("**Reasons:**")
                for r in resp['reasons']:
                    st.write("- " + r)
        except Exception as e:
            st.error("API call failed: " + str(e))

st.header("Scan an Email (paste raw email)")
email_text = st.text_area("Paste the raw email text (headers + body)")
if st.button("Scan Email"):
    if not email_text:
        st.warning("Paste an email")
    else:
        try:
            resp = requests.post(f"{api_url}/predict_email", json={"email": email_text}, timeout=5).json()
            st.write("Phishing probability:", round(resp['phishing_prob'],3))
            st.write("Label:", "Phishing" if resp['label']==1 else "Legitimate")
            if resp.get('reasons'):
                st.markdown("**Reasons:**")
                for r in resp['reasons']:
                    st.write("- " + r)
            st.markdown("**Extracted features:**")
            st.json(resp.get('features',{}))
        except Exception as e:
            st.error("API call failed: " + str(e))
