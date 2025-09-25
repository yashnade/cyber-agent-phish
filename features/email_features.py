
from bs4 import BeautifulSoup
import re
from email import message_from_string
from urllib.parse import urlparse
from collections import Counter
from .url_features import extract_url_features, SUSPICIOUS_TOKENS

def extract_text_from_message(raw_email):
    msg = message_from_string(raw_email)
    subject = msg.get('Subject','') or ''
    from_hdr = msg.get('From','') or ''
    
    body = ""
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get('Content-Disposition'))
            if ctype == 'text/plain' and 'attachment' not in disp:
                parts.append(part.get_payload(decode=True).decode(errors='ignore'))
            elif ctype == 'text/html' and 'attachment' not in disp and not parts:
                html = part.get_payload(decode=True).decode(errors='ignore')
                soup = BeautifulSoup(html, 'lxml')
                parts.append(soup.get_text(separator=' '))
        body = "\n".join(parts)
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            try:
                body = payload.decode(errors='ignore')
            except:
                body = str(payload)
    return subject, from_hdr, body

URL_REGEX = re.compile(r'https?://[^\s\'"<>]+|www\.[^\s\'"<>]+', re.I)

def extract_email_features(raw_email):
    subject, from_hdr, body = extract_text_from_message(raw_email)
    text = (subject or '') + "\n" + (body or '')
    urls = URL_REGEX.findall(raw_email)
    num_links = len(urls)
    
    low = text.lower()
    suspicious_words = ['urgent','verify','password','account','bank','credit','click','login','confirm','ssn','risk']
    susp_count = sum(word in low for word in suspicious_words)

    has_attachment = int('attachment' in raw_email.lower())
    
    sender_domain = ''
    m = re.search(r'@([A-Za-z0-9.-]+\.[A-Za-z]{2,})', from_hdr)
    if m:
        sender_domain = m.group(1).lower()

    link_domains = []
    for u in urls:
        try:
            p = urlparse(u if u.startswith(('http','https')) else 'http://' + u)
            host = p.netloc.split(':')[0].lower()
            link_domains.append(host)
        except:
            continue
    domain_mismatch = 0
    if sender_domain and link_domains:
        
        if not any(sender_domain in ld for ld in link_domains):
            domain_mismatch = 1
    
    ip_link = any(re.match(r'^\d+\.\d+\.\d+\.\d+$', urlparse(u).netloc.split(':')[0]) for u in urls) if urls else False
    avg_url_length = sum(len(u) for u in urls)/len(urls) if urls else 0
    features = {
        'subject_len': len(subject),
        'body_len': len(body),
        'num_links': num_links,
        'suspicious_word_count': susp_count,
        'has_attachment': has_attachment,
        'domain_mismatch': domain_mismatch,
        'ip_link': int(ip_link),
        'avg_url_length': avg_url_length
    }
    return features, text
