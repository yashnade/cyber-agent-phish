
from urllib.parse import urlparse
import re, math
import tldextract

def count_digits(s): return sum(c.isdigit() for c in s)
def count_letters(s): return sum(c.isalpha() for c in s)

def has_ip(url):
    try:
        host = urlparse(url).netloc
        host = host.split(':')[0]
        return bool(re.match(r'^\d+\.\d+\.\d+\.\d+$', host))
    except:
        return False

def entropy(s):
    if not s:
        return 0.0
    probs = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)

SUSPICIOUS_TOKENS = ['secure','account','webscr','login','bank','update','confirm','verify','signin','auth','paypal']

def extract_url_features(raw_url):
    u = raw_url.strip()
    if not u:
        return {}
    if not u.startswith(('http://','https://')):
        u = 'http://' + u
    parsed = urlparse(u)
    features = {}
    features['url_length'] = len(raw_url)
    features['hostname_length'] = len(parsed.netloc)
    features['path_length'] = len(parsed.path or '')
    features['count_digits'] = count_digits(raw_url)
    features['count_letters'] = count_letters(raw_url)
    features['count_hyphen'] = raw_url.count('-')
    features['count_at'] = raw_url.count('@')
    features['count_qm'] = raw_url.count('?')
    features['count_percent'] = raw_url.count('%')
    features['count_dot'] = raw_url.count('.')
    features['has_ip'] = int(has_ip(raw_url))
    features['entropy'] = entropy(raw_url)
    features['is_https'] = int(parsed.scheme == 'https')
    
    te = tldextract.extract(u)
    features['subdomain_count'] = 0 if not te.subdomain else len(te.subdomain.split('.'))
    features['tld_length'] = len(te.suffix or '')
    
    low = raw_url.lower()
    features['suspicious_token_count'] = sum(tok in low for tok in SUSPICIOUS_TOKENS)
    
    features['path_depth'] = len([p for p in (parsed.path or '').split('/') if p])
    return features
