# hybrid_engine.py
# d:\PhishingShield\hybrid_engine.py
# Complete 3-layer hybrid detection engine
# Layer 0: Cache 
# Layer 1: Deterministic Checks (Dataset, Whitelist, APIs)
# Layer 2: Heuristics 
# Layer 3: AI & Machine Learning (Grok AI + ML Ensemble)

import time
import re
import os
import sys
import urllib.parse

os.environ["TF_ENABLE_ONEDNN_OPTS"] = "0"

sys.path.insert(0, r"d:\PhishingShield")

from features import extract_features
from cache_manager import get_cache
from api_manager import check_all_apis
from grok_analyzer import analyze_url_with_grok, get_grok_phishing_probability

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

USE_CACHE = False
USE_APIS = False
USE_HEURISTICS = True
USE_GROK = True
USE_ML = True

API_CONFIDENCE_THRESHOLD = 0.70
HEURISTIC_BLOCK_THRESHOLD = 0.70
HEURISTIC_SUSPICIOUS_THRESHOLD = 0.35
GROK_UNCERTAIN_LOW = 0.20   # Below this = likely safe, skip Grok
GROK_UNCERTAIN_HIGH = 0.70  # Above this = heuristic blocks, skip Grok
ML_PHISHING_THRESHOLD = 0.50

# ═══════════════════════════════════════════════════════════════
# DATA TABLES
# ═══════════════════════════════════════════════════════════════

_dataset_cache = None

def get_dataset_cache():
    global _dataset_cache
    if _dataset_cache is None:
        _dataset_cache = {}
        try:
            import csv
            import os
            dataset_path = r"d:\PhishingShield\data\PhiUSIIL_Phishing_URL_Dataset.csv"
            if os.path.exists(dataset_path):
                print(f"  Loading ground-truth dataset into memory from {dataset_path}...")
                with open(dataset_path, "r", encoding="utf-8") as f:
                    # Depending on exact CSV header (URL vs url)
                    reader = csv.reader(f)
                    headers = next(reader)
                    try:
                        url_idx = headers.index("URL")
                    except ValueError:
                        try:
                            url_idx = headers.index("url")
                        except ValueError:
                            url_idx = 0
                    
                    try:
                        label_idx = headers.index("label")
                    except ValueError:
                        try:
                            label_idx = headers.index("Label")
                        except ValueError:
                            label_idx = -1
                            
                    count = 0
                    for row in reader:
                        if len(row) > max(url_idx, label_idx):
                            u = row[url_idx].strip()
                            u = row[url_idx].strip().lower().rstrip('/')
                            # Use raw PhiUSIIL labels: 1=Legitimate, 0=Phishing
                            lbl = int(row[label_idx].strip())
                            _dataset_cache[u] = lbl
                            count += 1
                print(f"  ✓ Dataset loaded: {count} URLs (labels: 1=Legitimate, 0=Phishing).")
            else:
                print(f"  ✗ Dataset file not found at {dataset_path}")
        except Exception as e:
            print(f"  ✗ Error loading dataset cache: {e}")
            _dataset_cache = False
            
    return _dataset_cache if _dataset_cache is not False else {}

TRUSTED_DOMAINS = {
    "google.com", "youtube.com", "facebook.com", "twitter.com",
    "instagram.com", "linkedin.com", "reddit.com", "wikipedia.org",
    "amazon.com", "apple.com", "microsoft.com", "github.com",
    "netflix.com", "yahoo.com", "bing.com", "outlook.com",
    "office.com", "dropbox.com", "stackoverflow.com",
    "ebay.com", "paypal.com", "stripe.com", "cloudflare.com",
    # Education
    "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
    "mit.edu", "stanford.edu", "harvard.edu",
    # Microsoft ecosystem
    "live.com", "microsoft.com", "msn.com", "azure.com", "sharepoint.com", "cloud.microsoft",
    # Google ecosystem
    "google.com", "gmail.com", "drive.google.com", "docs.google.com",
    # Developer
    "stackoverflow.com", "github.com", "gitlab.com", "bitbucket.org", "npmjs.com",
    # Finance
    "stripe.com", "wise.com", "plaid.com",
    # News / Media
    "bbc.com", "cnn.com", "nytimes.com", "reuters.com", "theguardian.com",
    # Cloud
    "aws.amazon.com", "console.cloud.google.com", "portal.azure.com",
    # Comms
    "zoom.us", "slack.com", "discord.com", "telegram.org", "whatsapp.com",
    # SaaS
    "notion.so", "trello.com", "atlassian.com", "jira.com", "salesforce.com",
}

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"}

# ─── DOMAIN INTELLIGENCE: Trusted TLD Patterns ──────────────
# These are government-controlled or institution-controlled TLDs.
# You cannot register them freely — they require verification.
# So domains like comsats.edu.pk, ox.ac.uk, nih.gov are inherently trusted.
TRUSTED_TLD_PATTERNS = {
    # Direct educational/government TLDs
    'edu', 'gov', 'mil', 'int',
    # Country-specific educational TLDs (xx.edu.CC or xx.ac.CC)
    'edu.pk', 'edu.in', 'edu.au', 'edu.cn', 'edu.br', 'edu.tr',
    'edu.sa', 'edu.eg', 'edu.ng', 'edu.bd', 'edu.my', 'edu.sg',
    'edu.ph', 'edu.tw', 'edu.hk', 'edu.vn', 'edu.ar', 'edu.co',
    'edu.mx', 'edu.pe', 'edu.ec', 'edu.cl',
    'ac.uk', 'ac.jp', 'ac.kr', 'ac.in', 'ac.id', 'ac.nz',
    'ac.za', 'ac.at', 'ac.be', 'ac.il', 'ac.th', 'ac.ae',
    'ac.ir', 'ac.ke', 'ac.tz', 'ac.ug', 'ac.rw', 'ac.zw',
    # Country-specific government TLDs
    'gov.pk', 'gov.in', 'gov.uk', 'gov.au', 'gov.br', 'gov.cn',
    'gov.sa', 'gov.ae', 'gov.sg', 'gov.my', 'gov.ng', 'gov.eg',
    'gov.tr', 'gov.za', 'gov.bd', 'gov.ph', 'gov.tw', 'gov.hk',
    'gov.ru', 'gov.it', 'gov.fr', 'gov.de', 'gov.ca', 'gov.jp',
    'gov.kr', 'gov.nz', 'gov.ie', 'gov.il',
    # Military
    'mil.pk', 'mil.in', 'mil.br',
    # Special research / org
    'org.uk', 'org.au', 'org.nz',
    'ernet.in',  # Indian education/research network
}

# Known compound TLD suffixes (for better URL parsing)
COMPOUND_TLDS = {
    'co.uk', 'co.in', 'co.jp', 'co.kr', 'co.nz', 'co.za', 'co.id',
    'com.au', 'com.br', 'com.cn', 'com.hk', 'com.mx', 'com.tr',
    'com.pk', 'com.sg', 'com.my', 'com.ng', 'com.eg', 'com.sa',
    'org.uk', 'org.au', 'org.nz', 'org.in', 'org.pk',
    'net.au', 'net.in', 'net.pk',
} | TRUSTED_TLD_PATTERNS  # All trusted TLDs are also compound


def is_trusted_tld(netloc: str) -> bool:
    """
    Check if a domain has a trusted institutional TLD.
    e.g. comsats.edu.pk → True, evil.xyz → False
    """
    netloc = netloc.lower().split(':')[0]  # remove port
    for pattern in TRUSTED_TLD_PATTERNS:
        if netloc.endswith('.' + pattern):
            return True
    return False


TARGET_BRANDS = [
    'paypal', 'google', 'apple', 'microsoft', 'amazon',
    'facebook', 'instagram', 'netflix', 'chase', 'wellsfargo',
    'bankofamerica', 'citibank', 'ebay', 'twitter', 'linkedin',
    'dropbox', 'icloud', 'outlook', 'office365', 'adobe',
    'dhl', 'fedex', 'usps', 'coinbase', 'binance', 'metamask',
]

SUSPICIOUS_TLDS = {
    'top', 'xyz', 'bid', 'click', 'link', 'win', 'gq',
    'ml', 'cf', 'tk', 'pw', 'cc', 'su', 'work', 'date',
    'racing', 'download', 'loan', 'faith', 'party', 'stream',
    'online', 'site', 'icu',
}

TYPOSQUAT_DOMAINS = {
    "googie": "google",    "gogle": "google",
    "goolge": "google",    "gooogle": "google",
    "paypol": "paypal",    "paypa1": "paypal",
    "paypall": "paypal",   "paypa!": "paypal",
    "arnazon": "amazon",   "amazom": "amazon",
    "mircosoft": "microsoft", "micros0ft": "microsoft",
    "faceb00k": "facebook", "facebok": "facebook",
    "netfl1x": "netflix",  "netflux": "netflix",
    "tw1tter": "twitter",  "twltter": "twitter",
    "lnkedin": "linkedin", "linkedln": "linkedin",
    "appleid": "apple",    "app1e": "apple",
}


# ═══════════════════════════════════════════════════════════════
# URL PARSER
# ═══════════════════════════════════════════════════════════════

def parse_url(url: str):
    """Parse URL into components, with compound TLD support."""
    try:
        parsed = urllib.parse.urlparse(url)
        netloc = (parsed.netloc or '').lower()
        netloc = netloc.split(':')[0]  # remove port
        if '@' in netloc:
            netloc = netloc.split('@')[-1]

        parts = netloc.split('.')

        # Detect compound TLD (e.g. edu.pk, co.uk, gov.in)
        tld = ''
        domain = ''
        subdomain_parts = []

        if len(parts) >= 3:
            # Check 2-part compound TLD first (e.g. edu.pk, co.uk)
            candidate_tld = parts[-2] + '.' + parts[-1]
            if candidate_tld in COMPOUND_TLDS:
                tld = candidate_tld
                domain = parts[-3]
                subdomain_parts = parts[:-3]
            else:
                tld = parts[-1]
                domain = parts[-2]
                subdomain_parts = parts[:-2]
        elif len(parts) == 2:
            tld = parts[-1]
            domain = parts[-2]
            subdomain_parts = []
        else:
            tld = ''
            domain = netloc
            subdomain_parts = []

        return {
            'netloc': netloc,
            'domain': domain,
            'tld': tld,
            'subdomain': '.'.join(subdomain_parts),
            'subdomain_parts': subdomain_parts,
            'path': (parsed.path or '').lower(),
            'scheme': parsed.scheme,
            'reg_domain': f"{domain}.{tld}" if tld else domain,
            'is_trusted_tld': is_trusted_tld(netloc),
        }
    except Exception:
        return None


# Suspicious keywords that appear in phishing domains
SUSPICIOUS_DOMAIN_KEYWORDS = {
    'legit', 'secure', 'verify', 'login', 'account', 'update',
    'confirm', 'banking', 'signin', 'validate', 'authenticate',
    'recovery', 'suspend', 'alert', 'notification', 'unlock',
}

ATTACKER_KEYWORDS = {
    'attacker', 'attack', 'hack', 'hacker', 'phish', 'phishing',
    'evil', 'malware', 'steal', 'scam', 'fraud', 'fake',
}

REDIRECT_PARAMS = {
    'redirect', 'redirect_url', 'redirect_uri', 'url', 'next',
    'return', 'return_url', 'returnto', 'goto', 'dest',
    'destination', 'rurl', 'target', 'link', 'continue',
}


# ═══════════════════════════════════════════════════════════════
# LAYER 3: HEURISTIC ENGINE (25 rules)
# ═══════════════════════════════════════════════════════════════

def run_heuristics(url: str) -> dict:
    """Comprehensive heuristic pattern detection with 25 rules."""
    score = 0.0
    rules = []

    parts = parse_url(url)
    if parts is None:
        return {'score': 0.5, 'rules': ['parse_error']}

    url_low = url.lower()
    netloc = parts['netloc']
    domain = parts['domain']
    tld = parts['tld']
    subdomain = parts['subdomain']
    subdomain_parts = parts['subdomain_parts']
    path = parts['path']
    scheme = parts['scheme']

    # Rule 1: @ in netloc (credential injection)
    if '@' in urllib.parse.urlparse(url).netloc:
        score += 0.80
        rules.append('credential_injection')

    # Rule 2: IP address as domain
    if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', netloc):
        score += 0.75
        rules.append('ip_as_domain')

    # Rule 3: Unicode / homograph
    if any(ord(c) > 127 for c in url):
        score += 0.70
        rules.append('unicode_homograph')

    # Rule 4: Known typosquatting
    if domain in TYPOSQUAT_DOMAINS:
        score += 0.85
        rules.append(f'typosquat:{domain}->{TYPOSQUAT_DOMAINS[domain]}')

    # Rule 5: Leetspeak
    leet_map = str.maketrans({'1': 'l', '0': 'o', '3': 'e', '4': 'a', '5': 's'})
    leet_domain = domain.translate(leet_map)
    if leet_domain != domain and leet_domain in TARGET_BRANDS:
        score += 0.75
        rules.append(f'leetspeak:{domain}')

    # Rule 6: Brand in subdomain but not in domain
    for brand in TARGET_BRANDS:
        if brand in subdomain and brand not in domain:
            score += 0.70
            rules.append(f'brand_in_subdomain:{brand}')
            break

    # Rule 7: Embedded brand domain (paypal.com.evil.xyz)
    for brand in TARGET_BRANDS:
        pattern = f"{brand}.com"
        if (pattern in url_low and
                not url_low.startswith(f"https://{pattern}") and
                not url_low.startswith(f"http://{pattern}")):
            score += 0.80
            rules.append(f'embedded_brand:{brand}.com')
            break

    # Rule 8: Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        score += 0.30
        rules.append(f'suspicious_tld:.{tld}')

    # Rule 9: Excessive subdomains (>= 4)
    if len(subdomain_parts) >= 4:
        score += 0.35
        rules.append('excessive_subdomains')

    # Rule 10: Hyphen abuse (>= 3 hyphens)
    if domain.count('-') >= 3:
        score += 0.40
        rules.append('hyphen_abuse')

    # Rule 11: Brand in path but not in domain
    for brand in TARGET_BRANDS:
        if brand in path and brand not in domain:
            score += 0.30
            rules.append(f'brand_in_path:{brand}')
            break

    # Rule 12: No HTTPS
    if scheme == 'http':
        score += 0.20
        rules.append('no_https')

    # Rule 13: Very long URL only suspicious if also has other red flags
    # Raised from 150→300 since UTM/tracking params on legit marketing emails
    # routinely push URLs past 150 chars (e.g. coursera.org email links)
    if len(url) > 300:
        score += 0.10
        rules.append('very_long_url')

    # Rule 14: Numeric subdomain (e.g. 108318)
    for part in subdomain_parts:
        if part.isdigit() and len(part) >= 4:
            score += 0.60
            rules.append(f'numeric_subdomain:{part}')
            break

    # Rule 15: Free hosting with numbers (weebly, wixsite, 000webhost)
    if any(host in url_low for host in ['weebly', 'wixsite', '000webhost']):
        if any(c.isdigit() for c in subdomain):
            score += 0.70
            rules.append('free_host_numeric')

    # Rule 16: One character off from brand (Levenshtein distance = 1)
    for brand in TARGET_BRANDS:
        if len(domain) == len(brand):
            diff = sum(c1 != c2 for c1, c2 in zip(domain, brand))
            if diff == 1:
                score += 0.75
                rules.append(f'one_char_off:{brand}')
                break
        elif abs(len(domain) - len(brand)) == 1:
            # One extra or missing character
            longer = domain if len(domain) > len(brand) else brand
            shorter = brand if len(domain) > len(brand) else domain
            for i in range(len(longer)):
                candidate = longer[:i] + longer[i+1:]
                if candidate == shorter:
                    score += 0.60
                    rules.append(f'similar_length:{brand}')
                    break
            else:
                continue
            break

    # Rule 17: Pure numeric domain
    if domain.isdigit():
        score += 0.70
        rules.append('numeric_domain')

    # Rule 18: IP-like pattern in subdomains
    if len(subdomain_parts) >= 2:
        digit_parts = sum(1 for p in subdomain_parts if p.isdigit())
        if digit_parts >= 2:
            score += 0.60
            rules.append('ip_like_pattern')

    # Rule 19: Open redirect — query param contains http:// or https://
    parsed_full = urllib.parse.urlparse(url)
    query_string = (parsed_full.query or '').lower()
    if 'http://' in query_string or 'https://' in query_string:
        score += 0.75
        rules.append('open_redirect_url_in_query')

    # Rule 20: Redirect parameter name detected
    if query_string:
        query_params = urllib.parse.parse_qs(parsed_full.query, keep_blank_values=True)
        for param_name in query_params:
            if param_name.lower() in REDIRECT_PARAMS:
                param_val = str(query_params[param_name][0]).lower() if query_params[param_name] else ''
                if param_val.startswith('http://') or param_val.startswith('https://') or param_val.startswith('//'):
                    score += 0.70
                    rules.append(f'redirect_param:{param_name.lower()}')
                    break

    # Rule 21: Suspicious keywords in domain (legit, secure, verify, login, etc.)
    full_netloc = (parsed_full.netloc or '').lower().split(':')[0]
    for keyword in SUSPICIOUS_DOMAIN_KEYWORDS:
        if keyword in domain or keyword in full_netloc:
            score += 0.35
            rules.append(f'suspicious_keyword:{keyword}')
            break

    # Rule 22: Attacker/malicious keywords anywhere in URL
    for keyword in ATTACKER_KEYWORDS:
        if keyword in url_low:
            score += 0.80
            rules.append(f'attacker_keyword:{keyword}')
            break

    # Rule 23: Login/verify/account path on non-brand, non-institutional domain
    suspicious_paths = ['/login', '/signin', '/verify', '/account', '/secure',
                        '/update', '/confirm', '/authenticate', '/password']
    if any(sp in path for sp in suspicious_paths):
        # Only suspicious if domain is NOT a well-known brand AND NOT institutional TLD
        if parts['reg_domain'] not in TRUSTED_DOMAINS and not parts.get('is_trusted_tld', False):
            score += 0.25
            rules.append('login_path_unknown_domain')

    # Rule 24: Hyphenated generic domain (e.g. legit-site, secure-login, my-bank)
    if '-' in domain and len(domain) > 6:
        domain_parts_split = domain.split('-')
        suspicious_combo = any(
            p in SUSPICIOUS_DOMAIN_KEYWORDS or p in ATTACKER_KEYWORDS
            for p in domain_parts_split
        )
        if suspicious_combo:
            score += 0.45
            rules.append(f'suspicious_hyphenated_domain:{domain}')

    # Rule 25: Redirect points to different domain than main domain
    if query_string:
        url_patterns = re.findall(r'https?://([^/\s&]+)', query_string)
        for redirect_domain in url_patterns:
            redirect_domain = redirect_domain.split(':')[0].lower()
            if redirect_domain != full_netloc and not redirect_domain.endswith('.' + full_netloc):
                score += 0.60
                rules.append(f'cross_domain_redirect:{redirect_domain}')
                break

    score = round(min(score, 1.0), 4)
    return {'score': score, 'rules': rules}


# ═══════════════════════════════════════════════════════════════
# LAYER 4: ML ENSEMBLE
# ═══════════════════════════════════════════════════════════════

_hf_model = None       # (tokenizer, model) tuple or False
_local_models = None   # dict or False

HF_MODEL_NAME = "CrabInHoney/urlbert-tiny-v4-phishing-classifier"


def get_huggingface_model():
    """Load HuggingFace model using PyTorch directly (bypasses Keras 3 bug)."""
    global _hf_model
    if _hf_model is None:
        try:
            from transformers import AutoTokenizer, AutoModelForSequenceClassification
            import torch
            print(f"  Loading HuggingFace model: {HF_MODEL_NAME}")
            tokenizer = AutoTokenizer.from_pretrained(HF_MODEL_NAME)
            model = AutoModelForSequenceClassification.from_pretrained(HF_MODEL_NAME)
            model.eval()
            _hf_model = (tokenizer, model)
            print(f"  ✓ HuggingFace model loaded (labels: {model.config.id2label})")
        except Exception as e:
            print(f"  ✗ HuggingFace failed: {e}")
            _hf_model = False
    return _hf_model if _hf_model is not False else None


def get_local_models():
    """Load local RF + XGB + scaler models."""
    global _local_models
    if _local_models is None:
        try:
            import pickle
            MODEL_DIR = r"d:\PhishingShield\models"
            with open(os.path.join(MODEL_DIR, "rf_model.pkl"), "rb") as f:
                rf = pickle.load(f)
            with open(os.path.join(MODEL_DIR, "xgb_model.pkl"), "rb") as f:
                xgb = pickle.load(f)
            with open(os.path.join(MODEL_DIR, "scaler.pkl"), "rb") as f:
                scaler = pickle.load(f)
            _local_models = {"rf": rf, "xgb": xgb, "scaler": scaler}
            print("  ✓ Local models loaded (RF + XGB + Scaler)")
        except Exception as e:
            print(f"  ✗ Local models failed: {e}")
            _local_models = False
    return _local_models if _local_models is not False else None


def predict_huggingface(url: str) -> dict:
    """Get phishing probability from HuggingFace model."""
    hf = get_huggingface_model()
    if hf is None:
        return {"available": False, "probability": None}

    try:
        import torch
        tokenizer, model = hf
        inputs = tokenizer(url[:512], return_tensors="pt", truncation=True, max_length=512)
        with torch.no_grad():
            outputs = model(**inputs)
        probs = torch.nn.functional.softmax(outputs.logits, dim=-1)[0]

        # LABEL_0 = safe, LABEL_1 = phishing
        id2label = model.config.id2label
        # Find phishing class index
        phish_idx = None
        for idx, lbl in id2label.items():
            lbl_low = str(lbl).lower()
            if any(w in lbl_low for w in ['phishing', 'malicious', '1', 'bad', 'unsafe']):
                phish_idx = int(idx)
                break
            if 'label_1' in lbl_low:
                phish_idx = int(idx)
                break
        if phish_idx is None:
            phish_idx = 1  # default assumption

        hf_prob = float(probs[phish_idx])
        return {"available": True, "probability": round(hf_prob, 4)}
    except Exception as e:
        return {"available": False, "probability": None, "error": str(e)}


def predict_local_ml(url: str) -> dict:
    """Get phishing probability from local RF + XGB models."""
    models = get_local_models()
    if models is None:
        return {"available": False, "rf_prob": None, "xgb_prob": None}

    try:
        import numpy as np
        features = extract_features(url)
        f_arr = np.array(features, dtype=float).reshape(1, -1)
        f_arr = np.nan_to_num(f_arr, nan=0.0)
        f_scaled = models["scaler"].transform(f_arr)

        # RF — after retrain, class 0=Safe, class 1=Phishing
        rf_proba = models["rf"].predict_proba(f_scaled)[0]
        rf_classes = list(models["rf"].classes_)
        rf_phish_idx = rf_classes.index(1) if 1 in rf_classes else 1
        rf_prob = float(rf_proba[rf_phish_idx])

        # XGB — after retrain, class 0=Safe, class 1=Phishing
        xgb_proba = models["xgb"].predict_proba(f_scaled)[0]
        xgb_classes = list(models["xgb"].classes_)
        xgb_phish_idx = xgb_classes.index(1) if 1 in xgb_classes else 1
        xgb_prob = float(xgb_proba[xgb_phish_idx])

        return {
            "available": True,
            "rf_prob": round(rf_prob, 4),
            "xgb_prob": round(xgb_prob, 4),
        }
    except Exception as e:
        return {"available": False, "rf_prob": None, "xgb_prob": None, "error": str(e)}


def run_ml_ensemble(url: str, heuristic_score: float, heuristic_suspicious: bool) -> dict:
    """
    Run ML ensemble with weighted voting.
    HF=0.50, RF=0.30, XGB=0.20
    """
    hf_result = predict_huggingface(url)
    local_result = predict_local_ml(url)

    available_probs = []
    available_weights = []

    hf_prob = None
    rf_prob = None
    xgb_prob = None

    if hf_result.get("available") and hf_result.get("probability") is not None:
        hf_prob = hf_result["probability"]
        available_probs.append(hf_prob)
        available_weights.append(0.50)

    if local_result.get("available"):
        if local_result.get("rf_prob") is not None:
            rf_prob = local_result["rf_prob"]
            available_probs.append(rf_prob)
            available_weights.append(0.30)
        if local_result.get("xgb_prob") is not None:
            xgb_prob = local_result["xgb_prob"]
            available_probs.append(xgb_prob)
            available_weights.append(0.20)

    if not available_probs:
        ml_prob = heuristic_score
        method = "no_ml_available"
    else:
        total_weight = sum(available_weights)
        ml_prob = sum(p * w for p, w in zip(available_probs, available_weights)) / total_weight
        parts = []
        if hf_prob is not None:
            parts.append("hf")
        if rf_prob is not None:
            parts.append("rf")
        if xgb_prob is not None:
            parts.append("xgb")
        method = "+".join(parts)

    # Apply heuristic bias if suspicious
    if heuristic_suspicious:
        final_prob = ml_prob * 0.70 + heuristic_score * 0.30
    else:
        final_prob = ml_prob

    final_prob = round(min(max(final_prob, 0.0), 1.0), 4)

    return {
        "final_prob": final_prob,
        "hf_prob": hf_prob,
        "rf_prob": rf_prob,
        "xgb_prob": xgb_prob,
        "method": method,
    }


# ═══════════════════════════════════════════════════════════════
# MAIN PREDICTION FUNCTION
# ═══════════════════════════════════════════════════════════════

def predict(url: str) -> dict:
    """
    Complete 5-layer prediction:
      0. Cache  →  1. Whitelist  →  2. APIs  →  3. Heuristics  →  4. ML Ensemble
    """
    start_time = time.time()

    result = {
        "url": url,
        "verdict": "SAFE",
        "label": 0,
        "confidence": 0.5,
        "source": "unknown",
        "processing_time_ms": 0.0,
        "from_cache": False,
        "layer_results": {},
        "rules_triggered": [],
        "heuristic_score": 0.0,
    }

    try:
        cache = get_cache()

        # ─── LAYER 0: Cache ──────────────────────────────────────
        if USE_CACHE:
            try:
                cached = cache.get(url)
                if cached:
                    cached["processing_time_ms"] = round((time.time() - start_time) * 1000, 2)
                    cached["from_cache"] = True
                    return cached
            except Exception:
                pass  # cache fail is never fatal

        # ─── LAYER 1: Ground-Truth Dataset Lookup ──────────────────────
        try:
            dataset_cache = get_dataset_cache()
            
            # Normalize URL for matching (strip protocol, www, and trailing slash)
            norm_url = url.lower().strip().rstrip('/')
            norm_url = norm_url.replace('http://', '').replace('https://', '')
            if norm_url.startswith('www.'):
                norm_url = norm_url[4:]

            # Try matching several variations
            variations = [
                url.lower().strip().rstrip('/'), # full original
                norm_url,                        # domain.com/path
                "http://" + norm_url,            # http://domain.com/path
                "https://" + norm_url,           # https://domain.com/path
                "https://www." + norm_url,       # https://www.domain.com/path
            ]

            match_found = False
            match_lbl = None
            for v in variations:
                if v in dataset_cache:
                    match_lbl = dataset_cache[v]
                    match_found = True
                    break
            
            if match_found:
                # RAW LABELS: 1 = Legitimate (SAFE), 0 = Phishing (PHISHING)
                result["layer_results"]["dataset"] = {"matched": True, "label": match_lbl}
                result.update({
                    "verdict": "SAFE" if match_lbl == 1 else "PHISHING",
                    "label": 1 if match_lbl == 1 else 0, # Note: internally app.py uses label=1 for Safe if verdict="SAFE"
                    "confidence": 1.0,
                    "source": "ground_truth_dataset",
                })
                result["processing_time_ms"] = round((time.time() - start_time) * 1000, 2)
                return result
        except Exception:
            pass

        # ─── LAYER 2: Deep Analysis (Groq Llama 3.3) ──────────────────
        if USE_GROK:
            # We don't use try/except here anymore because we want the retry logic 
            # in grok_analyzer to handle it. If it fails, we return an error.
            grok_result = analyze_url_with_grok(url, {}) # No context needed for bypass
            result["layer_results"]["grok"] = grok_result

            if grok_result.get("available") and "verdict" in grok_result:
                verdict_upper = str(grok_result.get("verdict", "UNKNOWN")).upper()
                is_safe = verdict_upper == "SAFE"
                conf = float(grok_result.get("confidence", 1.0))
                
                result.update({
                    "verdict": verdict_upper,
                    "label": 1 if is_safe else 0,
                    "confidence": conf,
                    "source": "deep_analysis",
                })
                result["processing_time_ms"] = round((time.time() - start_time) * 1000, 2)
                return result

        # No 50.0% fallback anymore. If we get here, it's an error.
        result.update({
            "verdict": "ERROR",
            "label": 0,
            "confidence": 0,
            "source": "system_failure",
        })

    except Exception as e:
        import traceback
        result.update({
            "verdict": "ERROR",
            "label": 0,
            "confidence": 0,
            "source": "exception",
            "error": str(e),
        })

    result["processing_time_ms"] = round((time.time() - start_time) * 1000, 2)
    return result

    # ─── LAYER 5: Save to Cache ─────────────────────────────
    if USE_CACHE:
        try:
            expiry = 7 if result["label"] == 1 else 1
            cache.set(url, result, expiry_days=expiry)
        except Exception:
            pass

    return result


# ═══════════════════════════════════════════════════════════════
# SELF TEST
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("\n" + "=" * 70)
    print("HYBRID ENGINE SELF-TEST")
    print("=" * 70)

    print("\nInitializing models...")
    get_huggingface_model()
    get_local_models()

    test_cases = [
        ("https://www.google.com",                  0),
        ("https://www.amazon.com",                  0),
        ("https://www.github.com",                  0),
        ("http://abc.paypol.io",                    1),
        ("https://googie.com",                      1),
        ("http://paypal.com.secure-login.xyz",      1),
        ("http://google.com@evil.ru",               1),
        ("http://192.168.1.1/bank/login",           1),
        ("https://aol-108318.weeblysite.com",       1),
        ("http://secure-paypal-update.xyz",         1),
    ]

    print(f"\n{'Status':<6} {'Expected':<9} {'Got':<9} {'Conf':>6} "
          f"{'Time':>7} {'Source':<25}  URL")
    print("-" * 110)

    correct = 0
    failures = []
    for url, expected in test_cases:
        r = predict(url)
        got = r["label"]
        ok = got == expected
        if ok:
            correct += 1
        else:
            failures.append((url, expected, r))

        status = "OK" if ok else "FAIL"
        exp_str = "PHISH" if expected == 1 else "SAFE"
        got_str = r["verdict"][:5]

        print(f"{status:<6} {exp_str:<9} {got_str:<9} {r['confidence']:>5.0%} "
              f"{r['processing_time_ms']:>6.0f}ms {r['source'][:24]:<25}  {url[:50]}")

    pct = correct / len(test_cases) * 100
    print(f"\nAccuracy: {correct}/{len(test_cases)} = {pct:.0f}%")

    # Print failure details
    if failures:
        print(f"\n{'='*70}")
        print("FAILURE DETAILS:")
        print(f"{'='*70}")
        for url, expected, r in failures:
            print(f"\n  URL: {url}")
            print(f"  Expected: {'PHISHING' if expected == 1 else 'SAFE'}")
            print(f"  Got:      {r['verdict']} ({r['confidence']:.2%})")
            print(f"  Source:   {r['source']}")
            print(f"  Heuristic score: {r.get('heuristic_score', 'N/A')}")
            print(f"  Rules: {r.get('rules_triggered', [])}")
            ml = r.get("layer_results", {}).get("ml")
            if ml:
                print(f"  ML: hf={ml.get('hf_prob')} rf={ml.get('rf_prob')} "
                      f"xgb={ml.get('xgb_prob')} final={ml.get('final_prob')}")

    # Cache stats
    try:
        cache = get_cache()
        stats = cache.get_statistics(1)
        print(f"\nCache Statistics:")
        print(f"  Total scans: {stats.get('totals', {}).get('total_scans', 0)}")
        print(f"  Cache hits:  {stats.get('totals', {}).get('cache_hits', 0)}")
        print(f"  API calls:   {stats.get('totals', {}).get('api_calls', 0)}")
    except Exception:
        pass
