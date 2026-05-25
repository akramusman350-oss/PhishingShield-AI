# ensemble.py
# d:\PhishingShield\ensemble.py

import pickle
import numpy as np
import math
import re
import time
import urllib.parse
import os
from collections import Counter

# ─────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────
MODEL_DIR = r"d:\PhishingShield\models"

TRUSTED_DOMAINS = {
    "google.com", "youtube.com", "facebook.com", "twitter.com",
    "instagram.com", "linkedin.com", "reddit.com", "wikipedia.org",
    "amazon.com", "apple.com", "microsoft.com", "github.com",
    "netflix.com", "yahoo.com", "bing.com", "outlook.com",
    "office.com", "dropbox.com", "stackoverflow.com",
    "twitch.tv", "ebay.com", "paypal.com", "stripe.com",
    "cloudflare.com", "bbc.com", "cnn.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "cutt.ly", "rb.gy", "is.gd",
}

TARGET_BRANDS = [
    'paypal', 'google', 'apple', 'microsoft', 'amazon',
    'facebook', 'instagram', 'netflix', 'chase', 'wellsfargo',
    'bankofamerica', 'citibank', 'ebay', 'twitter', 'linkedin',
    'dropbox', 'icloud', 'outlook', 'office365', 'adobe',
    'dhl', 'fedex', 'usps', 'irs', 'coinbase', 'binance',
]

SUSPICIOUS_TLDS = {
    'top', 'xyz', 'bid', 'click', 'link', 'win', 'gq',
    'ml', 'cf', 'tk', 'pw', 'work', 'date', 'loan',
    'faith', 'party', 'stream', 'online', 'site', 'icu',
}

LEET_MAP = str.maketrans({'0':'o','1':'l','3':'e','4':'a','5':'s'})

# ─────────────────────────────────────────────────────────────
# LOAD MODELS
# ─────────────────────────────────────────────────────────────
def load_models():
    """Load all model files. Returns dict of models."""
    models = {
        'rf':     None,
        'xgb':    None,
        'scaler': None,
    }

    for name, filename in [
        ('rf',     'rf_model.pkl'),
        ('xgb',    'xgb_model.pkl'),
        ('scaler', 'scaler.pkl'),
    ]:
        path = os.path.join(MODEL_DIR, filename)
        if os.path.exists(path):
            try:
                with open(path, 'rb') as f:
                    models[name] = pickle.load(f)
                print(f"  OK: loaded {filename}")
            except Exception as e:
                print(f"  FAIL: {filename} - {e}")
        else:
            print(f"  MISSING: {filename}")
            print(f"  → Run python train_models.py first")

    return models

# Load once at module import
print("Loading models...")
_MODELS = load_models()

# ─────────────────────────────────────────────────────────────
# UTILITIES
# ─────────────────────────────────────────────────────────────
def parse_url(url: str):
    """Parse URL into components."""
    try:
        parsed = urllib.parse.urlparse(url)
        netloc = (parsed.netloc or '').lower()

        # Remove port
        netloc = netloc.split(':')[0]
        # Remove credentials
        if '@' in netloc:
            netloc = netloc.split('@')[-1]

        parts = netloc.split('.')
        if len(parts) >= 2:
            tld             = parts[-1]
            domain          = parts[-2]
            subdomain_parts = parts[:-2]
        else:
            tld             = ''
            domain          = netloc
            subdomain_parts = []

        return {
            'parsed':   parsed,
            'netloc':   netloc,
            'domain':   domain,
            'tld':      tld,
            'subdomain_parts': subdomain_parts,
            'subdomain': '.'.join(subdomain_parts),
            'path':     (parsed.path or '').lower(),
            'scheme':   parsed.scheme,
            'reg_domain': f"{domain}.{tld}" if tld else domain,
        }
    except Exception:
        return None

# ─────────────────────────────────────────────────────────────
# HEURISTIC ENGINE
# ─────────────────────────────────────────────────────────────
def run_heuristics(url: str) -> dict:
    """
    Run rule-based checks.
    Returns score 0.0-1.0 and triggered rules.
    """
    score = 0.0
    rules = []
    parts = parse_url(url)

    if parts is None:
        return {'score': 0.3, 'rules': ['parse_error']}

    url_low   = url.lower()
    subdomain = parts['subdomain']
    domain    = parts['domain']
    tld       = parts['tld']
    path      = parts['path']
    netloc    = parts['netloc']

    # Rule 1: @ symbol = credential injection attack
    if '@' in netloc:
        score += 0.50
        rules.append('credential_injection')

    # Rule 2: IP address as domain
    if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', netloc):
        score += 0.40
        rules.append('ip_as_domain')

    # Rule 3: Unicode/homograph (non-ASCII chars)
    if any(ord(c) > 127 for c in url):
        score += 0.40
        rules.append('unicode_homograph')

    # Rule 4: Brand in subdomain but NOT the real domain
    # e.g. paypal.evil.com
    for brand in TARGET_BRANDS:
        if brand in subdomain and brand not in domain:
            score += 0.40
            rules.append(f'brand_in_subdomain:{brand}')
            break

    # Rule 5: Real brand domain embedded in URL as subdomain
    # e.g. paypal.com.evil.com
    for brand in TARGET_BRANDS:
        brand_domain = f"{brand}.com"
        if (brand_domain in url_low
                and not url_low.startswith(f"https://{brand_domain}")
                and not url_low.startswith(f"http://{brand_domain}")):
            score += 0.40
            rules.append(f'embedded_brand_domain:{brand_domain}')
            break

    # Rule 6: Leetspeak typosquatting
    # g00gle.com, paypa1.com
    domain_deleet = domain.translate(LEET_MAP)
    if domain_deleet != domain:
        for brand in TARGET_BRANDS:
            if brand in domain_deleet and brand not in domain:
                score += 0.35
                rules.append(f'leetspeak:{brand}')
                break

    # Rule 7: Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        score += 0.20
        rules.append(f'suspicious_tld:.{tld}')

    # Rule 8: Too many subdomains
    if len(parts['subdomain_parts']) >= 4:
        score += 0.20
        rules.append(f'too_many_subdomains:{len(parts["subdomain_parts"])}')

    # Rule 9: Hyphen abuse in domain
    h = domain.count('-')
    if h >= 3:
        score += 0.20
        rules.append(f'hyphen_abuse:{h}')

    # Rule 10: Brand in path but not domain
    # evil.com/paypal/login
    for brand in TARGET_BRANDS:
        if brand in path and brand not in domain:
            score += 0.20
            rules.append(f'brand_in_path:{brand}')
            break

    # Rule 11: No HTTPS
    if parts['scheme'] == 'http':
        score += 0.10
        rules.append('no_https')

    # Rule 12: Very long URL
    if len(url) > 150:
        score += 0.15
        rules.append(f'very_long_url:{len(url)}')

    score = round(min(score, 1.0), 4)
    return {'score': score, 'rules': rules}

# ─────────────────────────────────────────────────────────────
# ML PREDICTION
# ─────────────────────────────────────────────────────────────
def run_ml(features: list, heuristic_score: float = 0.0) -> dict:
    """Run RF + XGB ensemble."""

    result = {
        'rf_prob':    None,
        'xgb_prob':   None,
        'final_prob': heuristic_score,
        'method':     'heuristic_fallback',
    }

    rf     = _MODELS['rf']
    xgb    = _MODELS['xgb']
    scaler = _MODELS['scaler']

    if rf is None or scaler is None:
        return result

    try:
        f_arr = np.array(features, dtype=float).reshape(1, -1)

        # Check feature count matches model
        if f_arr.shape[1] != rf.n_features_in_:
            print(f"FEATURE MISMATCH: "
                  f"got {f_arr.shape[1]}, "
                  f"need {rf.n_features_in_}")
            return result

        # Fix NaN/Inf
        f_arr = np.nan_to_num(f_arr, nan=0.0, posinf=1.0)

        # Scale
        f_scaled = scaler.transform(f_arr)

        # Find which index = phishing class
        classes   = list(rf.classes_)
        phish_idx = classes.index(1) if 1 in classes else 1

        # Random Forest
        rf_proba          = rf.predict_proba(f_scaled)[0]
        result['rf_prob'] = float(rf_proba[phish_idx])

        # XGBoost
        if xgb is not None:
            xgb_proba          = xgb.predict_proba(f_scaled)[0]
            result['xgb_prob'] = float(xgb_proba[phish_idx])
        else:
            result['xgb_prob'] = result['rf_prob']

        rf_p  = result['rf_prob']
        xgb_p = result['xgb_prob']

        # Both agree
        if (rf_p >= 0.5) == (xgb_p >= 0.5):
            result['final_prob'] = round((rf_p + xgb_p) / 2, 4)
            result['method']     = 'rf_xgb_agree'
        else:
            # Disagree: use heuristic to break tie
            result['final_prob'] = round(
                rf_p * 0.40 + xgb_p * 0.40 + heuristic_score * 0.20,
                4
            )
            result['method'] = 'heuristic_tiebreak'

    except Exception as e:
        print(f"ML error: {e}")
        import traceback
        traceback.print_exc()

    return result

# ─────────────────────────────────────────────────────────────
# MAIN PREDICT — THIS IS WHAT app.py CALLS
# ─────────────────────────────────────────────────────────────
def predict(url: str) -> dict:
    """
    Single entry point. Takes URL string, returns verdict dict.

    Usage:
        from ensemble import predict
        result = predict("https://www.google.com")
        print(result['verdict'])   # SAFE or PHISHING
        print(result['confidence'])
    """
    start = time.time()

    # Default response
    out = {
        'url':                url,
        'label':              0,
        'verdict':            'SAFE',
        'confidence':         0.5,
        'source':             'unknown',
        'details':            {},
        'processing_time_ms': 0.0,
    }

    try:
        parts = parse_url(url)
        if parts is None:
            out['source'] = 'parse_error'
            return out

        reg_domain = parts['reg_domain']

        # ── Layer 1: Whitelist ────────────────────────────────
        if (reg_domain in TRUSTED_DOMAINS
                and reg_domain not in URL_SHORTENERS):
            out.update({
                'label':      0,
                'verdict':    'SAFE',
                'confidence': 0.99,
                'source':     'whitelist',
                'details':    {'trusted_domain': reg_domain},
            })
            out['processing_time_ms'] = (time.time() - start) * 1000
            return out

        # ── Layer 2a: Heuristic Engine ────────────────────────
        heuristic = run_heuristics(url)
        h_score   = heuristic['score']
        h_rules   = heuristic['rules']

        # Hard block if heuristic is very confident
        if h_score >= 0.70:
            out.update({
                'label':      1,
                'verdict':    'PHISHING',
                'confidence': min(h_score + 0.15, 1.0),
                'source':     'heuristic_block',
                'details': {
                    'heuristic_score': h_score,
                    'rules':           h_rules,
                },
            })
            out['processing_time_ms'] = (time.time() - start) * 1000
            return out

        # ── Layer 2b: ML Ensemble ─────────────────────────────
        from features import extract_features
        features  = extract_features(url)
        ml        = run_ml(features, h_score)
        ml_prob   = ml['final_prob']

        # Combine: if heuristic flagged something,
        # add soft bias toward phishing
        if h_score >= 0.35:
            combined = (ml_prob * 0.75) + (h_score * 0.25)
        else:
            combined = ml_prob

        combined    = round(min(combined, 1.0), 4)
        is_phishing = combined >= 0.50
        confidence  = combined if is_phishing else (1.0 - combined)

        out.update({
            'label':      int(is_phishing),
            'verdict':    'PHISHING' if is_phishing else 'SAFE',
            'confidence': round(confidence, 4),
            'source':     ml['method'],
            'details': {
                'ml_prob':         ml_prob,
                'combined_prob':   combined,
                'heuristic_score': h_score,
                'rules':           h_rules,
                'rf_prob':         ml.get('rf_prob'),
                'xgb_prob':        ml.get('xgb_prob'),
            },
        })

    except Exception as e:
        import traceback
        out.update({
            'verdict': 'SAFE',
            'source':  'error',
            'details': {
                'error': str(e),
                'trace': traceback.format_exc(),
            },
        })

    out['processing_time_ms'] = round(
        (time.time() - start) * 1000, 2
    )
    return out

# ── Self test ─────────────────────────────────────────────────
if __name__ == "__main__":
    tests = [
        ("https://www.google.com",                    0),
        ("https://www.amazon.com",                    0),
        ("http://paypal.com.secure-login.xyz/verify", 1),
        ("http://google.com@evil.ru/steal",           1),
        ("http://192.168.1.1/bank/login",             1),
        ("http://paypa1-secure.top/account",          1),
        ("https://www.github.com/login",              0),
        ("http://аpple.com/login",                    1),
    ]

    print(f"\n{'URL':<52} Exp  Got  Conf    Source")
    print("-" * 90)

    correct = 0
    for url, expected in tests:
        r      = predict(url)
        got    = r['label']
        conf   = r['confidence']
        src    = r['source'][:20]
        ok     = got == expected
        if ok:
            correct += 1
        icon   = "OK  " if ok else "FAIL"
        url_s  = url[:50] + ".." if len(url) > 52 else url
        print(f"[{icon}] {url_s:<52} {expected}    "
              f"{got}    {conf:.2%}  {src}")

    pct = correct / len(tests) * 100
    print(f"\nAccuracy: {correct}/{len(tests)} = {pct:.0f}%")
