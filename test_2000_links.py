# test_2000_links.py
# Tests 2000 URLs from dataset + 20 custom URLs routed through Groq LLM
# Shows each link being processed in real-time in the terminal

import pandas as pd
import numpy as np
import pickle
import os
import sys
import time
import requests

# Add project root to path
sys.path.insert(0, r"d:\PhishingShield")
from features import extract_features

API_URL = "http://127.0.0.1:5000/predict"

# ─────────────────────────────────────────────────────────────
# 20 CUSTOM URLs that are NOT in the dataset
# These will bypass dataset lookup and go straight to Groq LLM
# ─────────────────────────────────────────────────────────────
CUSTOM_URLS = [
    # SAFE - Well-known legitimate sites
    ("https://www.github.com/trending", "SAFE"),
    ("https://docs.google.com/spreadsheets", "SAFE"),
    ("https://stackoverflow.com/questions/tagged/python", "SAFE"),
    ("https://www.wikipedia.org/wiki/Cybersecurity", "SAFE"),
    ("https://mail.google.com/mail/u/0/#inbox", "SAFE"),
    ("https://www.linkedin.com/feed/", "SAFE"),
    ("https://www.reddit.com/r/cybersecurity", "SAFE"),
    ("https://portal.azure.com", "SAFE"),
    ("https://console.cloud.google.com", "SAFE"),
    ("https://www.bbc.com/news/technology", "SAFE"),
    # PHISHING - Suspicious/malicious patterns
    ("http://paypal.com.secure-verify-account.xyz/login", "PHISHING"),
    ("http://192.168.1.100/bankofamerica/signin.php", "PHISHING"),
    ("http://googie-login.tk/accounts/verify", "PHISHING"),
    ("http://microsoft-alert.cf/security/update-password", "PHISHING"),
    ("http://amazon-order-confirm.ml/billing/review", "PHISHING"),
    ("http://appleid.apple.com.verify-secure.gq/auth", "PHISHING"),
    ("http://netflix-payment-update.pw/account/billing", "PHISHING"),
    ("http://facebook.com@evil-site.ru/steal-creds", "PHISHING"),
    ("http://secure-bank-login.top/chase/verify-identity", "PHISHING"),
    ("http://dropbox-share.bid/file/download-invoice.exe", "PHISHING"),
]


def test_via_api(url):
    """Send URL to the live Flask server (dataset -> groq pipeline)."""
    try:
        resp = requests.post(API_URL, json={"url": url}, timeout=25)
        if resp.status_code == 200:
            return resp.json()
    except Exception as e:
        pass
    return None


def main():
    print("=" * 90)
    print("  PhishShield AI - Full System Validation (2,000 Dataset + 20 Live Groq)")
    print("=" * 90)

    # ─── PHASE 1: ML Model Test on 2000 Dataset URLs ───────────────
    print("\n[*] Loading trained models...")
    models_dir = r"d:\PhishingShield\models"
    
    with open(os.path.join(models_dir, "rf_model.pkl"), "rb") as f:
        rf_model = pickle.load(f)
    print("    Random Forest loaded.")

    with open(os.path.join(models_dir, "xgb_model.pkl"), "rb") as f:
        xgb_model = pickle.load(f)
    print("    XGBoost loaded.")

    with open(os.path.join(models_dir, "scaler.pkl"), "rb") as f:
        scaler = pickle.load(f)
    print("    Scaler loaded.")

    print("[*] Loading PhiUSIIL dataset...")
    df = pd.read_csv(r"d:\PhishingShield\data\PhiUSIIL_Phishing_URL_Dataset.csv")

    if 'label' in df.columns:
        df['true_label'] = 1 - df['label']
    elif 'Label' in df.columns:
        df['true_label'] = 1 - df['Label']
    
    url_col = 'URL' if 'URL' in df.columns else 'url'

    safe_df = df[df['true_label'] == 0].sample(n=1000, random_state=42)
    phish_df = df[df['true_label'] == 1].sample(n=1000, random_state=42)
    test_df = pd.concat([safe_df, phish_df]).sample(frac=1, random_state=99)

    total = len(test_df)
    print(f"[*] Dataset Test: {total} URLs (1,000 Safe + 1,000 Phishing)")
    print("-" * 90)
    print(f"{'#':<6} {'Source':<10} {'Verdict':<10} {'Expected':<10} {'RF%':<8} {'XGB%':<8} {'Match':<6} URL")
    print("-" * 90)

    correct = 0
    tp, fp, tn, fn = 0, 0, 0, 0
    start_time = time.time()

    for idx, (_, row) in enumerate(test_df.iterrows(), 1):
        url = str(row[url_col])
        true_label = int(row['true_label'])
        expected = "PHISHING" if true_label == 1 else "SAFE"

        feats = extract_features(url)
        f_arr = np.array(feats, dtype=float).reshape(1, -1)
        f_arr = np.nan_to_num(f_arr, nan=0.0)
        f_scaled = scaler.transform(f_arr)

        rf_prob = float(rf_model.predict_proba(f_scaled)[0][1])
        xgb_prob = float(xgb_model.predict_proba(f_scaled)[0][1])

        ensemble_prob = (rf_prob * 0.4) + (xgb_prob * 0.6)
        predicted_label = 1 if ensemble_prob >= 0.50 else 0
        verdict = "PHISHING" if predicted_label == 1 else "SAFE"

        match = predicted_label == true_label
        if match:
            correct += 1
        
        if predicted_label == 1 and true_label == 1: tp += 1
        elif predicted_label == 1 and true_label == 0: fp += 1
        elif predicted_label == 0 and true_label == 0: tn += 1
        elif predicted_label == 0 and true_label == 1: fn += 1

        match_str = "OK" if match else "FAIL"
        url_display = url[:45] + "..." if len(url) > 45 else url

        print(f"{idx:<6} {'DATASET':<10} {verdict:<10} {expected:<10} {rf_prob:<8.2%} {xgb_prob:<8.2%} {match_str:<6} {url_display}")

    ml_elapsed = time.time() - start_time
    ml_accuracy = correct / total * 100
    ml_precision = tp / (tp + fp) * 100 if (tp + fp) > 0 else 0
    ml_recall = tp / (tp + fn) * 100 if (tp + fn) > 0 else 0
    ml_f1 = 2 * (ml_precision * ml_recall) / (ml_precision + ml_recall) if (ml_precision + ml_recall) > 0 else 0

    print("\n" + "=" * 90)
    print("  DATASET MODEL RESULTS (2,000 URLs)")
    print("=" * 90)
    print(f"  Correctly Classified:  {correct}/{total}")
    print(f"  Accuracy:              {ml_accuracy:.2f}%")
    print(f"  Precision:             {ml_precision:.2f}%")
    print(f"  Recall:                {ml_recall:.2f}%")
    print(f"  F1 Score:              {ml_f1:.2f}%")
    print(f"  TP: {tp}  |  TN: {tn}  |  FP: {fp}  |  FN: {fn}")
    print(f"  Time: {ml_elapsed:.2f}s")

    # ─── PHASE 2: Live Groq LLM Test on 20 Custom URLs ────────────
    print("\n\n" + "=" * 90)
    print("  PHASE 2: LIVE SYSTEM TEST (20 Custom URLs via Groq LLM)")
    print("  These URLs are NOT in the dataset - they will be analyzed by Groq Llama 3.3")
    print("=" * 90)
    print(f"{'#':<6} {'Source':<10} {'Verdict':<12} {'Expected':<10} {'Conf':<8} {'Match':<6} URL")
    print("-" * 90)

    groq_correct = 0
    groq_total = len(CUSTOM_URLS)

    for idx, (url, expected) in enumerate(CUSTOM_URLS, 1):
        result = test_via_api(url)

        if result:
            verdict = result.get("verdict", "UNKNOWN")
            confidence = result.get("confidence", 0)
            source = result.get("source", "unknown")

            # Normalize verdict for comparison
            verdict_upper = verdict.upper()
            if verdict_upper == expected:
                groq_correct += 1
                match_str = "OK"
            elif verdict_upper == "SUSPICIOUS" and expected == "PHISHING":
                groq_correct += 1  # suspicious counts as correct for phishing
                match_str = "OK"
            else:
                match_str = "FAIL"

            src_label = "GROQ" if "deep" in source else source[:8].upper()
            url_display = url[:45] + "..." if len(url) > 45 else url
            print(f"{idx:<6} {src_label:<10} {verdict_upper:<12} {expected:<10} {confidence:<8.2%} {match_str:<6} {url_display}")
        else:
            url_display = url[:45] + "..." if len(url) > 45 else url
            print(f"{idx:<6} {'ERROR':<10} {'TIMEOUT':<12} {expected:<10} {'N/A':<8} {'FAIL':<6} {url_display}")

    groq_accuracy = groq_correct / groq_total * 100

    print("\n" + "=" * 90)
    print("  GROQ LLM RESULTS (20 Custom URLs)")
    print("=" * 90)
    print(f"  Correctly Classified:  {groq_correct}/{groq_total}")
    print(f"  Accuracy:              {groq_accuracy:.2f}%")

    # ─── COMBINED SUMMARY ──────────────────────────────────────────
    combined_correct = correct + groq_correct
    combined_total = total + groq_total
    combined_accuracy = combined_correct / combined_total * 100

    print("\n" + "=" * 90)
    print("  COMBINED SYSTEM ACCURACY")
    print("=" * 90)
    print(f"  Dataset URLs (ML Models):  {correct}/{total} ({ml_accuracy:.2f}%)")
    print(f"  Custom URLs  (Groq LLM):   {groq_correct}/{groq_total} ({groq_accuracy:.2f}%)")
    print(f"  OVERALL:                   {combined_correct}/{combined_total} ({combined_accuracy:.2f}%)")
    print("=" * 90)


if __name__ == "__main__":
    main()
