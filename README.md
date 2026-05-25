# PhishShield AI

AI-Powered Real-Time Phishing URL Detection System with a Multi-Layered Hybrid Engine, delivered through a Google Chrome browser extension.

## System Architecture

```
+-------------------------------------------------------------------+
|                    CHROME EXTENSION (Manifest V3)                  |
|   popup.html  |  popup.js  |  background.js  |  config.js        |
+-------------------------------+-----------------------------------+
                                | POST /predict {url}
                                v
+-------------------------------+-----------------------------------+
|                       FLASK API SERVER (app.py)                   |
|                    http://127.0.0.1:5000                          |
+-------------------------------+-----------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
|                  HYBRID DETECTION ENGINE (hybrid_engine.py)        |
|                                                                   |
|  +-------------------------------------------------------------+ |
|  |  LAYER 1: EXTERNAL THREAT INTELLIGENCE                      | |
|  |  - Google Safe Browsing, VirusTotal, URLScan                | |
|  +----------------------------+---------------------------------+ |
|                               |                                   |
|                               v                                   |
|  +-------------------------------------------------------------+ |
|  |  LAYER 2: MACHINE LEARNING ENSEMBLE                         | |
|  |  - Random Forest + XGBoost Models                           | |
|  |  - Autoencoder Tie-Breaker                                  | |
|  +----------------------------+---------------------------------+ |
|                               |                                   |
|                               v                                   |
|  +-------------------------------------------------------------+ |
|  |  LAYER 3: CHROME EXTENSION & LLM FORENSIC MERGE             | |
|  |                                                              | |
|  |  - Groq Llama 3.3 Deep Analysis                              | |
|  |  - Real-time Forensic JSON Feedback                          | |
|  |  - Immediate Extension Warning Injunction                    | |
|  +----------------------------+---------------------------------+ |
|                               |                                   |
+-------------------------------+-----------------------------------+
```

## Project Structure

```
PhishShield/
|
|-- app.py                              # Flask REST API server (entry point)
|-- hybrid_engine.py                    # Core detection engine & pipeline router
|-- features.py                         # 22-feature lexical URL extractor
|-- grok_analyzer.py                    # Groq LLM integration (Llama 3.3 70B)
|-- api_manager.py                      # Google Safe Browsing, VirusTotal, URLScan
|-- cache_manager.py                    # SQLite URL result caching
|-- ensemble.py                         # ML model training/ensemble logic
|-- domain_cache.py                     # Domain intelligence cache
|-- generate_report.py                  # PDF project report generator
|-- README.md                           # Project documentation
|
|-- models/
|   |-- rf_model.pkl                    # Trained Random Forest
|   |-- xgb_model.pkl                   # Trained XGBoost
|   |-- zero_guard_model.keras          # Autoencoder anomaly detector
|   |-- scaler.pkl                      # Feature scaler
|
|-- data/
|   |-- PhiUSIIL_Phishing_URL_Dataset.csv   # Ground-Truth Dataset
|   |-- blacklist.csv                   # Local malicious domains
|   |-- top-1m.csv                      # Tranco whitelist
|   |-- url_cache.db                    # Database for caching results
|
|-- extension/
|   |-- manifest.json                   # Chrome Extension manifest
|   |-- background.js                   # Extension core logic
|   |-- popup.html                      # Extension UI
|   |-- icons/                          # 16, 48, 128px icons
```

## How It Works

### Layer 1: External Threat Intelligence
The first layer checks active blacklists and global databases:
- **Google Safe Browsing**: Real-time access to Google's malicious URL repository.
- **VirusTotal**: Aggregates scan results from over 70 third-party security vendors.
- **URLScan.io**: Analyzes the site for modern threats and suspicious behavior.
- **Ground-Truth Dataset**: Instant O(1) lookup in our local dataset of 235k+ URLs.

### Layer 2: Machine Learning Ensemble
If Layer 1 is inconclusive, the URL's **22 lexical features** are extracted and analyzed by three local models:
- **Random Forest**: Analyzes broad structural patterns.
- **XGBoost**: Focuses on complex gradient-boosted patterns with high precision.
- **Autoencoder**: Used as a tie-breaker when RF and XGB disagree; it measures how much the URL deviates from standard "Safe" URL patterns.

### Layer 3: LLM Deep Forensic Analysis
The final arbiter is **Groq's Llama 3.3 70B** model. It performs forensic-level analysis checking for Typosquatting, Homograph attacks (Unicode), Credential Injection, and Brand Impersonation logic.

## Quick Start

1. **Install Python requirements:** `pip install -r requirements.txt`
2. **Start the server:** `python app.py`
3. **Load Extension:** Go to `chrome://extensions`, enable "Developer Mode", and "Load Unpacked" the `extension/` folder.

## License
MIT
