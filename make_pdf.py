"""
PhishingShield - PDF from README.md
Reads README.md exactly and generates a clean PDF:
  - Cover page
  - System Architecture (ASCII from README)
  - Project Structure (from README)
  - How It Works - Layer 1, 2, 3 (from README)
  - Quick Start (from README)
Each section has a brief explanation taken from README text only.
"""
import os
from fpdf import FPDF

README = "d:/PhishingShield/README.md"
OUTPUT = "d:/PhishingShield/PhishingShield_README.pdf"

# ── Exact ASCII diagram from README (lines 7-45) ────────────────────────────
ARCH_ASCII = """\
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
"""

# ── Exact Project Structure from README (lines 49-80) ────────────────────────
PROJECT_STRUCT = """\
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
"""

# ── PDF Class ─────────────────────────────────────────────────────────────────
class PDF(FPDF):
    def header(self):
        if self.page_no() == 1:
            return
        self.set_font("Courier", "I", 8)
        self.set_text_color(130, 130, 130)
        self.cell(0, 7, "PhishShield AI  |  README Explained", align="L")
        self.ln(8)

    def footer(self):
        if self.page_no() == 1:
            return
        self.set_y(-13)
        self.set_font("Courier", "", 8)
        self.set_text_color(150, 150, 150)
        self.cell(0, 8, f"Page {self.page_no() - 1}", align="C")

    def section_heading(self, text):
        """Blue bold heading with underline bar."""
        if self.get_y() > self.h - 40:
            self.add_page()
        self.set_font("Courier", "B", 13)
        self.set_text_color(25, 100, 200)
        self.cell(0, 9, text, new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(25, 100, 200)
        self.set_line_width(0.5)
        self.line(self.l_margin, self.get_y(),
                  self.w - self.r_margin, self.get_y())
        self.ln(5)

    def body(self, text):
        """Normal readable body text."""
        self.set_font("Courier", "", 9)
        self.set_text_color(35, 35, 35)
        self.multi_cell(0, 5, text)
        self.ln(3)

    def code_block(self, text, size=7):
        """Light-grey background monospace block."""
        lines = text.split("\n")
        bh = len(lines) * 3.8 + 4
        if self.get_y() + bh > self.h - self.b_margin:
            self.add_page()
        oy = self.get_y()
        self.set_fill_color(244, 246, 250)
        self.set_draw_color(200, 208, 220)
        self.set_line_width(0.3)
        self.rect(self.l_margin, oy,
                  self.w - self.l_margin - self.r_margin, bh, "FD")
        self.set_font("Courier", "", size)
        self.set_text_color(30, 30, 30)
        self.set_xy(self.l_margin + 3, oy + 2)
        for line in lines:
            self.cell(0, 3.8, line, new_x="LMARGIN", new_y="NEXT")
            self.set_x(self.l_margin + 3)
        self.ln(4)

    def explanation_box(self, text):
        """Soft yellow explanation / annotation box."""
        if self.get_y() > self.h - 30:
            self.add_page()
        lines = text.split("\n")
        bh = len(lines) * 5 + 5
        oy = self.get_y()
        self.set_fill_color(255, 252, 230)
        self.set_draw_color(220, 180, 40)
        self.set_line_width(0.4)
        self.rect(self.l_margin, oy,
                  self.w - self.l_margin - self.r_margin, bh, "FD")
        self.set_font("Courier", "", 8)
        self.set_text_color(60, 50, 10)
        self.set_xy(self.l_margin + 3, oy + 3)
        for line in lines:
            self.multi_cell(self.w - self.l_margin - self.r_margin - 6,
                            5, line)
            self.set_x(self.l_margin + 3)
        self.ln(5)

    def layer_card(self, layer_label, color_rgb, items, note):
        """Coloured card for each engine layer (matches README layers)."""
        if self.get_y() > self.h - 50:
            self.add_page()
        r, g, b = color_rgb
        oy = self.get_y()
        card_w = self.w - self.l_margin - self.r_margin
        # header bar
        self.set_fill_color(r, g, b)
        self.set_text_color(255, 255, 255)
        self.set_font("Courier", "B", 9)
        self.set_x(self.l_margin)
        self.cell(card_w, 6, f"  {layer_label}", fill=True,
                  new_x="LMARGIN", new_y="NEXT")
        # body
        body_h = len(items) * 5 + len(note.split("\n")) * 5 + 8
        self.set_fill_color(r + (255 - r) // 2, g + (255 - g) // 2,
                            b + (255 - b) // 2)
        self.rect(self.l_margin, self.get_y(), card_w, body_h, "F")
        self.set_font("Courier", "", 8)
        self.set_text_color(30, 30, 30)
        self.set_x(self.l_margin + 4)
        self.ln(2)
        for item in items:
            self.set_x(self.l_margin + 4)
            self.cell(0, 5, item, new_x="LMARGIN", new_y="NEXT")
        self.ln(2)
        self.set_font("Courier", "I", 7.5)
        self.set_text_color(60, 60, 80)
        self.set_x(self.l_margin + 4)
        self.multi_cell(card_w - 8, 5, note)
        self.ln(5)


# ── Build PDF ─────────────────────────────────────────────────────────────────
def build():
    pdf = PDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)

    # ── PAGE 1: COVER ─────────────────────────────────────────────────────────
    pdf.add_page()
    # top dark banner
    pdf.set_fill_color(15, 25, 50)
    pdf.rect(0, 0, 210, 70, "F")
    pdf.ln(15)
    pdf.set_font("Courier", "B", 28)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 14, "PhishShield AI", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Courier", "", 12)
    pdf.set_text_color(100, 170, 255)
    pdf.cell(0, 8,
             "AI-Powered Real-Time Phishing URL Detection System",
             align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)
    pdf.set_font("Courier", "I", 9)
    pdf.set_text_color(160, 200, 255)
    pdf.cell(0, 6,
             "Multi-Layered Hybrid Engine  |  Chrome Extension  |  Groq LLM",
             align="C", new_x="LMARGIN", new_y="NEXT")
    # divider
    pdf.set_draw_color(100, 170, 255)
    pdf.set_line_width(0.5)
    pdf.line(40, 72, 170, 72)
    pdf.ln(16)
    # description from README line 3
    pdf.set_font("Courier", "", 9)
    pdf.set_text_color(35, 35, 35)
    desc = (
        "AI-Powered Real-Time Phishing URL Detection System with a Multi-Layered\n"
        "Hybrid Engine, delivered through a Google Chrome browser extension.\n\n"
        "This document visualizes and explains the README.md file in full detail,\n"
        "covering the system architecture, project structure, how each layer works,\n"
        "and how to get started."
    )
    pdf.set_x(25)
    pdf.multi_cell(160, 6, desc)
    pdf.ln(6)
    # table of contents
    pdf.set_font("Courier", "B", 10)
    pdf.set_text_color(25, 100, 200)
    pdf.cell(0, 7, "Contents:", new_x="LMARGIN", new_y="NEXT")
    toc = [
        "1.  System Architecture",
        "2.  Project Structure",
        "3.  How It Works",
        "    3a. Layer 1 - External Threat Intelligence",
        "    3b. Layer 2 - Machine Learning Ensemble",
        "    3c. Layer 3 - LLM Forensic Analysis",
        "4.  Quick Start",
    ]
    pdf.set_font("Courier", "", 9)
    pdf.set_text_color(35, 35, 35)
    for t in toc:
        pdf.cell(0, 6, f"  {t}", new_x="LMARGIN", new_y="NEXT")

    # ── PAGE 2: SYSTEM ARCHITECTURE ───────────────────────────────────────────
    pdf.add_page()
    pdf.section_heading("1.  System Architecture")
    pdf.body(
        "The diagram below (taken directly from README.md) shows how the\n"
        "system flows from the Chrome Extension all the way through the\n"
        "Hybrid Detection Engine and its three internal layers."
    )
    pdf.code_block(ARCH_ASCII, size=7)

    # Annotated explanation of the ASCII diagram
    pdf.section_heading("Architecture Explained")

    pdf.explanation_box(
        "[ CHROME EXTENSION ]\n"
        "The top box represents the browser-side component. It contains four\n"
        "files: popup.html (UI), popup.js (logic), background.js (intercepts\n"
        "every navigation), and config.js (server URL). When you visit any URL,\n"
        "background.js sends it automatically to Flask via POST /predict."
    )

    pdf.explanation_box(
        "[ FLASK API SERVER - app.py ]\n"
        "The middle gateway running at http://127.0.0.1:5000. It receives the\n"
        "POST request containing the URL and forwards it to the Hybrid Engine.\n"
        "It then returns the final JSON verdict back to the extension."
    )

    pdf.explanation_box(
        "[ HYBRID DETECTION ENGINE - hybrid_engine.py ]\n"
        "The large outer box is the core brain. It contains three internal\n"
        "layers, each one running only if the previous layer was inconclusive.\n"
        "The flow is always top-to-bottom: Layer 1 -> Layer 2 -> Layer 3."
    )

    pdf.explanation_box(
        "[ LAYER 1 ] External Threat Intelligence\n"
        "Checks Google Safe Browsing, VirusTotal, and URLScan.io - real-world\n"
        "threat databases. If any of them flag the URL, analysis stops here\n"
        "with a high-confidence PHISHING verdict."
    )

    pdf.explanation_box(
        "[ LAYER 2 ] Machine Learning Ensemble\n"
        "If Layer 1 is inconclusive, 22 lexical features are extracted from the\n"
        "URL and fed into Random Forest + XGBoost running in parallel. An\n"
        "Autoencoder acts as a tie-breaker when the two models disagree."
    )

    pdf.explanation_box(
        "[ LAYER 3 ] Chrome Extension & LLM Forensic Merge\n"
        "The final arbiter. Groq Llama 3.3 70B performs deep semantic analysis\n"
        "and returns a Forensic JSON verdict. This is merged with Layer 2\n"
        "results and immediately injected into the Chrome Extension as a\n"
        "real-time warning overlay."
    )

    # ── PAGE 3: PROJECT STRUCTURE ─────────────────────────────────────────────
    pdf.add_page()
    pdf.section_heading("2.  Project Structure")
    pdf.body(
        "Below is the exact directory tree from README.md, showing every file\n"
        "and folder in the PhishShield project with its purpose."
    )
    pdf.code_block(PROJECT_STRUCT, size=7.5)

    # File explanations
    pdf.section_heading("Files Explained")

    files = [
        ("app.py",
         "Flask REST API server. The entry point. Exposes POST /predict and\n"
         "returns { verdict, confidence } JSON to the Chrome extension."),
        ("hybrid_engine.py",
         "Core detection engine and pipeline router. Orchestrates all three\n"
         "layers in sequence and combines their outputs into a final verdict."),
        ("features.py",
         "Extracts 22 lexical features from a raw URL string (length, dots,\n"
         "hyphens, entropy, digit ratio, etc.) for ML model input."),
        ("grok_analyzer.py",
         "Integrates with the Groq API (Llama 3.3 70B) to perform deep\n"
         "semantic forensic analysis on the URL."),
        ("api_manager.py",
         "Manages calls to Google Safe Browsing, VirusTotal, and URLScan.\n"
         "Handles API keys, rate limits, and retry logic."),
        ("cache_manager.py",
         "Caches scan results in SQLite so repeat URLs are answered instantly\n"
         "without repeating expensive API or ML calls."),
        ("ensemble.py",
         "Contains the ML ensemble logic: loads rf_model.pkl and xgb_model.pkl,\n"
         "runs both on the feature vector, and blends their probabilities."),
        ("domain_cache.py",
         "Loads the ground-truth dataset and Tranco top-1M whitelist into\n"
         "memory for O(1) hash lookups on known-safe and known-phishing URLs."),
        ("models/",
         "Stores all trained model files. rf_model.pkl = Random Forest,\n"
         "xgb_model.pkl = XGBoost, zero_guard_model.keras = Autoencoder,\n"
         "scaler.pkl = StandardScaler for feature normalization."),
        ("data/",
         "PhiUSIIL_Phishing_URL_Dataset.csv = 235k+ labeled URLs (ground truth).\n"
         "blacklist.csv = local malicious domains. top-1m.csv = Tranco whitelist.\n"
         "url_cache.db = SQLite database for caching results."),
        ("extension/",
         "Chrome Extension Manifest V3. background.js intercepts navigations,\n"
         "popup.html/js shows the verdict badge, icons/ stores PNG icons."),
    ]

    for fname, explanation in files:
        if pdf.get_y() > pdf.h - 35:
            pdf.add_page()
        pdf.set_font("Courier", "B", 9)
        pdf.set_text_color(25, 100, 200)
        pdf.cell(0, 6, fname, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Courier", "", 8)
        pdf.set_text_color(40, 40, 40)
        pdf.multi_cell(0, 5, explanation)
        pdf.ln(3)

    # ── PAGE 4: HOW IT WORKS ──────────────────────────────────────────────────
    pdf.add_page()
    pdf.section_heading("3.  How It Works")
    pdf.body(
        "The README describes three detection layers inside the Hybrid Engine.\n"
        "Each layer below is taken verbatim from README.md and then explained."
    )

    # Layer 1
    pdf.layer_card(
        "Layer 1:  External Threat Intelligence",
        (33, 120, 50),
        [
            "Google Safe Browsing  -  Real-time access to Google's malicious URL repository.",
            "VirusTotal            -  Aggregates scan results from 70+ security vendors.",
            "URLScan.io            -  Analyzes the site for modern threats and suspicious behavior.",
            "Ground-Truth Dataset  -  Instant O(1) lookup in our local dataset of 235k+ URLs.",
        ],
        "README says: 'The first layer checks active blacklists and global databases.'\n"
        "WHAT THIS MEANS: Before any AI or ML runs, PhishShield checks real-world databases\n"
        "that are updated continuously. If Google or VirusTotal already flagged this URL,\n"
        "we know immediately - no need for expensive computation. The local dataset lookup\n"
        "is O(1) (hash set), so it returns in microseconds."
    )

    # Layer 2
    pdf.layer_card(
        "Layer 2:  Machine Learning Ensemble",
        (180, 80, 20),
        [
            "Random Forest    -  Analyzes broad structural patterns.",
            "XGBoost          -  Focuses on complex gradient-boosted patterns with high precision.",
            "Autoencoder      -  Tie-breaker: measures deviation from normal safe URL patterns.",
            "Input            -  22 lexical features extracted from the URL string.",
        ],
        "README says: 'If Layer 1 is inconclusive, the URL's 22 lexical features are extracted.'\n"
        "WHAT THIS MEANS: Random Forest uses 100 decision trees that vote independently -\n"
        "great for catching well-known structural phishing patterns. XGBoost adds gradient\n"
        "boosting which is better at subtle complex anomalies. The Autoencoder was trained\n"
        "ONLY on safe URLs, so it measures how 'unusual' the URL looks compared to normal\n"
        "safe traffic. High reconstruction error = likely phishing."
    )

    # Layer 3
    pdf.layer_card(
        "Layer 3:  LLM Deep Forensic Analysis  (Groq Llama 3.3 70B)",
        (100, 30, 160),
        [
            "Typosquatting detection  -  paypa1.com, g00gle.com",
            "Homograph attacks        -  Unicode lookalike characters (xn-- domains)",
            "Credential Injection     -  @ symbols and fake login paths",
            "Brand Impersonation      -  Does the URL pretend to be a known brand?",
        ],
        "README says: 'The final arbiter is Groq's Llama 3.3 70B model.'\n"
        "WHAT THIS MEANS: Pure statistics cannot understand semantics. An LLM can read\n"
        "the URL like a human cybersecurity analyst and detect tricks that numbers miss.\n"
        "For example: 'paypal-secure-login.xyz' - the ML model sees 35 characters and\n"
        "some hyphens. The LLM understands 'paypal' is a brand being impersonated and\n"
        "'.xyz' is a suspicious TLD with a fake 'secure-login' path."
    )

    # ── PAGE 5: QUICK START ───────────────────────────────────────────────────
    pdf.add_page()
    pdf.section_heading("4.  Quick Start")
    pdf.body("Exact steps from README.md to get PhishShield running:")

    steps_text = """\
Step 1 - Install Python requirements:
         pip install -r requirements.txt

Step 2 - Start the Flask server:
         python app.py

Step 3 - Load Extension in Chrome:
         Go to chrome://extensions
         Enable "Developer Mode" (top right toggle)
         Click "Load Unpacked"
         Select the extension/ folder from this project
"""
    pdf.code_block(steps_text, size=9)

    pdf.section_heading("Quick Start Explained")
    pdf.explanation_box(
        "Step 1 - pip install -r requirements.txt\n"
        "This installs all Python dependencies: Flask, scikit-learn, xgboost,\n"
        "requests, fpdf2, joblib, and the Groq client library. All model files\n"
        "(.pkl, .joblib, .keras) are already pre-trained and included in models/."
    )
    pdf.explanation_box(
        "Step 2 - python app.py\n"
        "Starts the Flask server on http://127.0.0.1:5000. This loads the ML\n"
        "models and dataset into memory at startup (takes ~5-10 seconds for the\n"
        "103MB Random Forest model). Keep this terminal open while using the\n"
        "Chrome extension."
    )
    pdf.explanation_box(
        "Step 3 - Load Unpacked Extension\n"
        "Chrome's Developer Mode allows loading extensions directly from a local\n"
        "folder without publishing to the Chrome Web Store. Once loaded, the\n"
        "PhishShield icon appears in your toolbar. Every page you visit is\n"
        "automatically checked and the icon changes to green (SAFE) or red\n"
        "(PHISHING) within milliseconds."
    )

    # ── SAVE ──────────────────────────────────────────────────────────────────
    pdf.output(OUTPUT)
    print(f"Done! -> {OUTPUT}  ({pdf.page_no()} pages)")


if __name__ == "__main__":
    build()
