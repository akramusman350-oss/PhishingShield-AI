# PhishShield AI Detection Pipeline

The following diagram and breakdown illustrate the comprehensive, step-by-step forensic analysis performed on every URL.

```mermaid
flowchart TD
    %% Define Styles
    classDef entry fill:#f5f5f5,stroke:#9e9e9e,stroke-width:2px;
    classDef server fill:#e3f2fd,stroke:#2196f3,stroke-width:2px;
    classDef layer1 fill:#e8f5e9,stroke:#4caf50,stroke-width:2px;
    classDef layer2 fill:#fff3e0,stroke:#ff9800,stroke-width:2px;
    classDef layer3 fill:#fce4ec,stroke:#e91e63,stroke-width:2px;
    classDef layer4 fill:#ede7f6,stroke:#9c27b0,stroke-width:2px;
    classDef final fill:#eceff1,stroke:#607d8b,stroke-width:4px;

    %% Nodes
    User(["1. User Enters URL\nChrome Extension intercepts navigation"]):::entry
    Flask["2. Flask Server\nReceives POST /predict request"]:::server
    Engine{"3. Hybrid Engine\nPipeline Router Initializes"}:::server
    
    Trusted["4. Deterministic Checks\nQuery 235k+ Dataset & Trusted Whitelist"]:::layer1
    
    Heuristics["5. Heuristic Analysis\nCheck 15+ rules (IP domains, @ symbols, Typosquatting)"]:::layer2
    Extract["6. Feature Extraction\nAnalyze string for 22 Lexical Features"]:::layer3
    
    subgraph Layer3 ["Layer 3: Machine Learning Ensemble"]
        RF["7a. Random Forest\nAnalyzes broad structural patterns"]:::layer3
        XGB["7b. XGBoost\nDetects complex, gradient-boosted anomalies"]:::layer3
    end
    
    Grok["8. Deep Forensic AI (Groq)\nLlama 3.3 performs 5-step semantic breakdown"]:::layer4
    
    Combine(("9. Voting & Combination\nBlend ML probabilities and AI verdicts")):::final
    
    Verdict{"10. Final Verdict\nIs Confidence >= 50%?"}:::final
    Safe["SAFE\nGreen Badge"]:::layer1
    Phishing["PHISHING\nRed Warning Overlay"]:::layer3

    %% Connections
    User --> Flask
    Flask --> Engine
    
    Engine --> Trusted
    
    %% Fast Path Exit
    Trusted -->|Dataset Match 5 ms| Combine
    
    %% Deep Analysis Path
    Trusted -->|Unknown URL| Heuristics
    Heuristics -->|Suspicious Score Calculated| Extract
    Extract -->|Features Array Built| RF
    Extract -->|Features Array Built| XGB
    
    RF -->|RF Probability| Grok
    XGB -->|XGB Probability| Grok
    
    Grok -->|Forensic JSON Object| Combine
    Combine --> Verdict
    
    Verdict -->|Yes| Phishing
    Verdict -->|No| Safe
```

### Detailed Pipeline Breakdown

1. **User Enters URL:** The Chrome Extension's `background.js` detects a tab update and captures the new URL.
2. **Flask Server:** The URL is sent securely via a POST request to `app.py` running locally on port 5000.
3. **Hybrid Engine:** `hybrid_engine.py` takes control, routing the URL through the tiered security layers to ensure maximum speed and accuracy.
4. **Deterministic Checks:** The URL is checked against the loaded `PhiUSIIL` ground-truth dataset (235,000+ known URLs) and a whitelist of highly trusted domains (like google.com). If a match is found, processing stops and a 100% confidence verdict is returned.
5. **Heuristic Analysis:** For unknown URLs, the engine applies 15+ hardcoded security rules. It looks for obvious red flags like IP addresses masquerading as domains, credential injection attempts (the `@` symbol), and excessive subdomains.
6. **Feature Extraction:** `features.py` mathematically dissects the URL, translating its characteristics (length, character ratios, special symbols) into an array of 22 specific numerical features.
7. **Machine Learning Ensemble:** The 22 features are fed into two pre-trained models running in parallel:
   * **Random Forest:** Uses 100 decision trees to classify the URL structure.
   * **XGBoost:** Uses gradient boosting to catch subtle, complex anomalies the Random Forest might miss.
8. **Deep Forensic AI (Groq):** The URL, along with its heuristic score and ML probabilities, is sent to the **Groq Llama 3.3 70B** model. Guided by a strict cybersecurity prompt, the AI acts as the final arbiter, checking for semantic tricks like homograph attacks (Unicode spoofing) and brand impersonation.
9. **Voting & Combination:** The system aggregates the outputs. If the AI is unavailable due to rate limits, it relies on a weighted blend of the ML models and Heuristics. If the AI is active, its forensic JSON verdict takes precedence.
10. **Final Verdict:** A final probability between 0.0 and 1.0 is calculated. Anything >= 0.50 triggers a **PHISHING** alert (showing a red full-screen overlay), while lower scores return **SAFE**.
