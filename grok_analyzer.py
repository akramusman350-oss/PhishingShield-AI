# grok_analyzer.py
# d:\PhishingShield\grok_analyzer.py
# Complete Grok LLM analyzer with retry logic

import json
import requests
import time
import os
import re

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION 
# ═══════════════════════════════════════════════════════════════

# Do NOT store API keys in source. Load from environment at runtime.
# Set the environment variable GROK_API_KEY on the host or in your CI/CD secrets.
GROK_API_KEY = os.getenv("GROK_API_KEY")
GROK_MODEL = "llama-3.3-70b-versatile"
GROK_TIMEOUT = 20  # seconds

# Global rate limit state
_last_call_time = 0
MIN_CALL_INTERVAL = 3.0  # seconds between calls (Free tier safety)

SYSTEM_PROMPT = """
You are a cybersecurity expert specialising in phishing URL detection. 
Your only job is to analyse a URL and decide if it is safe or a phishing 
threat. You must respond ONLY with valid JSON. No explanations outside 
the JSON. No markdown. No extra text. Just the JSON object.

You check every URL the same way, in this exact order:

STEP 1 - DOMAIN CHECKS
- Is the domain a real recognisable name or random characters?
- Is the domain an IP address like 192.168.1.1? (always suspicious)
- How many subdomain levels are there? More than 2 before the main 
  domain is suspicious.
- Is the TLD legitimate (.com .org .net .ai .uk .edu .gov) or 
  suspicious (.xyz .tk .top .bid .cf .ml .ga .gq .pw)?
- Is the domain newly registered or well established?
- Does it impersonate a known brand? e.g. paypa1.com, g00gle.com, 
  apple.com.evil.xyz

STEP 2 - URL STRUCTURE CHECKS
- Does the URL contain an @ symbol? (always phishing)
- Does it use HTTPS or just HTTP?
- Is the URL very long (over 100 characters)?
- Does it contain action keywords? (verify, verify-account, login, 
  signin, security-update, account-review, update-password)
- Is the path very deep or complex to hide the domain name?
- Are there excessive hyphens? e.g. secure-login-verify-account.com

STEP 3 - BRAND & TRUST CHECKS
- Does the link go to the official domain of the brand it mentions?
  (e.g. microsoft.com/verify is OK, microsoft-verify.com is PHISHING)
- Is it using a free hosting or platform? (e.g. weeblysite.com, 
  000webhostapp.com, storage.googleapis.com)

STEP 4 - HOMOGRAPH & UNICODE CHECKS
- Does it use Cyrillic or look-alike characters?
- Does it use leetspeak? (e.g. p0ypal instead of paypal)

JSON SCHEMA:
{
  "is_threat": true or false,
  "confidence": 0.0 to 1.0,
  "verdict": "SAFE" or "PHISHING" or "SUSPICIOUS",
  "threat_type": "type of threat found",
  "reasons": ["reason 1", "reason 2"],
  "top_signals": ["signal 1", "signal 2", "signal 3"],
  "domain_trust": "high" or "medium" or "low" or "very_low",
  "recommendation": "one short sentence for the user"
}

threat_type options:
none, typosquatting, homograph_attack, credential_injection, 
ip_address_domain, suspicious_tld, subdomain_impersonation, 
url_shortener, high_entropy_domain, excessive_hyphens, 
keyword_stuffing, free_hosting, fake_long_path, unicode_obfuscation, 
unknown_threat

Analyze every URL based on the forensic evidence provided. Do not use hardcoded confidence values.
"""


# ═══════════════════════════════════════════════════════════════
# GROK API CALLS (two strategies)
# ═══════════════════════════════════════════════════════════════

def _call_chat_completions(user_prompt: str, headers: dict) -> requests.Response:
    """Try OpenAI-compatible chat/completions endpoint."""
    payload = {
        "model": GROK_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0,
    }
    return requests.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers=headers,
        json=payload,
        timeout=GROK_TIMEOUT
    )


def _call_responses(user_prompt: str, headers: dict) -> requests.Response:
    """Try direct groq responses endpoint."""
    payload = {
        "model": GROK_MODEL,
        "input": user_prompt,
        "system_prompt": SYSTEM_PROMPT,
    }
    return requests.post(
        "https://api.groq.com/v1/responses",
        headers=headers,
        json=payload,
        timeout=GROK_TIMEOUT
    )


def _extract_content(response: requests.Response) -> str:
    """Extract string content from various Groq response formats."""
    data = response.json()

    # Chat completions format
    if "choices" in data:
        return data["choices"][0]["message"]["content"]

    # Responses format
    if "data" in data and "response" in data["data"]:
        return data["data"]["response"]

    # Last resort
    if "text" in data:
        return data["text"].strip()

    raise ValueError(f"Cannot extract content from response: {list(data.keys())}")


def analyze_url_with_grok(url: str, context: dict = None) -> dict:
    """
    Send a URL to Grok for intelligent cybersecurity analysis.
    Tries chat/completions first, falls back to /responses endpoint.
    Includes retry logic for Error 429.
    """
    global _last_call_time

    # Rate limiting (internal throttle)
    now = time.time()
    elapsed = now - _last_call_time
    if elapsed < MIN_CALL_INTERVAL:
        time.sleep(MIN_CALL_INTERVAL - elapsed)
    _last_call_time = time.time()

    user_prompt = f"Analyze this URL and return the exact JSON object as specified in your instructions:\nURL: {url}"

    headers = {
        "Authorization": f"Bearer {GROK_API_KEY}",
        "Content-Type": "application/json",
    }

    max_retries = 3
    retry_delay = 5 # seconds
    response = None

    for attempt in range(max_retries):
        try:
            # Strategy 1: Try chat/completions
            response = _call_chat_completions(user_prompt, headers)

            # If 429 Rate Limited, wait and retry
            if response.status_code == 429:
                print(f"  [!] Rate limited (429). Retrying in {retry_delay}s (Attempt {attempt+1}/{max_retries})...")
                time.sleep(retry_delay)
                continue

            # If chat endpoint fails (not 429), try responses endpoint
            if response.status_code != 200:
                response = _call_responses(user_prompt, headers)
            
            # If still failing but it's 429, retry
            if response.status_code == 429:
                print(f"  [!] Rate limited (429). Retrying in {retry_delay}s (Attempt {attempt+1}/{max_retries})...")
                time.sleep(retry_delay)
                continue

            if response.status_code != 200:
                return {
                    "available": False,
                    "error": f"API returned {response.status_code}: {response.text[:300]}",
                }
            
            # Success! Break out of retry loop
            break
        except Exception as e:
            if attempt < max_retries - 1:
                time.sleep(retry_delay)
                continue
            return {"available": False, "error": str(e)}
    else:
        # All retries failed
        return {"available": False, "error": "Max retries exceeded after 3 attempts"}

    # Process response
    try:
        content = _extract_content(response)

        # Parse the JSON response
        if content.startswith("```"):
            parts = content.split("```")
            content = parts[1] if len(parts) >= 2 else content
            if content.startswith("json"):
                content = content[4:]
            content = content.strip()

        # Extract only the JSON part
        json_start = content.find('{')
        json_end = content.rfind('}')
        if json_start != -1 and json_end != -1:
            content = content[json_start:json_end + 1]

        result = json.loads(content)
        result["available"] = True
        return result

    except json.JSONDecodeError as e:
        return {
            "available": False,
            "error": f"JSON parse error: {e}",
            "raw_response": content[:500] if 'content' in locals() else "",
        }
    except Exception as e:
        return {
            "available": False,
            "error": str(e),
        }

def get_grok_phishing_probability(url: str, context: dict = None) -> float:
    """Helper for legacy ensemble compatibility."""
    res = analyze_url_with_grok(url, context)
    if res.get("available"):
        is_threat = res.get("is_threat", False)
        confidence = float(res.get("confidence", 0.5))
        return confidence if is_threat else (1.0 - confidence)
    return 0.5

# ═══════════════════════════════════════════════════════════════
# SELF TEST
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("-" * 60)
    print("GROK ANALYZER - SELF TEST")
    print("-" * 60)

    test_urls = [
        "https://www.google.com",
        "http://paypal.com.secure-verify-account.xyz/login",
    ]

    for url in test_urls:
        print(f"\nAnalyzing: {url}...")
        res = analyze_url_with_grok(url)
        if res.get("available"):
            print(f"  Verdict:    {res.get('verdict')}")
            print(f"  Confidence: {res.get('confidence'):.2%}")
            print(f"  Reasons:    {res.get('reasons')}")
        else:
            print(f"  ERROR: {res.get('error')}")
