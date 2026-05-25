# api_manager.py
# d:\PhishingShield\api_manager.py
# Smart API manager with rate limiting and fallback

import requests
import base64
import time
import os
from cache_manager import get_cache

# ═══════════════════════════════════════════════════════════════
# API CONFIGURATION
# ═══════════════════════════════════════════════════════════════

# Do NOT hardcode secrets in source. Load API keys from environment variables.
API_KEYS = {
    "virustotal": os.getenv("VIRUSTOTAL_API_KEY", "YOUR_VT_KEY_HERE"),
    "urlscan": os.getenv("URLSCAN_API_KEY", "YOUR_URLSCAN_KEY_HERE"),
    "google_sb": os.getenv("GOOGLE_SAFE_BROWSING_KEY", "YOUR_GOOGLE_KEY_HERE")
}

# Free tier limits (calls per day)
API_LIMITS = {
    "virustotal": 500,   # VT free tier
    "urlscan": 100,      # URLScan free tier
    "google_sb": 10000   # Google generous free tier
}

# Timeout settings
API_TIMEOUT = 3  # seconds

# ═══════════════════════════════════════════════════════════════
# API CALL FUNCTIONS WITH RATE LIMIT CHECKING
# ═══════════════════════════════════════════════════════════════

def call_virustotal(url: str) -> dict:
    """
    Call VirusTotal API with rate limit protection.
    """
    cache = get_cache()
    api_name = "virustotal"
    
    # Check API key
    if API_KEYS[api_name] == "YOUR_VT_KEY_HERE":
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "no_api_key"
        }
    
    # Check rate limit
    rate_check = cache.check_api_rate_limit(api_name, API_LIMITS[api_name])
    if not rate_check["allowed"]:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": rate_check["reason"],
            "reset_time": rate_check["reset_time"]
        }
    
    try:
        # Make API call
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": API_KEYS[api_name]},
            timeout=API_TIMEOUT
        )
        
        # Record the call
        cache.record_api_call(api_name)
        
        if response.status_code == 404:
            # URL not in VT database
            return {
                "available": True,
                "is_phishing": False,
                "confidence": 0.0,
                "reason": "not_in_database"
            }
        
        if response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            
            is_phishing = malicious >= 3
            confidence = min(malicious / 10, 1.0) if malicious > 0 else 0.0
            
            return {
                "available": True,
                "is_phishing": is_phishing,
                "confidence": confidence,
                "malicious": malicious,
                "suspicious": suspicious,
                "total_engines": sum(stats.values()),
                "source": "virustotal"
            }
        
        # Other error
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": f"http_{response.status_code}"
        }
    
    except requests.exceptions.Timeout:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "timeout"
        }
    
    except Exception as e:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "error",
            "error": str(e)
        }


def call_urlscan(url: str) -> dict:
    """
    Call URLScan.io API with rate limit protection.
    """
    cache = get_cache()
    api_name = "urlscan"
    
    # Check API key
    if API_KEYS[api_name] == "YOUR_URLSCAN_KEY_HERE":
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "no_api_key"
        }
    
    # Check rate limit
    rate_check = cache.check_api_rate_limit(api_name, API_LIMITS[api_name])
    if not rate_check["allowed"]:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": rate_check["reason"],
            "reset_time": rate_check["reset_time"]
        }
    
    try:
        response = requests.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f'page.url:"{url}"', "size": 1},
            headers={"API-Key": API_KEYS[api_name]},
            timeout=API_TIMEOUT
        )
        
        # Record the call
        cache.record_api_call(api_name)
        
        if response.status_code == 200:
            data = response.json()
            
            if data.get("total", 0) == 0:
                return {
                    "available": True,
                    "is_phishing": False,
                    "confidence": 0.0,
                    "reason": "not_in_database"
                }
            
            result = data["results"][0]
            verdicts = result.get("verdicts", {})
            overall = verdicts.get("overall", {})
            
            score = overall.get("score", 0)
            malicious = overall.get("malicious", False)
            
            return {
                "available": True,
                "is_phishing": malicious or score >= 60,
                "confidence": min(score / 100, 1.0),
                "score": score,
                "source": "urlscan"
            }
        
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": f"http_{response.status_code}"
        }
    
    except requests.exceptions.Timeout:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "timeout"
        }
    
    except Exception as e:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "error",
            "error": str(e)
        }


def call_google_safe_browsing(url: str) -> dict:
    """
    Call Google Safe Browsing API with rate limit protection.
    """
    cache = get_cache()
    api_name = "google_sb"
    
    # Check API key
    if API_KEYS[api_name] == "YOUR_GOOGLE_KEY_HERE":
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "no_api_key"
        }
    
    # Check rate limit
    rate_check = cache.check_api_rate_limit(api_name, API_LIMITS[api_name])
    if not rate_check["allowed"]:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": rate_check["reason"],
            "reset_time": rate_check["reset_time"]
        }
    
    try:
        response = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEYS[api_name]}",
            json={
                "client": {"clientId": "phishshield", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            },
            timeout=API_TIMEOUT
        )
        
        # Record the call
        cache.record_api_call(api_name)
        
        if response.status_code == 200:
            matches = response.json().get("matches", [])
            
            if matches:
                return {
                    "available": True,
                    "is_phishing": True,
                    "confidence": 0.95,
                    "threat_type": matches[0].get("threatType"),
                    "source": "google_safe_browsing"
                }
            
            return {
                "available": True,
                "is_phishing": False,
                "confidence": 0.0
            }
        
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": f"http_{response.status_code}"
        }
    
    except Exception as e:
        return {
            "available": False,
            "is_phishing": False,
            "confidence": 0.0,
            "reason": "error",
            "error": str(e)
        }


# ═══════════════════════════════════════════════════════════════
# COMBINED API CHECK WITH FALLBACK STRATEGY
# ═══════════════════════════════════════════════════════════════

def check_all_apis(url: str) -> dict:
    """
    Check all available APIs with smart fallback.
    
    Strategy:
    1. Try VirusTotal first (most comprehensive)
    2. If VT unavailable, try URLScan
    3. If both unavailable, try Google SB
    4. If all fail, return APIs unavailable
    
    Returns combined result.
    """
    results = {
        "vt": None,
        "urlscan": None,
        "google_sb": None
    }
    
    apis_flagged = []
    max_confidence = 0.0
    any_available = False
    
    # Try APIs in priority order
    # Priority 1: VirusTotal (70+ engines)
    vt_result = call_virustotal(url)
    results["vt"] = vt_result
    
    if vt_result.get("available"):
        any_available = True
        if vt_result.get("is_phishing"):
            apis_flagged.append("virustotal")
            max_confidence = max(max_confidence, vt_result.get("confidence", 0.0))
    
    # Priority 2: URLScan (if VT didn't flag or unavailable)
    if not apis_flagged or not vt_result.get("available"):
        us_result = call_urlscan(url)
        results["urlscan"] = us_result
        
        if us_result.get("available"):
            any_available = True
            if us_result.get("is_phishing"):
                apis_flagged.append("urlscan")
                max_confidence = max(max_confidence, us_result.get("confidence", 0.0))
    
    # Priority 3: Google Safe Browsing (if others didn't flag)
    if not apis_flagged:
        gsb_result = call_google_safe_browsing(url)
        results["google_sb"] = gsb_result
        
        if gsb_result.get("available"):
            any_available = True
            if gsb_result.get("is_phishing"):
                apis_flagged.append("google_safe_browsing")
                max_confidence = max(max_confidence, gsb_result.get("confidence", 0.0))
    
    # Build response
    if apis_flagged:
        return {
            "apis_available": True,
            "is_phishing": True,
            "confidence": max_confidence,
            "apis_flagged": apis_flagged,
            "details": results
        }
    
    if any_available:
        # APIs checked but didn't flag
        return {
            "apis_available": True,
            "is_phishing": False,
            "confidence": 0.0,
            "details": results
        }
    
    # All APIs failed or rate limited
    return {
        "apis_available": False,
        "is_phishing": False,
        "confidence": 0.0,
        "reason": "all_apis_unavailable",
        "details": results
    }


# Self-test
if __name__ == "__main__":
    print("Testing API Manager...\n")
    
    test_url = "https://www.google.com"
    
    print(f"Testing URL: {test_url}\n")
    
    print("1. VirusTotal:")
    vt = call_virustotal(test_url)
    print(f"   Available: {vt.get('available')}")
    print(f"   Reason: {vt.get('reason', 'N/A')}")
    
    print("\n2. URLScan:")
    us = call_urlscan(test_url)
    print(f"   Available: {us.get('available')}")
    print(f"   Reason: {us.get('reason', 'N/A')}")
    
    print("\n3. Combined check:")
    combined = check_all_apis(test_url)
    print(f"   APIs Available: {combined.get('apis_available')}")
    print(f"   Is Phishing: {combined.get('is_phishing')}")
    
    # Check statistics
    from cache_manager import get_cache
    cache = get_cache()
    stats = cache.get_statistics(1)
    print(f"\n4. Statistics:")
    print(f"   API calls today: {stats.get('totals', {}).get('api_calls', 0)}")
    
    print("\n✅ API Manager working")
