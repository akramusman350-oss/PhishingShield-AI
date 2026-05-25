# features.py
# d:\PhishingShield\features.py
# 50 features matching PhiUSIIL dataset - ALL lexical (no HTTP requests)

import re
import math
import urllib.parse
from collections import Counter


# ─────────────────────────────────────────────────────────────
# These are the EXACT feature names from PhiUSIIL dataset
# ORDER NEVER CHANGES - must match training data column order
# ─────────────────────────────────────────────────────────────
FEATURE_NAMES = [
    'URLLength',
    'DomainLength',
    'IsDomainIP',
    'URLSimilarityIndex',
    'CharContinuationRate',
    'TLDLegitimateProb',
    'URLCharProb',
    'TLDLength',
    'NoOfSubDomain',
    'HasObfuscation',
    'NoOfObfuscatedChar',
    'ObfuscationRatio',
    'NoOfLettersInURL',
    'LetterRatioInURL',
    'NoOfDegitsInURL',
    'DegitRatioInURL',
    'NoOfEqualsInURL',
    'NoOfQMarkInURL',
    'NoOfAmpersandInURL',
    'NoOfOtherSpecialCharsInURL',
    'SpacialCharRatioInURL',
    'IsHTTPS',
]

# Only 22 LEXICAL features - these work without visiting the URL
# The other 28 in PhiUSIIL need HTTP - we skip those
# Your models must be trained on these same 22

# TLD probability scores (higher = more legitimate)
TLD_PROB = {
    'com': 0.900, 'org': 0.800, 'edu': 0.950, 'gov': 0.990,
    'net': 0.750, 'co':  0.700, 'io':  0.650, 'uk':  0.800,
    'de': 0.800,  'fr':  0.800, 'au':  0.800, 'ca':  0.800,
    'jp': 0.800,  'br':  0.700, 'in':  0.700, 'ru':  0.500,
    'cn': 0.500,  'info':0.400, 'biz': 0.400, 'mobi':0.300,
    'top': 0.100, 'xyz': 0.100, 'bid': 0.050, 'click':0.050,
    'link':0.100, 'win': 0.050, 'gq':  0.020, 'ml':  0.020,
    'cf':  0.020, 'tk':  0.020, 'pw':  0.100, 'cc':  0.200,
    'su':  0.100, 'work':0.100, 'date':0.050, 'loan':0.050,
    'online':0.200, 'site':0.200, 'club':0.200, 'live':0.200,
}

# Character probability in legitimate URLs
LEGIT_CHARS = set(
    'abcdefghijklmnopqrstuvwxyz'
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    '0123456789'
    '-._~:/?#[]@!$&\'()*+,;=%'
)


def shannon_entropy(s):
    if not s:
        return 0.0
    counts  = Counter(s)
    total   = len(s)
    entropy = -sum(
        (c / total) * math.log2(c / total)
        for c in counts.values() if c > 0
    )
    return round(entropy, 6)


def extract_features(url: str) -> list:
    """
    Extract 22 lexical features from URL string only.
    No HTTP requests. No webpage downloading.
    Returns a plain LIST of 22 floats in fixed order.
    """
    if not url or not isinstance(url, str):
        return [0.0] * 22

    url = url.strip()

    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return [0.0] * 22

    url_lower = url.lower()
    netloc    = parsed.netloc.lower() if parsed.netloc else ''
    path      = parsed.path.lower()   if parsed.path   else ''
    query     = parsed.query.lower()  if parsed.query  else ''

    # ── Clean domain (remove port and credentials) ────────────
    domain_clean = netloc
    if '@' in domain_clean:
        domain_clean = domain_clean.split('@')[-1]
    if ':' in domain_clean:
        domain_clean = domain_clean.split(':')[0]

    # ── TLD and subdomain parsing ─────────────────────────────
    parts = domain_clean.split('.')
    if len(parts) >= 2:
        tld             = parts[-1]
        second_level    = parts[-2]
        subdomain_parts = parts[:-2]
    else:
        tld             = ''
        second_level    = domain_clean
        subdomain_parts = []

    # ══════════════════════════════════════════════════════════
    # FEATURE CALCULATIONS
    # ══════════════════════════════════════════════════════════

    # 0. URLLength
    url_length = len(url)

    # 1. DomainLength
    domain_length = len(domain_clean)

    # 2. IsDomainIP
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    is_domain_ip = 1 if re.match(ip_pattern, domain_clean) else 0

    # 3. URLSimilarityIndex
    # Ratio of alphanumeric chars to total — higher = more legitimate
    alnum_count = sum(c.isalnum() for c in url)
    url_similarity_index = round(
        (alnum_count / url_length * 100) if url_length > 0 else 0, 6
    )

    # 4. CharContinuationRate
    # Ratio of consecutive same-type character runs
    # High value = more natural looking URL
    if url_length > 1:
        continuations = sum(
            1 for i in range(1, len(url))
            if url[i].isalpha() == url[i-1].isalpha()
        )
        char_continuation_rate = round(
            continuations / (url_length - 1), 6
        )
    else:
        char_continuation_rate = 0.0

    # 5. TLDLegitimateProb
    tld_legitimate_prob = TLD_PROB.get(tld.lower(), 0.200)

    # 6. URLCharProb
    # Probability score based on character composition
    # Lower = more suspicious characters
    unusual_chars = sum(
        1 for c in url if c not in LEGIT_CHARS
    )
    url_char_prob = round(
        1.0 - (unusual_chars / url_length) if url_length > 0 else 1.0,
        6
    )
    # Normalize to match PhiUSIIL scale (0 to ~0.1)
    url_char_prob = round(url_char_prob * 0.1, 6)

    # 7. TLDLength
    tld_length = len(tld)

    # 8. NoOfSubDomain
    no_of_subdomain = len(subdomain_parts)

    # 9. HasObfuscation
    # Check for hex encoding, unicode escapes, double encoding
    has_obfuscation = 0
    obfuscated_chars = 0

    # Hex encoded chars like %2F %3A
    hex_matches = re.findall(r'%[0-9a-fA-F]{2}', url)
    if hex_matches:
        has_obfuscation  = 1
        obfuscated_chars = len(hex_matches)

    # Unicode escape sequences
    if re.search(r'\\u[0-9a-fA-F]{4}', url):
        has_obfuscation   = 1
        obfuscated_chars += len(re.findall(r'\\u[0-9a-fA-F]{4}', url))

    # Non-ASCII characters (homograph attacks)
    non_ascii = [c for c in url if ord(c) > 127]
    if non_ascii:
        has_obfuscation   = 1
        obfuscated_chars += len(non_ascii)

    # 10. NoOfObfuscatedChar
    no_of_obfuscated_char = obfuscated_chars

    # 11. ObfuscationRatio
    obfuscation_ratio = round(
        obfuscated_chars / url_length if url_length > 0 else 0.0,
        6
    )

    # 12. NoOfLettersInURL
    no_of_letters = sum(c.isalpha() for c in url)

    # 13. LetterRatioInURL
    letter_ratio = round(
        no_of_letters / url_length if url_length > 0 else 0.0,
        6
    )

    # 14. NoOfDegitsInURL (PhiUSIIL uses this spelling)
    no_of_digits = sum(c.isdigit() for c in url)

    # 15. DegitRatioInURL
    digit_ratio = round(
        no_of_digits / url_length if url_length > 0 else 0.0,
        6
    )

    # 16. NoOfEqualsInURL
    no_of_equals = url.count('=')

    # 17. NoOfQMarkInURL
    no_of_qmark = url.count('?')

    # 18. NoOfAmpersandInURL
    no_of_ampersand = url.count('&')

    # 19. NoOfOtherSpecialCharsInURL
    # Special chars that are NOT normal URL structure chars
    counted_specials = set('=?&/:.-_#@%')
    other_specials   = sum(
        1 for c in url
        if not c.isalnum() and c not in counted_specials
    )
    no_of_other_special = other_specials

    # 20. SpacialCharRatioInURL (PhiUSIIL spelling)
    spacial_char_ratio = round(
        no_of_other_special / url_length if url_length > 0 else 0.0,
        6
    )

    # 21. IsHTTPS
    is_https = 1 if parsed.scheme == 'https' else 0

    # ══════════════════════════════════════════════════════════
    # BUILD FINAL FEATURE LIST — ORDER MUST MATCH FEATURE_NAMES
    # ══════════════════════════════════════════════════════════
    features = [
        float(url_length),              # 0  URLLength
        float(domain_length),           # 1  DomainLength
        float(is_domain_ip),            # 2  IsDomainIP
        float(url_similarity_index),    # 3  URLSimilarityIndex
        float(char_continuation_rate),  # 4  CharContinuationRate
        float(tld_legitimate_prob),     # 5  TLDLegitimateProb
        float(url_char_prob),           # 6  URLCharProb
        float(tld_length),              # 7  TLDLength
        float(no_of_subdomain),         # 8  NoOfSubDomain
        float(has_obfuscation),         # 9  HasObfuscation
        float(no_of_obfuscated_char),   # 10 NoOfObfuscatedChar
        float(obfuscation_ratio),       # 11 ObfuscationRatio
        float(no_of_letters),           # 12 NoOfLettersInURL
        float(letter_ratio),            # 13 LetterRatioInURL
        float(no_of_digits),            # 14 NoOfDegitsInURL
        float(digit_ratio),             # 15 DegitRatioInURL
        float(no_of_equals),            # 16 NoOfEqualsInURL
        float(no_of_qmark),             # 17 NoOfQMarkInURL
        float(no_of_ampersand),         # 18 NoOfAmpersandInURL
        float(no_of_other_special),     # 19 NoOfOtherSpecialCharsInURL
        float(spacial_char_ratio),      # 20 SpacialCharRatioInURL
        float(is_https),                # 21 IsHTTPS
    ]

    # Fix any NaN or Inf
    features = [
        0.0 if (math.isnan(f) or math.isinf(f)) else f
        for f in features
    ]

    assert len(features) == 22, f"Got {len(features)} features, need 22"
    return features


# ── Self test ─────────────────────────────────────────────────
if __name__ == "__main__":
    tests = [
        "https://www.google.com",
        "http://paypal.com.secure-login.xyz/verify",
        "http://google.com@evil.ru/steal",
        "http://192.168.1.1/bank/login",
    ]

    print(f"\n{'URL':<55} Count  Type     OK?")
    print("-" * 75)
    for url in tests:
        f    = extract_features(url)
        kind = type(f).__name__
        ok   = "YES" if isinstance(f, list) and len(f) == 22 else "NO"
        us   = url[:52] + "..." if len(url) > 55 else url
        print(f"{us:<55} {len(f)}     {kind:<8} {ok}")

    print(f"\nSample values for google.com:")
    f = extract_features("https://www.google.com")
    for i, (name, val) in enumerate(zip(FEATURE_NAMES, f)):
        print(f"  {i:2d}. {name:<30} = {val}")
