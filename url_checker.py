import re
import requests

def check_url(url):
    score = 0
    reasons = []

    # Normalize
    url = url.strip()

    # 0. Quick reachability check (optional, low-cost)
    try:
        resp = requests.head(url, timeout=5, allow_redirects=True)
        status_code = resp.status_code
    except Exception:
        status_code = None
        reasons.append("Could not fetch URL (network error or invalid URL)")

    # 1. Check if URL uses HTTP instead of HTTPS
    if url.lower().startswith("http://"):
        score += 1
        reasons.append("URL is not using HTTPS")

    # 2. Check for suspicious characters
    if "@" in url or re.search(r"//.+//", url):
        score += 1
        reasons.append("URL contains suspicious characters (like @ or extra //)")

    # 3. Check for IP address in URL (phishing sign)
    ip_pattern = r"(?:\d{1,3}\.){3}\d{1,3}"
    if re.search(ip_pattern, url):
        score += 1
        reasons.append("URL contains an IP address instead of a domain name")

    # 4. Check URL length
    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    # 5. Check for phishing-y words
    suspicious_words = ["login", "verify", "update", "secure", "free", "bonus", "confirm"]
    if any(word in url.lower() for word in suspicious_words):
        score += 1
        reasons.append("URL contains phishing-related words")

    # 6. If reachable, check redirect chain domain mismatch (simple)
    try:
        if status_code and status_code in range(200,400):
            final_url = resp.url
            # if final domain differs and original had suspicious words, add a flag
            if final_url and final_url != url and any(w in url.lower() for w in suspicious_words):
                score += 1
                reasons.append("URL redirects to a different final URL (check domain mismatch)")
    except Exception:
        pass

    # Final classification
    if score >= 3:
        return "UNSAFE", reasons
    else:
        if not reasons:
            reasons.append("No obvious suspicious patterns found")
        return "SAFE", reasons

if __name__ == "__main__":
    user_input = input("Enter URL to check (include http/https): ").strip()
    status, reason_list = check_url(user_input)
    print("\nResult:", status)
    print("Reasons:")
    for r in reason_list:
        print("-", r)
