import re
from urllib.parse import urlparse

# List of common phishing keywords
PHISHING_KEYWORDS = [
    "verify", "account", "password", "urgent", "click here",
    "login", "update", "confirm", "security alert"
]

def extract_urls(text):
    """Extract all URLs from the given text."""
    url_pattern = r'https?://[^\s]+'
    return re.findall(url_pattern, text)

def check_suspicious_keywords(text):
    """Check if text contains phishing keywords."""
    text_lower = text.lower()
    for keyword in PHISHING_KEYWORDS:
        if keyword in text_lower:
            return True
    return False

def check_ip_in_url(url):
    """Check if URL contains IP address instead of domain."""
    domain = urlparse(url).netloc
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    return re.search(ip_pattern, domain) is not None

def check_email_phishing(email_content, sender_email=None):
    """Analyze email content and return phishing likelihood."""
    urls = extract_urls(email_content)
    suspicious = False
    reasons = []

    # Check keywords
    if check_suspicious_keywords(email_content):
        suspicious = True
        reasons.append("Contains suspicious keywords.")

    # Check URLs
    for url in urls:
        if check_ip_in_url(url):
            suspicious = True
            reasons.append(f"URL uses IP address instead of domain: {url}")
        if sender_email:
            # Compare sender domain with URL domain
            sender_domain = sender_email.split("@")[-1]
            url_domain = urlparse(url).netloc
            if sender_domain not in url_domain:
                suspicious = True
                reasons.append(f"URL domain '{url_domain}' mismatches sender domain '{sender_domain}'.")

    if suspicious:
        return True, reasons
    return False, ["No obvious phishing indicators found."]

# ------------------- Main -------------------
if __name__ == "__main__":
    print("=== Phishing Email Detector ===\n")
    sender = input("Enter sender email (optional): ").strip()
    content = input("Enter email content or link:\n").strip()

    is_phishing, report = check_email_phishing(content, sender)
    print("\n--- Report ---")
    if is_phishing:
        print("⚠️ Potential Phishing Detected!")
    else:
        print("✅ Email seems safe.")
    print("\nDetails:")
    for r in report:
        print("- " + r)
