from urllib.parse import urlsplit, parse_qs
from datetime import datetime
from pathlib import Path
import ipaddress
import re

BASE = Path.home() / "chatgpt-security-lab" / "red-owl"
REPORT_DIR = BASE / "phishing" / "reports"

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd",
    "cutt.ly", "rb.gy", "shorturl.at"
}

# Small illustrative watchlist, not a complete brand database.
BRANDS = {
    "google": ["google.com"],
    "facebook": ["facebook.com", "fb.com"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com"],
    "microsoft": ["microsoft.com"],
    "safaricom": ["safaricom.co.ke"],
    "apple": ["apple.com"]
}

def is_legitimate_brand_domain(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)

def inspect_url(raw):
    findings = []
    score = 0

    raw = raw.strip()

    if not raw or len(raw) > 2048:
        return ["Invalid or excessively long URL"], 100, ""

    if any(ord(c) < 32 for c in raw):
        return ["URL contains control characters"], 100, ""

    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw

    try:
        parsed = urlsplit(raw)
        host = parsed.hostname

        if not host:
            return ["Missing or invalid hostname"], 100, ""

        original_host = host
        host = host.encode("idna").decode("ascii").lower()

        def flag(message, points):
            nonlocal score
            findings.append(message)
            score += points

        if parsed.username or parsed.password:
            flag("Embedded username or password in URL", 30)

        try:
            ipaddress.ip_address(host)
            flag("Website uses an IP address instead of a domain", 30)
        except ValueError:
            pass

        if any(label.startswith("xn--") for label in host.split(".")):
            flag("Internationalized/punycode domain detected", 25)

        if not original_host.isascii():
            flag("Non-ASCII characters in the original domain", 15)

        labels = host.split(".")

        if len(labels) >= 5:
            flag("Unusually deep subdomain structure", 15)

        if len(host) > 60:
            flag("Unusually long hostname", 10)

        if host in SHORTENERS:
            flag("URL shortening service hides the destination", 20)

        for brand, domains in BRANDS.items():
            if brand in host and not is_legitimate_brand_domain(host, domains):
                flag(f"Possible {brand} brand impersonation in hostname", 35)

        if parsed.scheme.lower() == "http":
            flag("Connection does not use HTTPS", 15)

        try:
            port = parsed.port
            if port and port not in (80, 443):
                flag(f"Unusual destination port: {port}", 15)
        except ValueError:
            flag("Invalid port specification", 20)

        if "@" in parsed.netloc:
            flag("At-sign in network address may disguise destination", 20)

        keywords = (
            "login", "verify", "secure", "account",
            "password", "wallet", "payment", "confirm"
        )

        lower_url = raw.lower()
        found = [word for word in keywords if word in lower_url]

        if found:
            flag("Authentication/payment-related wording: " + ", ".join(found), 10)

        query = parse_qs(parsed.query)
        redirect_keys = {"redirect", "redirect_url", "next", "continue", "return"}
        if redirect_keys.intersection(key.lower() for key in query):
            flag("URL contains a possible redirect parameter", 15)

        if re.search(r"\.(apk|exe|scr|bat|cmd|msi)(?:$|\?)", parsed.path, re.I):
            flag("Link appears to point to an executable download", 25)

        if len(raw) > 150:
            flag("Unusually long complete URL", 10)

        if not findings:
            findings.append("No obvious structural warning detected")

        return findings, min(score, 100), host

    except Exception:
        return ["Could not safely parse URL"], 100, ""

def main():
    print("\n🦉 RED OWL 2.0 — PHISHING INTELLIGENCE")
    print("Offline inspection. No websites are contacted.")
    print("Use sample URLs only; never enter private reset links.")
    print("Type q to quit.\n")

    while True:
        raw = input("Enter sample URL: ").strip()

        if raw.lower() == "q":
            break

        findings, score, host = inspect_url(raw)

        if score >= 50:
            verdict = "HIGH RISK — DO NOT TRUST WITHOUT VERIFICATION"
        elif score >= 20:
            verdict = "CAUTION — INVESTIGATE"
        else:
            verdict = "NO OBVIOUS STRUCTURAL WARNING"

        print("\n===== RED OWL ASSESSMENT =====")
        print("Domain:", host or "[invalid]")
        print("Heuristic score:", score, "/ 100")
        print("Verdict:", verdict)

        for item in findings:
            print("[!] ", item)

        print("\n===== REPAIR RECOMMENDATIONS =====")

        if score >= 20:
            print("- Do not enter credentials or payment information.")
            print("- Verify the sender using a separate trusted channel.")
            print("- Visit the genuine service using its known address.")
            print("- Report the suspicious message to the relevant provider.")
        else:
            print("- No obvious structural warning was found.")
            print("- Check the sender and business independently.")
            print("- A low score does not establish that a site is safe.")

        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        report = REPORT_DIR / "latest_report.txt"

        with report.open("w") as f:
            f.write("RED OWL 2.0 PHISHING REPORT\n")
            f.write(datetime.now().astimezone().isoformat() + "\n")
            f.write(f"Domain: {host}\n")
            f.write(f"Score: {score}/100\n")
            f.write(f"Verdict: {verdict}\n")
            for item in findings:
                f.write(f"- {item}\n")

        print("\nReport saved:", report)
        print("\n------------------------------\n")

if __name__ == "__main__":
    main()
