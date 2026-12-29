import difflib
import re
from urllib.parse import urlparse

OFFICIAL_BRANDS = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "github": "github.com",
    "stripe": "stripe.com",
}

BAD_TLDS = {".xyz", ".top", ".click", ".tk", ".zip", ".cam", ".cfd"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd"}

# Format: "Tactic": (risk points, list of regex patterns)
TACTICS = {
    "Urgency": (12, [r"\burgent\b", r"\bimmediately\b", r"\bwithin 24 hours?\b", r"\baction required\b"]),
    "Fear": (15, [r"\bsuspended\b", r"\bpermanently closed\b", r"\bunauthorized\b", r"\blegal action\b"]),
    "Credential Trap": (20, [r"\bverify your account\b", r"\bconfirm your login\b", r"\breset your password\b"]),
    "Money / Secrecy": (20, [r"\bwire transfer\b", r"\bgift cards?\b", r"\boverdue payment\b", r"\bdo not call\b", r"\bconfidential\b"]),
}


def normalize(text: str) -> str:
    # Undo common visual swaps attackers use (e.g. "paypa1" -> "paypal", "rn" -> "m")
    for fake, real in [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s")]:
        text = text.lower().replace(fake, real)
    return text


def get_domain(email_addr: str) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", email_addr)
    return match.group(1).lower() if match else ""


def root_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def check_spoof(host: str) -> str | None:
    if not host:
        return None
    root = root_domain(host)
    norm_host = normalize(host)
    norm_label = normalize(root.split(".")[0])

    for brand, official in OFFICIAL_BRANDS.items():
        if root == official:
            continue
        if brand in norm_host:
            return f"'{host}' mimics '{brand}' (official: '{official}')."
        if difflib.SequenceMatcher(None, norm_label, brand).ratio() >= 0.8:
            return f"'{root}' is a typosquat of '{official}'."
    return None


def scan_email(body: str, subject: str = "", sender: str = "", reply_to: str = "") -> dict:
    score = 0
    findings = []
    matched = []
    text = f"{subject}\n{body}"

    def flag(rule: str, pts: int, detail: str):
        nonlocal score
        score += pts
        findings.append({"rule": rule, "points": pts, "detail": detail})

    # 1. Sender & Reply-To checks
    sender_dom = get_domain(sender)
    reply_dom = get_domain(reply_to)
    if sender_dom:
        spoof = check_spoof(sender_dom)
        if spoof:
            flag("Brand Spoof (Sender)", 32, spoof)
        if any(sender_dom.endswith(tld) for tld in BAD_TLDS):
            flag("Risky Sender TLD", 16, f"Sender uses abused TLD: {sender_dom}")
    if sender_dom and reply_dom and root_domain(sender_dom) != root_domain(reply_dom):
        flag("Reply-To Mismatch", 26, f"Replies redirect to '{reply_dom}' instead of '{sender_dom}'.")

    # 2. URL checks
    urls = list(dict.fromkeys(re.findall(r"https?://[^\s<>\"')\]]+", text, re.IGNORECASE)))
    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if "@" in parsed.netloc:
            flag("URL @ Trick", 25, f"Disguised host in {url}")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            flag("Raw IP Link", 28, f"Points directly to IP {host}")
        if host in SHORTENERS:
            flag("Shortened URL", 14, f"Hides destination: {url}")
        if any(host.endswith(tld) for tld in BAD_TLDS):
            flag("Risky Link TLD", 18, f"Link uses abused TLD: {host}")
        if parsed.scheme == "http":
            flag("Unencrypted HTTP", 10, f"Plain HTTP link: {url}")
        spoof = check_spoof(host)
        if spoof:
            flag("Brand Spoof (URL)", 30, spoof)

    # 3. Social-engineering cues
    for tactic, (pts, patterns) in TACTICS.items():
        hits = []
        for pat in patterns:
            for m in re.finditer(pat, text, re.IGNORECASE):
                word = m.group(0)
                if word.lower() not in [h.lower() for h in hits]:
                    hits.append(word)
                matched.append(word)
        if hits:
            flag(f"Tactic: {tactic}", pts, f"Matched: {', '.join(hits)}")

    score = min(100, score)
    if score >= 70:
        verdict = "CRITICAL THREAT"
    elif score >= 45:
        verdict = "LIKELY PHISHING"
    elif score >= 20:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {
        "score": score,
        "verdict": verdict,
        "findings": findings,
        "urls": urls,
        "matched": list(dict.fromkeys(matched)),
    }


if __name__ == "__main__":
    test = scan_email(
        sender="security@paypa1-alert.xyz",
        reply_to="desk@gmail.com",
        subject="URGENT: verify your account",
        body="Your account will be suspended within 24 hours. Login at http://paypa1.xyz/login",
    )
    print(f"Score: {test['score']}/100 | Verdict: {test['verdict']}")
    for f in test["findings"]:
        print(f"  +{f['points']} [{f['rule']}] {f['detail']}")