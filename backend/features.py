"""Real feature extraction from raw email / SMS (replaces the synthetic columns)."""
import re, time, json, email, email.policy
from datetime import datetime, timezone
from urllib.parse import urlparse
from functools import lru_cache

import httpx

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
URGENT = ["urgent", "immediately", "asap", "now", "suspended", "verify", "locked", "expire",
          "expires", "final notice", "within 24", "act now", "confirm your", "unusual activity",
          "limited time", "action required", "pay fee", "returned", "held", "redelivery", "security alert", "last warning"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}
RISKY_TLDS = {"top", "xyz", "click", "live", "icu", "buzz", "cfd", "sbs", "tk", "ml", "ga", "cf", "gq", "rest", "zip", "mov"}
BRANDS = ["paypal", "amazon", "google", "microsoft", "apple", "netflix", "chase", "hdfc", "sbi", "icici",
          "paytm", "fedex", "dhl", "usps", "venmo", "instagram", "facebook", "linkedin", "bankofamerica",
          "wellsfargo", "coinbase", "binance", "irs", "dropbox"]
# well-known registrable domains whose age we do not need to look up
TRUSTED = {"google.com", "gmail.com", "microsoft.com", "outlook.com", "apple.com", "amazon.com",
           "github.com", "linkedin.com", "paypal.com", "facebook.com", "instagram.com", "netflix.com",
           "nmims.edu", "nmims.in", "youtube.com", "dropbox.com", "zoom.us", "slack.com", "chase.com"}
_TWO_PART = {"co.uk", "co.in", "com.au", "co.jp", "org.uk", "ac.in", "edu.in", "com.br", "co.nz", "gov.in"}


def reg_domain(host: str) -> str:
    host = (host or "").lower().strip(".").split(":")[0]
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    return ".".join(parts[-3:]) if ".".join(parts[-2:]) in _TWO_PART else ".".join(parts[-2:])


@lru_cache(maxsize=2048)
def domain_age_days(domain: str):
    """Domain age via RDAP (free, no key). Returns None if unknown/unreachable."""
    if not domain or domain in TRUSTED:
        return 4000 if domain in TRUSTED else None
    try:
        r = httpx.get(f"https://rdap.org/domain/{domain}", timeout=4.0, follow_redirects=True)
        if r.status_code != 200:
            return None
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "registration":
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return max(0, (datetime.now(timezone.utc) - dt).days)
    except Exception:
        return None
    return None


def lookalike_brand(domain: str):
    """Brand name embedded in a domain that is not that brand's real domain (paypal-verify.top)."""
    d = domain.lower().replace("0", "o").replace("1", "l").replace("rn", "m")
    for b in BRANDS:
        if b in d and not (reg_domain(d).split(".")[0] == b and reg_domain(d) in TRUSTED):
            if reg_domain(domain) not in TRUSTED:
                return b
    return None


def parse_raw_email(raw: str) -> dict:
    """Parse an RFC822 message into subject/from/body/auth fields."""
    m = email.message_from_string(raw, policy=email.policy.default)
    body_part = m.get_body(preferencelist=("plain", "html"))
    body = body_part.get_content() if body_part else ""
    if body_part and body_part.get_content_type() == "text/html":
        body = re.sub(r"<[^>]+>", " ", body)
    return {
        "subject": str(m.get("Subject", "")), "from": str(m.get("From", "")),
        "reply_to": str(m.get("Reply-To", "")), "auth": str(m.get("Authentication-Results", "")),
        "body": body,
    }


def _addr_domain(s: str) -> str:
    m = re.search(r"@([A-Za-z0-9.\-]+)", s or "")
    return m.group(1).lower() if m else ""


def extract(msg: dict, lookup_age=True) -> dict:
    """msg: {channel, subject, body, sender, reply_to, auth, urls(optional), html_links(optional)}"""
    text = f"{msg.get('subject','')} {msg.get('body','')}"
    urls = list(dict.fromkeys(URL_RE.findall(text) + list(msg.get("urls") or [])))
    link_domains = [reg_domain(urlparse(u).hostname or "") for u in urls]
    link_domains = [d for d in dict.fromkeys(link_domains) if d]
    sender = msg.get("sender", "")
    sdom = reg_domain(_addr_domain(sender)) if "@" in sender else reg_domain(sender)
    low = text.lower()
    urgency = sum(1 for w in URGENT if w in low)
    auth = (msg.get("auth") or "").lower()
    spf = "pass" if "spf=pass" in auth else ("fail" if re.search(r"spf=(fail|softfail)", auth) else "unknown")
    dkim = "pass" if "dkim=pass" in auth else ("fail" if "dkim=fail" in auth else "unknown")
    brand = lookalike_brand(sdom) if sdom else None
    link_brand = next((lookalike_brand(d) for d in link_domains if lookalike_brand(d)), None)
    age = domain_age_days(sdom) if (lookup_age and sdom) else None
    link_ages = [domain_age_days(d) for d in link_domains[:3]] if lookup_age else []
    link_ages = [a for a in link_ages if a is not None]
    reply_dom = reg_domain(_addr_domain(msg.get("reply_to", ""))) if msg.get("reply_to") else ""
    display_mismatch = False
    mm = re.match(r'\s*"?([^"<]+?)"?\s*<', sender)
    if mm:
        dn = mm.group(1).lower()
        display_mismatch = any(b in dn for b in BRANDS) and not any(b in sdom for b in BRANDS if b in dn)
    return {
        "channel": msg.get("channel", "email"), "sender_domain": sdom, "link_domains": link_domains,
        "link_count": len(urls), "word_count": len(text.split()), "urgency_hits": urgency,
        "caps_ratio": round(sum(c.isupper() for c in text) / max(1, sum(c.isalpha() for c in text)), 3),
        "sender_domain_age_days": age, "min_link_domain_age_days": min(link_ages) if link_ages else None,
        "spf": spf, "dkim": dkim, "shortener": any(d in SHORTENERS for d in link_domains),
        "risky_tld": any(d.rsplit(".", 1)[-1] in RISKY_TLDS for d in link_domains + ([sdom] if sdom else [])),
        "ip_url": any(re.match(r"\d+\.\d+\.\d+\.\d+", urlparse(u).hostname or "") for u in urls),
        "brand_lookalike": brand or link_brand, "display_name_mismatch": display_mismatch,
        "reply_to_mismatch": bool(reply_dom and sdom and reply_dom != sdom),
        "asks_credentials": bool(re.search(r"(password|otp|pin|cvv|ssn|card number|login|sign in|verify your)", low)),
        "money_lure": bool(re.search(r"(won|prize|lottery|refund|reward|gift card|bitcoin|crypto|invoice)", low)),
    }
