"""Triage, Investigation and Response agents."""
import os, random, json
from collections import deque, defaultdict

import httpx
from . import store

# ---------------- Triage: weighted signals; weights are tuned by hill climbing on user feedback -------------
DEFAULT_WEIGHTS = {
    "young_sender_domain": 2.0, "young_link_domain": 2.0, "spf_dkim_fail": 1.6, "brand_lookalike": 2.4,
    "display_name_mismatch": 1.8, "reply_to_mismatch": 1.0, "risky_tld": 1.4, "ip_url": 2.0, "shortener": 1.0,
    "urgency": 1.2, "asks_credentials": 1.3, "money_lure": 1.0, "links_present": 0.4, "caps": 0.5, "sms_link": 1.0,
    "auth_pass_bonus": -1.5, "old_domain_bonus": -1.2, "trusted_sender": -1.0,
}
BIAS = -2.2
THRESH = {"high_risk": 0.75, "suspicious": 0.45}


def get_weights():
    w = dict(DEFAULT_WEIGHTS)
    w.update(store.kv_get("weights", {}) or {})
    return w


def is_trusted(f: dict) -> bool:
    """A sender you've marked safe twice (never phishing). Only counts when the mail also passes
    SPF+DKIM and shows no spoofing signs, so a faked address can't borrow the trust."""
    return bool(f["channel"] == "email" and f["sender_domain"] and f["sender_domain"] in store.trusted_domains()
                and f["spf"] == "pass" and f["dkim"] == "pass"
                and not (f["brand_lookalike"] or f["display_name_mismatch"] or f["reply_to_mismatch"] or f["ip_url"]))


def signals(f: dict) -> dict:
    a, la = f["sender_domain_age_days"], f["min_link_domain_age_days"]
    s = {
        "young_sender_domain": 1.0 if a is not None and a < 30 else (0.5 if a is not None and a < 180 else 0.0),
        "young_link_domain": 1.0 if la is not None and la < 30 else (0.5 if la is not None and la < 180 else 0.0),
        "spf_dkim_fail": 1.0 if "fail" in (f["spf"], f["dkim"]) else 0.0,
        "brand_lookalike": 1.0 if f["brand_lookalike"] else 0.0,
        "display_name_mismatch": 1.0 if f["display_name_mismatch"] else 0.0,
        "reply_to_mismatch": 1.0 if f["reply_to_mismatch"] else 0.0,
        "risky_tld": 1.0 if f["risky_tld"] else 0.0,
        "ip_url": 1.0 if f["ip_url"] else 0.0,
        "shortener": 1.0 if f["shortener"] else 0.0,
        "urgency": min(1.0, f["urgency_hits"] / 3),
        "asks_credentials": 1.0 if f["asks_credentials"] else 0.0,
        "money_lure": 1.0 if f["money_lure"] else 0.0,
        "links_present": 1.0 if f["link_count"] else 0.0,
        "caps": 1.0 if f["caps_ratio"] > 0.35 else 0.0,
        "sms_link": 1.0 if f["channel"] == "sms" and f["link_count"] else 0.0,
        "auth_pass_bonus": 1.0 if (f["spf"] == "pass" and f["dkim"] == "pass") else 0.0,
        "old_domain_bonus": 1.0 if a is not None and a > 1500 else 0.0,
        "trusted_sender": 1.0 if is_trusted(f) else 0.0,
    }
    return s


def score_with(w: dict, s: dict) -> float:
    import math
    z = BIAS + sum(w[k] * v for k, v in s.items())
    return 1 / (1 + math.exp(-z))


REASONS = {
    "young_sender_domain": "sender domain is very new", "young_link_domain": "linked domain was registered recently",
    "spf_dkim_fail": "SPF/DKIM authentication failed", "brand_lookalike": "domain imitates a well-known brand",
    "display_name_mismatch": "display name claims a brand the address doesn't match",
    "reply_to_mismatch": "Reply-To points to a different domain", "risky_tld": "uses a high-abuse TLD",
    "ip_url": "link goes to a raw IP address", "shortener": "link is hidden behind a URL shortener",
    "urgency": "pressure/urgency language", "asks_credentials": "asks for credentials or codes",
    "money_lure": "money/prize lure", "links_present": "contains links", "caps": "excessive capital letters", "sms_link": "unsolicited SMS containing a link",
    "auth_pass_bonus": "SPF and DKIM both pass", "old_domain_bonus": "long-established sender domain",
    "trusted_sender": "you have marked this sender safe before",
}


def triage(f: dict) -> dict:
    w, s = get_weights(), signals(f)
    p = score_with(w, s)
    contrib = sorted(((k, w[k] * v) for k, v in s.items() if v), key=lambda x: -abs(x[1]))
    level = "high_risk" if p >= THRESH["high_risk"] else "suspicious" if p >= THRESH["suspicious"] else "benign"
    return {"risk_score": round(p, 4), "risk_level": level, "signals": s,
            "top_reasons": [{"signal": k, "text": REASONS[k], "weight": round(c, 2)} for k, c in contrib[:6]]}


def retune(iterations=300, seed=0):
    """Hill climbing on user feedback: maximise accuracy of verdicts vs. 'phish'/'safe' labels."""
    rows = store.feedback_rows()
    data = []
    for r in rows:
        res = json.loads(r["result"])
        data.append((res["triage"]["signals"], 1 if r["feedback"] == "phish" else 0))
    if len(data) < 6:
        return {"ok": False, "reason": f"need at least 6 feedback labels, have {len(data)}"}

    def acc(w):
        return sum((score_with(w, s) >= THRESH["suspicious"]) == bool(y) for s, y in data) / len(data)

    rnd, cur = random.Random(seed), get_weights()
    best, start = acc(cur), acc(cur)
    for _ in range(iterations):
        cand = dict(cur)
        k = rnd.choice([x for x in cand if x != "trusted_sender"])   # trust stays a fixed safety rule
        cand[k] = round(cand[k] + rnd.choice([-0.3, 0.3]), 2)
        a = acc(cand)
        if a > best:
            cur, best = cand, a
    store.kv_set("weights", cur)
    return {"ok": True, "accuracy_before": round(start, 3), "accuracy_after": round(best, 3), "n": len(data)}


# ---------------- Investigation: entity graph (BFS/DFS) + similar-incident retrieval -----------------------
SEED_INCIDENTS = [
    "Your PayPal account has been suspended. Verify your identity immediately at the link below or it will be closed.",
    "Package delivery failed. Pay a small redelivery fee now to release your parcel: http://track-parcel.top/pay",
    "Dear customer your bank KYC has expired. Update PAN and OTP within 24 hours to avoid account block.",
    "Congratulations you won a prize. Claim your gift card reward now by confirming your card number.",
    "Unusual sign-in activity detected on your Microsoft account. Confirm your password to secure it.",
]


def build_graph():
    g = defaultdict(set)
    for h in store.history(True):
        res = json.loads(h["result"])
        f = res.get("features", {})
        ents = [f"sender:{f.get('sender_domain')}"] + [f"link:{d}" for d in f.get("link_domains", [])]
        ents = [e for e in ents if not e.endswith(":") and not e.endswith(":None")]
        for a in ents:
            for b in ents:
                if a != b:
                    g[a].add(b)
    return g


def entity_counts():
    """How many earlier flagged messages involved each entity (sender/link domain)."""
    counts = defaultdict(int)
    for h in store.history(True):
        f = json.loads(h["result"]).get("features", {})
        ents = {f"sender:{f.get('sender_domain')}"} | {f"link:{d}" for d in f.get("link_domains", [])}
        for e in ents:
            if not e.endswith(":") and not e.endswith(":None"):
                counts[e] += 1
    return counts


def bfs(g, start, depth=2):
    seen, q, levels = {start}, deque([(start, 0)]), defaultdict(list)
    while q:
        n, d = q.popleft()
        if d == depth:
            continue
        for nb in sorted(g.get(n, ())):
            if nb not in seen:
                seen.add(nb); levels[d + 1].append(nb); q.append((nb, d + 1))
    return seen - {start}, dict(levels)


def dfs_chain(g, start, max_depth=6):
    path, seen = [start], {start}
    while len(path) <= max_depth:
        nxt = [n for n in sorted(g.get(path[-1], ()), key=lambda n: -len(g.get(n, ()))) if n not in seen]
        if not nxt:
            break
        path.append(nxt[0]); seen.add(nxt[0])
    return path


def similar_incidents(text: str, k=3):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity
    corpus = [(t, "known pattern") for t in SEED_INCIDENTS]
    corpus += [((h["subject"] or "") + " " + (h["body"] or ""), f"incident #{h['id']}") for h in store.history(True, 300)]
    vec = TfidfVectorizer(stop_words="english").fit([c[0] for c in corpus] + [text])
    sims = cosine_similarity(vec.transform([text]), vec.transform([c[0] for c in corpus]))[0]
    out = sorted(zip(sims, corpus), key=lambda x: -x[0])[:k]
    return [{"similarity": round(float(s), 2), "source": c[1], "text": c[0][:140]} for s, c in out if s > 0.12]


def investigate(f: dict, text: str) -> dict:
    g = build_graph()
    start = f"sender:{f['sender_domain']}" if f["sender_domain"] else None
    radius, levels, chain = set(), {}, []
    for st in ([start] if start else []) + [f"link:{d}" for d in f["link_domains"]]:
        r, lv = bfs(g, st)
        if len(r) >= len(radius):
            radius, levels, chain = r, lv, dfs_chain(g, st)
    counts = entity_counts()
    mine = [f"sender:{f['sender_domain']}"] if f["sender_domain"] else []
    mine += [f"link:{d}" for d in f["link_domains"]]
    repeats = max([counts.get(e, 0) for e in mine], default=0)   # earlier flagged messages sharing an entity
    return {"blast_radius": len(radius), "repeat_messages": repeats, "levels": {str(k): v[:8] for k, v in levels.items()},
            "chain": chain if len(chain) > 1 else [], "campaign_suspected": len(radius) >= 3 or repeats >= 2,
            "similar_incidents": similar_incidents(text)}


# ---------------- Response ---------------------------------------------------------------------------------
def respond(tri: dict, inv: dict | None, f: dict) -> dict:
    lvl = tri["risk_level"]
    camp = bool(inv and inv["campaign_suspected"])
    action = "allow"
    if lvl == "high_risk":
        action = "quarantine"
    elif lvl == "suspicious":
        action = "quarantine" if camp else "warn_user"
    reasons = "; ".join(r["text"] for r in tri["top_reasons"] if r["weight"] > 0)[:300]
    expl = {"allow": "No strong threat indicators were found. Safe to read.",
            "warn_user": f"Treat with caution ({tri['risk_score']:.0%} risk): {reasons}. Do not click links or share codes.",
            "quarantine": f"Likely phishing ({tri['risk_score']:.0%} risk): {reasons}."
                          + (f" Linked to {inv['blast_radius']} related entities already seen." if camp else "")
                          + " Do not interact; move to spam and report."}[action]
    llm = llm_explain(tri, inv, f, action)
    return {"recommended_action": action, "explanation": llm or expl, "explained_by": "claude" if llm else "template",
            "requires_human_review": action != "allow"}


def llm_explain(tri, inv, f, action):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key or action == "allow":
        return None
    try:
        prompt = ("You are a SOC analyst. In 2 plain sentences tell the user why this message was flagged and "
                  f"what to do. Action: {action}. Signals: {json.dumps(tri['top_reasons'])}. "
                  f"Related entities: {inv['blast_radius'] if inv else 0}.")
        r = httpx.post("https://api.anthropic.com/v1/messages", timeout=10,
                       headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                       json={"model": os.environ.get("SOC_LLM_MODEL", "claude-haiku-5-5"), "max_tokens": 160,
                             "messages": [{"role": "user", "content": prompt}]})
        return r.json()["content"][0]["text"].strip()
    except Exception:
        return None
