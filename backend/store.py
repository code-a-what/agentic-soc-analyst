import sqlite3, json, time, threading, os

DB = os.environ.get("SOC_DB", os.path.join(os.path.dirname(__file__), "soc.db"))
_lock = threading.Lock()


def _c():
    c = sqlite3.connect(DB, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init():
    with _lock, _c() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ext_id TEXT UNIQUE, ts REAL, channel TEXT,
            sender TEXT, subject TEXT, body TEXT, score REAL, level TEXT, action TEXT,
            explanation TEXT, result TEXT, feedback TEXT);
        CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
        """)


def save(msg: dict, result: dict, ext_id=None):
    with _lock, _c() as c:
        if ext_id:
            row = c.execute("SELECT id FROM messages WHERE ext_id=?", (ext_id,)).fetchone()
            if row:
                return row["id"]
        cur = c.execute(
            "INSERT INTO messages(ext_id,ts,channel,sender,subject,body,score,level,action,explanation,result) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (ext_id, time.time(), msg.get("channel", "email"), msg.get("sender", ""), msg.get("subject", ""),
             (msg.get("body") or "")[:4000], result["triage"]["risk_score"], result["triage"]["risk_level"],
             result["response"]["recommended_action"], result["response"]["explanation"], json.dumps(result)))
        return cur.lastrowid


def find_ext(ext_id):
    with _lock, _c() as c:
        r = c.execute("SELECT id,result FROM messages WHERE ext_id=?", (ext_id,)).fetchone()
        return (r["id"], json.loads(r["result"])) if r else None


def recent(limit=50):
    with _lock, _c() as c:
        return [dict(r) for r in c.execute(
            "SELECT id,ts,channel,sender,subject,score,level,action,explanation,feedback FROM messages "
            "ORDER BY id DESC LIMIT ?", (limit,))]


def history(only_flagged=True, limit=2000):
    with _lock, _c() as c:
        q = "SELECT id,body,subject,result FROM messages" + (" WHERE level!='benign'" if only_flagged else "")
        return [dict(r) for r in c.execute(q + " ORDER BY id DESC LIMIT ?", (limit,))]


def set_feedback(mid: int, verdict: str):
    with _lock, _c() as c:
        c.execute("UPDATE messages SET feedback=? WHERE id=?", (verdict, mid))


def feedback_rows():
    with _lock, _c() as c:
        return [dict(r) for r in c.execute("SELECT result,feedback FROM messages WHERE feedback IS NOT NULL")]


def stats():
    with _lock, _c() as c:
        r = c.execute("SELECT COUNT(*) n, SUM(level!='benign') flagged, SUM(level='high_risk') high, "
                      "SUM(feedback IS NOT NULL) fb FROM messages").fetchone()
        return {k: (r[k] or 0) for k in ("n", "flagged", "high", "fb")}


def kv_get(k, default=None):
    with _lock, _c() as c:
        r = c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return json.loads(r["v"]) if r else default


def kv_set(k, v):
    with _lock, _c() as c:
        c.execute("INSERT OR REPLACE INTO kv VALUES(?,?)", (k, json.dumps(v)))


def get_result(mid: int):
    with _lock, _c() as c:
        r = c.execute("SELECT result FROM messages WHERE id=?", (mid,)).fetchone()
        return json.loads(r["result"]) if r else None


def trusted_domains(min_safe=2):
    """Sender domains you marked 'safe' at least `min_safe` times and never 'phish'."""
    tally = {}
    for r in feedback_rows():
        dom = json.loads(r["result"]).get("features", {}).get("sender_domain")
        if not dom:
            continue
        t = tally.setdefault(dom, {"safe": 0, "phish": 0})
        t[r["feedback"]] = t.get(r["feedback"], 0) + 1
    return sorted(d for d, t in tally.items() if t["safe"] >= min_safe and t["phish"] == 0)


def summary(hours=24):
    """Numbers for the sidebar stats card and the daily digest email."""
    since = time.time() - hours * 3600
    with _lock, _c() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,ts,sender,subject,score,level,action,feedback,result FROM messages "
            "ORDER BY id DESC LIMIT 5000")]
    flagged = [r for r in rows if r["level"] != "benign"]
    period = [r for r in rows if r["ts"] >= since]
    domains = {}
    for r in flagged:
        dom = json.loads(r["result"]).get("features", {}).get("sender_domain")
        if dom:
            domains[dom] = domains.get(dom, 0) + 1
    fb = [r for r in rows if r["feedback"] in ("phish", "safe")]
    agree = sum((r["feedback"] == "phish") == (r["level"] != "benign") for r in fb)
    keep = ("id", "ts", "sender", "subject", "score", "level", "action", "feedback")
    return {
        "total": len(rows), "flagged": len(flagged), "high": sum(r["level"] == "high_risk" for r in rows),
        "moved": sum(r["action"] == "quarantine" for r in rows),
        "period": {"hours": hours, "scanned": len(period), "flagged": sum(r["level"] != "benign" for r in period),
                   "moved": sum(r["action"] == "quarantine" for r in period),
                   "caution": sum(r["action"] == "warn_user" for r in period)},
        "moved_items": [{k: r[k] for k in keep} for r in period if r["action"] == "quarantine"][:10],
        "top_domains": [{"domain": d, "count": n} for d, n in sorted(domains.items(), key=lambda x: -x[1])[:5]],
        "feedback": {"n": len(fb), "agreement": round(agree / len(fb), 3) if fb else None},
        "trusted": trusted_domains(),
    }
