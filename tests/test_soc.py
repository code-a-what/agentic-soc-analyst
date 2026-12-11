import os, tempfile
os.environ["SOC_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
import pytest
from fastapi.testclient import TestClient
from backend import features, store
features.domain_age_days = lambda d: {"paypal-verify.top": 3, "track-parcel.top": 5}.get(d, 3000)
from backend.app import app
c = TestClient(app)

PHISH = {"sender": "PayPal Support <help@paypal-verify.top>", "subject": "URGENT: account suspended",
         "body": "Your account is locked. Verify your password immediately at http://paypal-verify.top/login or it will be closed within 24 hours.",
         "auth": "spf=fail dkim=none"}
SMS = {"channel": "sms", "sender": "+91999", "body": "Parcel held. Pay fee now http://bit.ly/3xYz or returned"}
OK = {"sender": "Priya <priya@nmims.edu>", "subject": "Lab notes for Friday",
      "body": "Hi, sharing the notes from today's lab session. See you at 10 on Friday.", "auth": "spf=pass dkim=pass"}

def test_phish_flagged():
    r = c.post("/analyze", json=PHISH).json()
    assert r["response"]["recommended_action"] == "quarantine", r["triage"]

def test_benign_allowed_and_skips_investigation():
    r = c.post("/analyze", json=OK).json()
    assert r["response"]["recommended_action"] == "allow" and r["investigation"] is None

def test_sms_flagged():
    r = c.post("/analyze", json=SMS).json()
    assert r["response"]["recommended_action"] != "allow", r["triage"]

def test_twilio_webhook():
    r = c.post("/sms", data={"From": "+1", "Body": SMS["body"]})
    assert r.status_code == 200 and "<Message>" in r.text

def test_raw_email_and_dedupe():
    raw = ("From: PayPal <x@paypal-verify.top>\nSubject: Verify now\nAuthentication-Results: mx; spf=fail\n"
           "Content-Type: text/plain\n\nVerify your password at http://paypal-verify.top now")
    a = c.post("/analyze", json={"raw": raw, "ext_id": "g1"}).json()
    b = c.post("/analyze", json={"raw": raw, "ext_id": "g1"}).json()
    assert a["response"]["recommended_action"] != "allow" and b["cached"] and a["id"] == b["id"]

def test_campaign_graph_grows():
    for i in range(3):
        c.post("/analyze", json={**PHISH, "body": PHISH["body"] + f" ref{i} http://track-parcel.top/{i}"})
    r = c.post("/analyze", json=PHISH).json()
    assert r["investigation"]["blast_radius"] >= 1

def test_feedback_and_retune():
    ids = [c.post("/analyze", json={**PHISH, "body": PHISH["body"] + str(i)}).json()["id"] for i in range(4)]
    ids += [c.post("/analyze", json={**OK, "body": OK["body"] + str(i)}).json()["id"] for i in range(4)]
    for i, m in enumerate(ids):
        assert c.post("/feedback", json={"id": m, "verdict": "phish" if i < 4 else "safe"}).status_code == 200
    r = c.post("/retune").json()
    assert r["ok"] and r["accuracy_after"] >= r["accuracy_before"]

def test_console_and_recent():
    assert "SOC" in c.get("/").text and c.get("/api/recent").json()["stats"]["n"] > 0

def test_lookalike_not_flagging_real_brand():
    assert features.lookalike_brand("paypal.com") is None and features.lookalike_brand("paypal-verify.top") == "paypal"


def test_repeated_domain_flags_campaign():
    """Three flagged messages reusing one domain should be treated as a campaign."""
    from backend import app as appmod
    out = None
    for i in range(3):
        out = appmod.run(appmod.MessageIn(
            subject=f"URGENT account suspended {i}", sender="Support <a@paypal-verify.top>",
            body="Verify your password immediately http://paypal-verify.top/login"))
    assert out["investigation"]["campaign_suspected"] is True


def _mail(n, sender="Sam <sam@friendlyuni.edu>", auth="spf=pass dkim=pass"):
    return {"sender": sender, "subject": f"Notes {n}", "body": f"Please log in to the portal to see note {n}.", "auth": auth}


def test_trusted_sender_lowers_score_after_two_safe_labels():
    before = c.post("/analyze", json=_mail(0)).json()
    for n in (1, 2):
        r = c.post("/analyze", json=_mail(n)).json()
        fb = c.post("/feedback", json={"id": r["id"], "verdict": "safe"}).json()
    assert fb["trusted_domain"] == "friendlyuni.edu"
    after = c.post("/analyze", json=_mail(3)).json()
    assert after["triage"]["signals"]["trusted_sender"] == 1.0
    assert after["triage"]["risk_score"] < before["triage"]["risk_score"]


def test_trust_cannot_be_borrowed_by_a_spoofed_sender():
    # same trusted domain, but authentication fails -> no trust bonus
    r = c.post("/analyze", json=_mail(9, auth="spf=fail dkim=fail")).json()
    assert r["triage"]["signals"]["trusted_sender"] == 0.0


def test_lookalike_brand_never_trusted_even_if_marked_safe():
    for n in (1, 2):
        r = c.post("/analyze", json=dict(PHISH, subject=f"URGENT {n}")).json()
        c.post("/feedback", json={"id": r["id"], "verdict": "safe"})
    r = c.post("/analyze", json=dict(PHISH, subject="URGENT again")).json()
    assert r["response"]["recommended_action"] == "quarantine"


def test_stats_and_digest_endpoints():
    s = c.post("/stats", json={"hours": 24}).json()
    assert s["total"] >= 1 and "period" in s and "trusted" in s and "feedback" in s
    d = c.post("/digest", json={"hours": 24}).json()
    assert d["subject"].startswith("SOC digest") and "Scanned:" in d["text"]
