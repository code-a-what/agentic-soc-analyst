"""
Retrieval-Augmented Generation (RAG) for the Investigation and Response agents.

How it works, in plain words:
  1. EMBED   - a sentence-transformers model turns every text into a list of numbers (a vector) so that
               texts with the same *meaning* end up close together, even if they share no words.
  2. STORE   - the vectors live in ChromaDB (a small vector database kept in backend/chroma/).
               It holds a built-in knowledge base of known scam patterns plus every flagged message you've seen.
  3. RETRIEVE- for a new message we embed it and ask Chroma for the nearest vectors (cosine similarity).
  4. AUGMENT - the Response agent can paste those retrieved incidents into the prompt it sends to Claude,
               so the written explanation is grounded in real, similar cases (the "G" in RAG).

If chromadb / sentence-transformers are missing, or the model can't be downloaded, search() returns None and
the agents quietly fall back to the older TF-IDF search, so the system never breaks.
Set SOC_RAG=off to disable. SOC_EMBED_MODEL changes the model. SOC_CHROMA changes the storage folder.
"""
import os, threading

from . import store

MODEL = os.environ.get("SOC_EMBED_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
CHROMA_DIR = os.environ.get("SOC_CHROMA", os.path.join(os.path.dirname(__file__), "chroma"))
COLLECTION = "incidents"
MIN_SIMILARITY = 0.35          # below this, a match is considered unrelated

# (category, example text) - the built-in knowledge base of known scam patterns
KNOWLEDGE_BASE = [
    ("account-suspended", "Your PayPal account has been suspended. Verify your identity immediately at the link below or it will be closed."),
    ("parcel-fee", "Package delivery failed. Pay a small redelivery fee now to release your parcel: http://track-parcel.top/pay"),
    ("bank-kyc", "Dear customer your bank KYC has expired. Update PAN and OTP within 24 hours to avoid account block."),
    ("prize-lottery", "Congratulations you won a prize. Claim your gift card reward now by confirming your card number."),
    ("signin-alert", "Unusual sign-in activity detected on your Microsoft account. Confirm your password to secure it."),
    ("upi-refund", "Your UPI refund of Rs 4,999 is pending. Scan this QR code or enter your UPI PIN to receive the money."),
    ("electricity-disconnect", "Your electricity connection will be disconnected tonight due to unpaid bill. Call this number and pay immediately."),
    ("tax-refund", "Income tax department: you are eligible for a refund. Submit your bank details on the portal to claim it."),
    ("job-offer-fee", "Congratulations, you are selected for a work from home job. Pay a registration and training fee to confirm your seat."),
    ("crypto-investment", "Double your bitcoin in 24 hours. Guaranteed returns, limited slots, send crypto to this wallet to start."),
    ("tech-support", "Warning: your computer is infected with a virus. Call Microsoft support now and allow remote access to fix it."),
    ("fake-invoice", "Please find the attached invoice for your recent order. Open the attachment to view payment details."),
    ("ceo-gift-cards", "I am in a meeting and cannot talk. Buy gift cards for a client urgently and send me the codes. Keep it confidential."),
    ("hr-payroll", "HR notice: update your payroll and bank details through this link before the deadline to receive your salary."),
    ("subscription-payment", "Your Netflix payment failed and your membership will end. Update your card details to keep watching."),
    ("aadhaar-pan-link", "Your PAN card will be deactivated unless you link it with Aadhaar today. Click here to update now."),
    ("sim-block", "Your SIM will be blocked in 2 hours due to incomplete KYC. Call the number given to complete verification."),
    ("customs-fee", "Your international shipment is held at customs. Pay the clearance fee online to release it."),
    ("it-password-expiry", "IT helpdesk: your email password expires today. Sign in here to keep your mailbox active."),
    ("advance-fee", "I am a lawyer handling an inheritance in your name. Send a processing fee and your bank details to receive the funds."),
    ("social-copyright", "Your page violates copyright and will be disabled. Verify your account at this link to appeal the decision."),
    ("instant-loan", "Pre-approved instant loan, no documents needed. Pay a small processing fee in advance to get the money today."),
    ("mailbox-full", "Your mailbox is almost full and new messages will be rejected. Click here to increase your storage now."),
    ("scholarship-fee", "You have been awarded a university scholarship. Pay the document verification charge to release the amount."),
]

_lock = threading.Lock()
_state = {"embed": None, "col": None, "backend": "tf-idf fallback", "error": None}


def _load_embedder():
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer(MODEL)
    return lambda texts: model.encode(list(texts), normalize_embeddings=True).tolist()


def init(embedder=None, path=None) -> bool:
    """Open Chroma, load the embedding model, and index the knowledge base + past flagged messages.
    Safe to call more than once. Returns True when RAG is ready, False if it fell back to TF-IDF."""
    with _lock:
        try:
            if os.environ.get("SOC_RAG", "").lower() == "off" and embedder is None:
                raise RuntimeError("disabled by SOC_RAG=off")
            import chromadb
            embed = embedder or _load_embedder()
            path = path or CHROMA_DIR
            client = chromadb.EphemeralClient() if path == ":memory:" else chromadb.PersistentClient(path=path)
            col = client.get_or_create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})
            have = set(col.get(include=[])["ids"])
            docs = [(f"kb-{i}", t, {"source": f"known pattern: {c}"}) for i, (c, t) in enumerate(KNOWLEDGE_BASE)]
            docs += [(f"msg-{h['id']}", ((h["subject"] or "") + " " + (h["body"] or ""))[:1000],
                      {"source": f"incident #{h['id']}"}) for h in store.history(True, 2000)]
            new = [d for d in docs if d[0] not in have and d[1].strip()]
            for i in range(0, len(new), 64):
                batch = new[i:i + 64]
                col.upsert(ids=[b[0] for b in batch], documents=[b[1] for b in batch],
                           metadatas=[b[2] for b in batch], embeddings=embed([b[1] for b in batch]))
            _state.update(embed=embed, col=col, backend="sentence-transformers + ChromaDB", error=None)
            return True
        except Exception as e:                      # missing package, no internet for the model, etc.
            _state.update(embed=None, col=None, backend="tf-idf fallback", error=str(e)[:200])
            return False


def warmup():
    """Called in a background thread at server start so the first email isn't slowed by the model download."""
    init()


def reset():
    _state.update(embed=None, col=None, backend="tf-idf fallback", error=None)


def available() -> bool:
    return _state["col"] is not None


def status() -> dict:
    n = None
    try:
        n = _state["col"].count() if _state["col"] is not None else None
    except Exception:
        pass
    return {"backend": _state["backend"], "documents": n, "error": _state["error"]}


def search(text: str, k: int = 3):
    """Nearest known incidents by meaning. Returns None when RAG isn't available (caller falls back)."""
    if not available() or not text.strip():
        return None
    try:
        q = _state["embed"]([text[:1000]])
        r = _state["col"].query(query_embeddings=q, n_results=k, include=["documents", "metadatas", "distances"])
        out = []
        for doc, meta, dist in zip(r["documents"][0], r["metadatas"][0], r["distances"][0]):
            sim = 1 - dist                           # cosine distance -> similarity
            if sim >= MIN_SIMILARITY:
                out.append({"similarity": round(float(sim), 2), "source": meta["source"], "text": doc[:140]})
        return out
    except Exception:
        return None


def add(mid: int, text: str):
    """Add a flagged message to the knowledge base so future messages can match it."""
    if not available() or not text.strip():
        return
    try:
        _state["col"].upsert(ids=[f"msg-{mid}"], documents=[text[:1000]], metadatas=[{"source": f"incident #{mid}"}],
                             embeddings=_state["embed"]([text[:1000]]))
    except Exception:
        pass


def remove(mid: int):
    """Forget a message (e.g. you told the system it was actually safe)."""
    if not available():
        return
    try:
        _state["col"].delete(ids=[f"msg-{mid}"])
    except Exception:
        pass
