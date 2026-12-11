"""
Compare the old TF-IDF search with real RAG (sentence-transformers embeddings) on reworded scam messages.

Each test message below is a paraphrase of one knowledge-base category, written to share as few words as
possible with the stored example. The question: does the nearest stored pattern have the right category?

Run from the project folder:  python tools/eval_rag.py
(The first run downloads the embedding model, so it needs internet.)
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import numpy as np
from backend import rag

TESTS = [
    ("account-suspended", "We locked your profile for security reasons. Confirm who you are right away or lose access permanently."),
    ("parcel-fee", "We tried bringing your package today but nobody was home. A handling charge is needed before we ship it again."),
    ("bank-kyc", "Our records show your savings account paperwork is outdated. Send your tax ID and the code we texted, or the account gets frozen."),
    ("prize-lottery", "You have been randomly chosen as a winner! Reply with your credit card details to receive your voucher."),
    ("signin-alert", "Someone tried logging in to your mail from a new country. Re-enter your secret word so we can protect it."),
    ("upi-refund", "A money return of five thousand rupees is waiting for you. Approve the request in your payment app with your secret number."),
    ("electricity-disconnect", "Power supply to your home will be cut off this evening because the dues were not cleared. Phone the officer and settle now."),
    ("tax-refund", "The revenue authority owes you money back. Type in your account number on the website to get it credited."),
    ("job-offer-fee", "You got the position! Before the contract is sent, transfer a small amount for onboarding materials."),
    ("crypto-investment", "Turn a small deposit into double within a day. Zero risk. Transfer your coins to our address to join."),
    ("tech-support", "Alert! Malicious software found on your laptop. Phone our engineers and let them take control of your screen."),
    ("fake-invoice", "Attached is the bill for what you purchased last week. Open the file to check how to pay."),
    ("ceo-gift-cards", "I'm stuck in a board session and can't call. Quickly get some store vouchers for a customer and message me the numbers, tell no one."),
    ("hr-payroll", "Human resources needs you to re-submit your bank information on this page before month end so your pay isn't delayed."),
    ("subscription-payment", "We couldn't charge your card for your streaming plan, so it will be cancelled. Re-enter your payment info to continue."),
    ("aadhaar-pan-link", "Your tax card becomes invalid today unless it is connected to your national ID number. Tap to finish now."),
    ("sim-block", "Your phone number will stop working in two hours because identity checks are incomplete. Ring the helpline to finish them."),
    ("customs-fee", "Your overseas parcel is stuck at the border office. Settle the import duty on our site so it can be released."),
    ("it-password-expiry", "Your work login code runs out today. Enter your current secret on this page so your inbox stays active."),
    ("advance-fee", "A solicitor has money left by a relative for you. Pay the handling charges and share your account details to get the funds."),
    ("social-copyright", "Your profile broke our content rules and will be removed. Confirm your identity on this page to dispute it."),
    ("instant-loan", "Get cash today with approval in minutes and no paperwork. Just pay a small upfront service charge."),
    ("mailbox-full", "Your inbox space is nearly used up and incoming mail will bounce. Tap here to get more room."),
    ("scholarship-fee", "Congratulations, a college grant has been granted to you. A small verification payment is needed to receive it."),
]
CATS = [c for c, _ in rag.KNOWLEDGE_BASE]
DOCS = [t for _, t in rag.KNOWLEDGE_BASE]


def topk_cats(sim_row, k):
    return [CATS[i] for i in np.argsort(-sim_row)[:k]]


def report(name, sims):
    top1 = np.mean([topk_cats(sims[i], 1)[0] == TESTS[i][0] for i in range(len(TESTS))])
    top3 = np.mean([TESTS[i][0] in topk_cats(sims[i], 3) for i in range(len(TESTS))])
    print(f"{name:<34} top-1 {top1:5.1%}   top-3 {top3:5.1%}")
    return top1


if __name__ == "__main__":
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity
    queries = [q for _, q in TESTS]
    vec = TfidfVectorizer(stop_words="english").fit(DOCS + queries)
    tf = cosine_similarity(vec.transform(queries), vec.transform(DOCS))
    print(f"{len(TESTS)} reworded scam messages, {len(DOCS)} stored patterns\n")
    report("TF-IDF (old method)", tf)
    try:
        embed = rag._load_embedder()
        E = np.array(embed(DOCS)); Q = np.array(embed(queries))
        report(f"Embeddings ({rag.MODEL.split('/')[-1]})", Q @ E.T)
    except Exception as e:
        print("\nCould not load the embedding model (needs internet on first run):", str(e)[:120])
