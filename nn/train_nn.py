"""
PyTorch neural network for the Triage agent (phishing vs benign).

Run:   python nn/train_nn.py                  (uses a generated synthetic dataset)
       python nn/train_nn.py --csv mydata.csv (your own data, see FEATURES + LABEL below)

What it does, step by step:
  1. Builds (or loads) 8,000 messages: 5,200 benign + 2,800 phishing, seed 42.
  2. Splits 80% train / 20% test (stratified, so both sets keep the same class mix).
  3. Scales the features (statistics come from the TRAIN set only, so the test set stays unseen).
  4. Trains a small neural network for a fixed number of epochs and records loss + accuracy
     for the train and test sets after every epoch.
  5. Compares it with logistic regression and a decision tree, saves plots (black and white),
     the metrics, and the trained weights.
"""
import argparse, json, os
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SEED = 42
ALL_FEATURES = FEATURES = ["word_count", "link_count", "domain_age_days", "urgency_hits", "spelling_errors"]
LABEL = "is_phishing"
EPOCHS = 60
BATCH = 64
LR = 0.01

plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]


# ---------------------------------------------------------------- data
def make_synthetic(seed=SEED, n_benign=5200, n_phish=2800):
    """Synthetic data shaped like the course dataset. A small share of phishing messages
    look 'clean' (old compromised domain, few links) and a small share of benign ones look
    'noisy' (new company domain, newsletter links), so the classes overlap a little and the
    loss curves are meaningful instead of instantly perfect."""
    rng = np.random.default_rng(seed)

    def block(n, phish):
        if not phish:
            wc = rng.normal(95, 35, n); lc = rng.poisson(1.0, n)
            age = rng.gamma(3.0, 900, n); urg = rng.poisson(0.35, n); sp = rng.poisson(0.4, n)
            odd = rng.random(n) < 0.04          # benign that looks suspicious
            age[odd] = rng.uniform(5, 120, odd.sum()); lc[odd] += rng.integers(2, 5, odd.sum())
            urg[odd] += rng.integers(1, 3, odd.sum())
        else:
            wc = rng.normal(55, 25, n); lc = rng.poisson(2.6, n) + 1
            age = rng.gamma(1.6, 40, n); urg = rng.poisson(2.4, n); sp = rng.poisson(1.8, n)
            odd = rng.random(n) < 0.05          # phishing that looks clean
            age[odd] = rng.uniform(800, 3000, odd.sum()); lc[odd] = 1
            urg[odd] = rng.poisson(0.6, odd.sum()); sp[odd] = rng.poisson(0.5, odd.sum())
        return pd.DataFrame({"word_count": np.clip(wc, 5, None).round(),
                             "link_count": lc, "domain_age_days": np.clip(age, 1, None).round(),
                             "urgency_hits": urg, "spelling_errors": sp,
                             LABEL: int(phish)})

    df = pd.concat([block(n_benign, False), block(n_phish, True)], ignore_index=True)
    return df.sample(frac=1, random_state=seed).reset_index(drop=True)


COLMAP = {"sender_domain_age_days": "domain_age_days", "urgency_score": "urgency_hits",
          "spelling_error_count": "spelling_errors"}


def load_real(csv):
    """Load the course dataset (dataset.csv). Renames its columns to the 5 triage features,
    turns label text into 0/1, and keeps the file's own train/test split if it has one."""
    df = pd.read_csv(csv).rename(columns=COLMAP)
    df[LABEL] = (df["label"] == "phishing").astype(int)
    return df


def prepare(df):
    X = df[FEATURES].astype(float).copy()
    if "domain_age_days" in X:
        X["domain_age_days"] = np.log1p(X["domain_age_days"])   # age is very skewed -> log scale
    return X.values, df[LABEL].values.astype(np.float32)


# ---------------------------------------------------------------- model
class TriageNet(nn.Module):
    """5 inputs -> 16 -> 8 -> 1 output. ReLU between layers; the output is a raw score (logit)
    that BCEWithLogitsLoss turns into a probability internally."""
    def __init__(self, n_in=len(FEATURES)):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(n_in, 16), nn.ReLU(),
                                 nn.Linear(16, 8), nn.ReLU(),
                                 nn.Linear(8, 1))

    def forward(self, x):
        return self.net(x).squeeze(1)


def evaluate(model, X, y, loss_fn):
    model.eval()
    with torch.no_grad():
        logits = model(X)
        loss = loss_fn(logits, y).item()
        pred = (torch.sigmoid(logits) >= 0.5).float()
        acc = (pred == y).float().mean().item()
    return loss, acc, pred.numpy()


def scores(y_true, y_pred):
    return {"accuracy": accuracy_score(y_true, y_pred), "precision": precision_score(y_true, y_pred),
            "recall": recall_score(y_true, y_pred), "f1": f1_score(y_true, y_pred)}


# ---------------------------------------------------------------- main
def main(csv=None, out="nn/results", drop=None):
    global FEATURES
    dropped = (drop or "").split(",")
    FEATURES = [f for f in ALL_FEATURES if f not in dropped]
    os.makedirs(out, exist_ok=True)
    torch.manual_seed(SEED); np.random.seed(SEED)

    df = load_real(csv) if csv else make_synthetic()
    X, y = prepare(df)
    if csv and "split" in df.columns:          # use the dataset's own train/test split
        tr = (df["split"] == "train").values
        Xtr, Xte, ytr, yte = X[tr], X[~tr], y[tr], y[~tr]
    else:
        Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=SEED, stratify=y)

    mu, sd = Xtr.mean(0), Xtr.std(0) + 1e-9          # scaling stats from TRAIN only
    Xtr_s, Xte_s = (Xtr - mu) / sd, (Xte - mu) / sd
    Xtr_t, Xte_t = torch.tensor(Xtr_s, dtype=torch.float32), torch.tensor(Xte_s, dtype=torch.float32)
    ytr_t, yte_t = torch.tensor(ytr), torch.tensor(yte)

    model = TriageNet(len(FEATURES))
    loss_fn = nn.BCEWithLogitsLoss()
    opt = torch.optim.Adam(model.parameters(), lr=LR)
    loader = torch.utils.data.DataLoader(torch.utils.data.TensorDataset(Xtr_t, ytr_t),
                                         batch_size=BATCH, shuffle=True,
                                         generator=torch.Generator().manual_seed(SEED))

    hist = []
    for epoch in range(1, EPOCHS + 1):
        model.train()
        for xb, yb in loader:                 # one pass over all mini-batches = one epoch
            opt.zero_grad()
            loss = loss_fn(model(xb), yb)     # how wrong are we?
            loss.backward()                   # which way should each weight move?
            opt.step()                        # move them a little
        tr_loss, tr_acc, _ = evaluate(model, Xtr_t, ytr_t, loss_fn)
        te_loss, te_acc, _ = evaluate(model, Xte_t, yte_t, loss_fn)
        hist.append({"epoch": epoch, "train_loss": tr_loss, "test_loss": te_loss,
                     "train_acc": tr_acc, "test_acc": te_acc})
        if epoch == 1 or epoch % 10 == 0:
            print(f"epoch {epoch:3d} | train loss {tr_loss:.4f} acc {tr_acc:.4f} | "
                  f"test loss {te_loss:.4f} acc {te_acc:.4f}")
    h = pd.DataFrame(hist)
    h.to_csv(os.path.join(out, "training_history.csv"), index=False)

    # final evaluation + baselines
    _, _, nn_pred = evaluate(model, Xte_t, yte_t, loss_fn)
    lr = LogisticRegression(max_iter=1000).fit(Xtr_s, ytr)
    dt = DecisionTreeClassifier(criterion="gini", max_depth=4, random_state=SEED).fit(Xtr, ytr)
    results = {"Neural network": scores(yte, nn_pred),
               "Logistic regression": scores(yte, lr.predict(Xte_s)),
               "Decision tree (Gini, depth 4)": scores(yte, dt.predict(Xte))}
    cm = confusion_matrix(yte, nn_pred)
    json.dump({"n_train": len(ytr), "n_test": len(yte), "epochs": EPOCHS, "results": results,
               "nn_confusion_matrix": cm.tolist()}, open(os.path.join(out, "metrics.json"), "w"), indent=2)
    torch.save({"state_dict": model.state_dict(), "mean": mu.tolist(), "std": sd.tolist(),
                "features": list(FEATURES)}, os.path.join(out, "triage_nn.pt"))

    # plots (black and white only)
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(h.epoch, h.train_loss, "k-", label="Train loss"); ax.plot(h.epoch, h.test_loss, "k--", label="Test loss")
    ax.set_xlabel("Epoch"); ax.set_ylabel("Binary cross-entropy loss"); ax.set_title("Loss curves")
    ax.legend(); fig.tight_layout(); fig.savefig(os.path.join(out, "loss_curve.png"), dpi=200); plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(h.epoch, h.train_acc, "k-", label="Train accuracy"); ax.plot(h.epoch, h.test_acc, "k--", label="Test accuracy")
    ax.set_xlabel("Epoch"); ax.set_ylabel("Accuracy"); ax.set_title("Accuracy curves")
    ax.legend(); fig.tight_layout(); fig.savefig(os.path.join(out, "accuracy_curve.png"), dpi=200); plt.close(fig)

    fig, ax = plt.subplots(figsize=(4, 4))
    ax.imshow(cm, cmap="Greys")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=14)
    ax.set_xticks([0, 1], ["Benign", "Phishing"]); ax.set_yticks([0, 1], ["Benign", "Phishing"])
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual"); ax.set_title("Confusion matrix (test set)")
    fig.tight_layout(); fig.savefig(os.path.join(out, "confusion_matrix.png"), dpi=200); plt.close(fig)

    print("\nTest-set comparison")
    print(pd.DataFrame(results).T.round(4).to_string())
    print("\nConfusion matrix [[TN FP],[FN TP]]:", cm.tolist())
    return h, results


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=None, help="optional CSV with the 5 feature columns + is_phishing")
    ap.add_argument("--out", default="nn/results")
    ap.add_argument("--drop", default=None, help="feature(s) to leave out, comma-separated, e.g. domain_age_days,link_count")
    a = ap.parse_args()
    main(a.csv, a.out, a.drop)
