"""Train / evaluate the SigLedger Mamba-3 message-stream detector.

Input: a parquet "stream table" with columns run, split, t, tok, NUM_COLS..., y (y=-1 ignored).
Windows: train on length-T windows (stride T/2); evaluate causally with length-2T windows, scoring only the
last T positions (every scored message sees >= T messages of history; the first window scores everything).
"""
import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F
from sklearn.metrics import f1_score, precision_recall_fscore_support

from build_seq import NUM_COLS
from mamba3 import SigEncoder


def windows(n, T, stride):
    if n <= T:
        return [(0, n)]
    s = list(range(0, n - T + 1, stride))
    if s[-1] != n - T:
        s.append(n - T)
    return [(a, a + T) for a in s]


def to_arrays(df, vocab):
    tok = df["tok"].map(lambda k: vocab.get(k, 1)).to_numpy(np.int64)  # 1 = <unk>
    num = df[NUM_COLS].to_numpy(np.float32)
    y = df["y"].to_numpy(np.int64)
    return tok, num, y


def batches(segs, bs, rng):
    idx = rng.permutation(len(segs))
    for i in range(0, len(idx), bs):
        yield [segs[j] for j in idx[i:i + bs]]


def pad_stack(items, T):
    b = len(items)
    tok = np.zeros((b, T), np.int64)
    num = np.zeros((b, T, len(NUM_COLS)), np.float32)
    y = np.full((b, T), -1, np.int64)
    for i, (tk, nm, yy) in enumerate(items):
        L = len(tk)
        tok[i, :L], num[i, :L], y[i, :L] = tk, nm, yy
    return torch.from_numpy(tok), torch.from_numpy(num), torch.from_numpy(y)


@torch.no_grad()
def predict(model, tok, num, T, dev, bs=64):
    """Causal per-message class probabilities for one contiguous stream."""
    n = len(tok)
    probs = np.zeros((n, model.head.out_features), np.float32)
    W = 2 * T
    starts = [0] if n <= W else list(range(0, n - W + 1, T))
    if n > W and starts[-1] != n - W:
        starts.append(n - W)
    items, spans, done = [], [], 0
    for a in starts:
        b = min(a + W, n)
        lo = done if a == 0 else max(done, a + T)   # score only messages with >= T history (except stream start)
        if lo >= b:
            continue
        items.append((tok[a:b], num[a:b], np.zeros(b - a, np.int64)))
        spans.append((a, b, lo))
        done = b
    for i in range(0, len(items), bs):
        tk, nm, _ = pad_stack(items[i:i + bs], W)
        p = torch.softmax(model(tk.to(dev), nm.to(dev)).float(), -1).cpu().numpy()
        for j, (a, b, lo) in enumerate(spans[i:i + bs]):
            probs[lo:b] = p[j, lo - a:b - a]
    return probs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--T", type=int, default=128)
    ap.add_argument("--epochs", type=int, default=8)
    ap.add_argument("--bs", type=int, default=32)
    ap.add_argument("--lr", type=float, default=2e-3)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--d_model", type=int, default=64)
    ap.add_argument("--layers", type=int, default=2)
    ap.add_argument("--no_trapezoid", action="store_true")
    ap.add_argument("--no_complex", action="store_true")
    ap.add_argument("--no_bcnorm", action="store_true")
    ap.add_argument("--drop_num", default="", help="comma list of numeric features to zero out")
    ap.add_argument("--test_data", default="", help="optional second stream table for cross-dataset test")
    ap.add_argument("--binary", action="store_true", help="collapse all attacks into one class")
    a = ap.parse_args()
    torch.manual_seed(a.seed)
    rng = np.random.default_rng(a.seed)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    df = pd.read_parquet(a.data)
    if a.binary:
        df["y"] = np.where(df["y"] > 0, 1, df["y"])
    for c in [c for c in a.drop_num.split(",") if c]:
        df[c] = 0.0
    tr = df[df["split"] == "train"]
    vocab = {k: i + 2 for i, k in enumerate(sorted(tr["tok"].unique()))}
    n_cls = int(df["y"].max()) + 1
    cnt = np.bincount(tr["y"][tr["y"] >= 0], minlength=n_cls).astype(np.float64)
    w = torch.tensor((cnt.sum() / np.maximum(cnt, 1)) ** 0.5, dtype=torch.float32, device=dev)
    w = w / w.mean()

    segs = []
    for _, g in tr.groupby("run", sort=False):
        tk, nm, yy = to_arrays(g, vocab)
        segs += [(tk[s:e], nm[s:e], yy[s:e]) for s, e in windows(len(tk), a.T, a.T // 2)]
    model = SigEncoder(len(vocab) + 2, len(NUM_COLS), n_cls, d_model=a.d_model, n_layers=a.layers,
                       trapezoid=not a.no_trapezoid, complex_state=not a.no_complex,
                       bc_norm=not a.no_bcnorm).to(dev)
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=0.01)
    steps = a.epochs * ((len(segs) + a.bs - 1) // a.bs)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, a.lr, total_steps=steps, pct_start=0.1)
    t0 = time.time()
    for ep in range(a.epochs):
        model.train()
        tot = 0.0
        for bt in batches(segs, a.bs, rng):
            tk, nm, yy = pad_stack(bt, a.T)
            logits = model(tk.to(dev), nm.to(dev))
            loss = F.cross_entropy(logits.reshape(-1, n_cls), yy.to(dev).reshape(-1), weight=w, ignore_index=-1)
            opt.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            tot += loss.item()
        print(f"epoch {ep} loss {tot:.3f} {time.time() - t0:.0f}s", flush=True)
    train_s = time.time() - t0
    model.eval()

    def evaluate(frame, tag):
        rows = []
        for run, g in frame.groupby("run", sort=False):
            tk, nm, yy = to_arrays(g, vocab)
            p = predict(model, tk, nm, a.T, dev)
            rows.append(pd.DataFrame({"run": run, "t": g["t"].to_numpy(), "tok": g["tok"].to_numpy(),
                                      "y": yy, "pred": p.argmax(1), "p_attack": 1 - p[:, 0]}))
        r = pd.concat(rows, ignore_index=True)
        m = r[r["y"] >= 0]
        res = {"tag": tag, "n": int(len(m)),
               "macro_f1": float(f1_score(m["y"], m["pred"], average="macro")),
               "binary_f1": float(f1_score(m["y"] > 0, m["pred"] > 0)),
               "benign_fpr": float(((m["pred"] > 0) & (m["y"] == 0)).sum() / max((m["y"] == 0).sum(), 1)),
               "per_class": [list(map(float, x)) for x in precision_recall_fscore_support(
                   m["y"], m["pred"], labels=list(range(n_cls)), zero_division=0)]}
        return res, r

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    va = df[df["split"] == "val"]
    if len(va):
        resv, rv = evaluate(va, "val")
        rv.to_parquet(out / "pred_val.parquet", index=False)
    te = df[df["split"] == "test"]
    res, r = evaluate(te, "test")
    res.update(train_seconds=train_s, params=sum(p.numel() for p in model.parameters()), args=vars(a))
    results = [res] + ([resv] if len(va) else [])
    r.to_parquet(out / "pred_test.parquet", index=False)
    if a.test_data:
        d2 = pd.read_parquet(a.test_data)
        if a.binary:
            d2["y"] = np.where(d2["y"] > 0, 1, d2["y"])
        res2, r2 = evaluate(d2, "cross")
        results.append(res2)
        r2.to_parquet(out / "pred_cross.parquet", index=False)
    json.dump(results, open(out / "metrics.json", "w"), indent=1)
    torch.save({"model": model.state_dict(), "vocab": vocab, "args": vars(a), "n_classes": n_cls}, out / "model.pt")
    print(json.dumps([{k: v for k, v in x.items() if k != "per_class"} for x in results], indent=1))


if __name__ == "__main__":
    main()
