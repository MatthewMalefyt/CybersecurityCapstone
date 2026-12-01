"""
harness.py - shared helpers used by every notebook in the project.
Keeping them in ONE file guarantees every model (baseline or compressed) is measured the same way.
"""
import os, re, gc, json, time, tempfile
import numpy as np
import pandas as pd
import joblib, psutil
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

PROC_DIR     = "data/processed"
RESULTS_DIR  = "results"
SEEDS        = [42, 1, 2, 3, 4]                       # 5 seeds -> mean +/- std in the paper
NON_FEATURES = ["Label", "y", "source_file", "source_day"]
for _d in (PROC_DIR, RESULTS_DIR, "figures", "models", "data/pcap"):
    os.makedirs(_d, exist_ok=True)


# ------------------------------------------------------------------ data access
def load_clean():
    """Load the cleaned dataset (written by notebook 01) and the list of feature columns."""
    df = pd.read_parquet(f"{PROC_DIR}/clean.parquet")
    with open(f"{PROC_DIR}/feature_cols.json") as f:
        feature_cols = json.load(f)
    return df, feature_cols


def get_split(df, feature_cols, split, seed, cols=None, train_cap=None, test_cap=None):
    """
    Return numpy arrays for one saved split.
      split = "random" (70/15/15 random split) or "day" (train on training day, test on the other day)
      cols  = optional subset of feature columns (used for the feature-tier experiments)
      train_cap / test_cap = optionally subsample rows so experiments finish in reasonable time
    """
    cols = cols or feature_cols
    idx = np.load(f"{PROC_DIR}/split_{split}_seed{seed}.npz")
    rng = np.random.default_rng(seed)
    out = {}
    for part, cap in (("train", train_cap), ("val", None), ("test", test_cap)):
        rows = idx[part]
        if cap is not None and len(rows) > cap:
            rows = rng.choice(rows, cap, replace=False)
        sub = df.iloc[rows]
        out["X_" + part] = sub[cols].to_numpy(dtype=np.float32)
        out["y_" + part] = sub["y"].to_numpy(dtype=np.int64)
    return out


# ------------------------------------------------------------------ feature tiers
def assign_tier(col):
    """
    Group each CICFlowMeter feature by the KIND OF STATE a live extractor must keep to compute it.
      Tier 1 = simple per-flow counters (packet/byte counts, flag counts, header lengths, window sizes)
      Tier 2 = packet-length statistics (running min/max/mean/std of sizes)
      Tier 3 = timing statistics (timestamps, inter-arrival times, rates, duration)
      Tier 4 = active/idle periods and bulk-transfer detection (timeouts + extra state machines)
    """
    c = col.strip()
    if re.search(r"Active|Idle|Bulk", c):                                  return 4
    if re.search(r"IAT|Duration|/s$", c):                                  return 3
    if re.search(r"Packet Length|Segment Size|Average Packet Size", c):    return 2
    return 1


def tier_columns(feature_cols, max_tier):
    """All feature columns whose tier is <= max_tier (tiers are cumulative)."""
    return [c for c in feature_cols if assign_tier(c) <= max_tier]


# ------------------------------------------------------------------ detection quality
def detection_metrics(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy":  accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall":    recall_score(y_true, y_pred, zero_division=0),
        "f1":        f1_score(y_true, y_pred, zero_division=0),
        # False alarm rate = benign traffic wrongly flagged. It does NOT depend on how many
        # attack rows we sampled, so it is the safest headline metric for this project.
        "false_alarm_rate": fp / (fp + tn) if (fp + tn) > 0 else 0.0,
    }


# ------------------------------------------------------------------ resource cost
def set_single_thread(model):
    """Force INFERENCE onto one CPU thread (mimics a small device). Works for sklearn and XGBoost."""
    try:
        model.set_params(n_jobs=1)
    except Exception:
        pass                                   # e.g. Pipelines have no n_jobs parameter
    if hasattr(model, "get_booster"):
        model.get_booster().set_param({"nthread": 1})
    return model


def model_size_kb(obj, compress=0):
    """Serialized size in KB (joblib). compress>0 reports the size after zip-style compression."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".joblib") as tmp:
        path = tmp.name
    joblib.dump(obj, path, compress=compress)
    size = os.path.getsize(path) / 1024
    os.remove(path)
    return size


def measure_latency(predict_fn, X, n_samples=1000, seed=0):
    """Median and 99th-percentile time (ms) to classify ONE sample at a time."""
    n_samples = min(n_samples, len(X))
    idx = np.random.default_rng(seed).choice(len(X), n_samples, replace=False)
    for i in idx[:20]:                         # warm-up calls are not timed
        predict_fn(X[i:i + 1])
    times = []
    for i in idx:
        t0 = time.perf_counter()
        predict_fn(X[i:i + 1])
        times.append((time.perf_counter() - t0) * 1000)
    return float(np.median(times)), float(np.percentile(times, 99))


def measure_throughput(predict_fn, X, repeats=3):
    """Samples per second when predicting the whole array at once (best of N runs)."""
    best = 0.0
    for _ in range(repeats):
        t0 = time.perf_counter()
        predict_fn(X)
        best = max(best, len(X) / (time.perf_counter() - t0))
    return best


def measure_memory_delta_mb(predict_fn, X):
    """
    NOT USED IN THE PAPER. Change in process RSS around one inference call. RSS is dominated by allocator and
    interpreter behaviour, so this value is unreliable (often 0); model size is the memory measure used instead.
    """
    gc.collect()
    proc = psutil.Process(os.getpid())
    before = proc.memory_info().rss
    predict_fn(X)
    after = proc.memory_info().rss
    return max(0.0, (after - before) / 1e6)


def evaluate_model(name, family, technique, predict_fn, size_kb, X_test, y_test,
                   split="", seed=0, n_features=None, size_kb_zip=None, extra=None, n_latency=1000):
    """
    THE one function every model goes through. Returns a dict (one row of the results table).
      name       e.g. "XGB_n50_d4"             family    "RandomForest" | "XGBoost" | "MLP"
      technique  e.g. "baseline", "fewer trees", "distilled", "int8"
      predict_fn takes a 2-D float32 array and returns 0/1 predictions
    """
    y_pred = predict_fn(X_test)
    row = dict(model=name, family=family, technique=technique, split=split, seed=seed,
               n_features=n_features or X_test.shape[1], size_kb=size_kb, size_kb_zip=size_kb_zip)
    row.update(detection_metrics(y_test, y_pred))
    row["latency_median_ms"], row["latency_p99_ms"] = measure_latency(predict_fn, X_test, n_latency, seed)
    row["throughput_per_s"] = measure_throughput(predict_fn, X_test)
    row["mem_delta_mb"]     = measure_memory_delta_mb(predict_fn, X_test)
    if extra:
        row.update(extra)
    return row


def save_results(rows, name):
    """Write a list of result dicts to results/<name>.csv"""
    path = f"{RESULTS_DIR}/{name}.csv"
    pd.DataFrame(rows).to_csv(path, index=False)
    print(f"saved {len(rows)} rows -> {path}")
    return path


# ------------------------------------------------------------------ analysis helpers
def pareto_mask(cost, quality):
    """True for points NOT dominated by another point (lower-or-equal cost AND higher-or-equal quality)."""
    cost, quality = np.asarray(cost, float), np.asarray(quality, float)
    keep = np.ones(len(cost), dtype=bool)
    for i in range(len(cost)):
        dominated = (cost <= cost[i]) & (quality >= quality[i]) & ((cost < cost[i]) | (quality > quality[i]))
        if dominated.any():
            keep[i] = False
    return keep