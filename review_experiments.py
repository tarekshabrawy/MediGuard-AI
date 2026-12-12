"""
MediGuard AI - extra ML experiments requested by the reviewer.

Run from the project folder (same place as train_model.py):
    python review_experiments.py

Outputs:
    evaluation_results/review_experiments.txt   (human-readable)
    evaluation_results/review_experiments.json  (all numbers, for the paper)

Experiments
  D   Dataset statistics (sensors, readings, label distribution)
  C   Condition model vs the rule baseline (same labels)
  E1  Anomaly detection on known anomaly types (RF vs Isolation Forest):
      confusion matrix, P, R, F1, FPR, FNR, ROC-AUC, PR-AUC, cost, per-type recall
  E2  Leave-one-anomaly-type-out: train on 6 types, test on the 7th (x7)
  E3  Unseen sensor: train on all sensors but one, test on the held-out sensor
"""
import json
import os
import random
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, average_precision_score,
                             confusion_matrix, f1_score, precision_recall_curve,
                             precision_score, recall_score, roc_auc_score,
                             roc_curve)
from sklearn.model_selection import train_test_split

import train_model as tm

SEED = 42
COST_FP, COST_FN = 1, 10           # a missed anomaly is 10x worse than a false alarm
MAX_TRAIN_NORMALS_E2_E3 = 300_000  # subsample normals in E2/E3 to keep run time reasonable
DATA_DIR = os.path.join("data", "zenodo_cold_storage")
PRE_DIR = os.path.join(DATA_DIR, "Preprocessed")
OUT_DIR = "evaluation_results"
FEATURES = [
    "temperature", "humidity", "temperature_change", "humidity_change",
    "rolling_temperature_mean", "rolling_humidity_mean",
    "rolling_temperature_std", "rolling_humidity_std",
    "temperature_slope", "humidity_slope",
]
TYPES = ["temp_spike", "hum_spike", "slow_drift", "stuck",
         "impossible_temp", "impossible_hum", "noisy"]
TYPE_NAMES = {
    "temp_spike": "Temperature spike", "hum_spike": "Humidity spike",
    "slow_drift": "Slow drift", "stuck": "Stuck sensor",
    "impossible_temp": "Impossible temperature",
    "impossible_hum": "Impossible humidity", "noisy": "Noisy readings",
}

LOG = []


def log(msg=""):
    print(msg, flush=True)
    LOG.append(str(msg))


def rf_model():
    return RandomForestClassifier(n_estimators=120, random_state=SEED, n_jobs=-1)


def make_anomalies(rows, fraction, types, rng_seed):
    """Copy a fraction of rows and turn each copy into an anomaly of a random type."""
    random.seed(rng_seed)
    k = max(1, int(len(rows) * fraction))
    chosen = random.sample(rows, min(k, len(rows)))
    out = []
    for r in chosen:
        at = random.choice(types)
        a = tm.generate_anomaly(r, at)
        a["anomaly_type"] = at
        out.append(a)
    return out


def metrics(y_true, y_pred, score=None):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    m = {
        "TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "accuracy": accuracy_score(y_true, y_pred),
        "FPR": fp / (fp + tn) if (fp + tn) else 0.0,
        "FNR": fn / (fn + tp) if (fn + tp) else 0.0,
        "cost": COST_FP * int(fp) + COST_FN * int(fn),
    }
    if score is not None and len(set(y_true)) > 1:
        m["roc_auc"] = roc_auc_score(y_true, score)
        m["pr_auc"] = average_precision_score(y_true, score)
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in m.items()}


def curve_points(y_true, score, n=200):
    """ROC and precision-recall curves, thinned to about n points each (for the paper's charts)."""
    fpr, tpr, _ = roc_curve(y_true, score)
    prec, rec, _ = precision_recall_curve(y_true, score)
    def thin(a, b):
        idx = np.unique(np.linspace(0, len(a) - 1, min(n, len(a))).astype(int))
        return [round(float(a[i]), 5) for i in idx], [round(float(b[i]), 5) for i in idx]
    fpr, tpr = thin(fpr, tpr)
    rec, prec = thin(rec, prec)
    return {"roc": {"fpr": fpr, "tpr": tpr}, "pr": {"recall": rec, "precision": prec}}


def chronological_split(ts_df):
    train, test = [], []
    for _, g in ts_df.groupby("sensor"):
        rec = g.to_dict("records")
        if len(rec) < 20:
            train.extend(rec)
            continue
        cut = int(len(rec) * 0.8)
        train.extend(rec[:cut])
        test.extend(rec[cut:])
    return train, test


def subsample(rows, n, seed):
    if len(rows) <= n:
        return rows
    random.seed(seed)
    return random.sample(rows, n)


def fit_rf(normals, anomalies):
    X = pd.DataFrame(normals + anomalies)[FEATURES]
    y = np.array([0] * len(normals) + [1] * len(anomalies))
    model = rf_model()
    model.fit(X, y)
    return model


def main():
    t0 = time.time()
    os.makedirs(OUT_DIR, exist_ok=True)
    results = {"seed": SEED, "cost_fp": COST_FP, "cost_fn": COST_FN}

    # ---------------- D: dataset ----------------
    log("=== D: Dataset ===")
    raw = tm.load_dataset_from_data_folder(DATA_DIR)
    if raw is None:
        raise SystemExit(f"Dataset not found in {DATA_DIR}")
    labels = raw.apply(lambda r: tm.label_by_cold_storage(r["temp_c"], r["humidity"]), axis=1)
    dist = labels.value_counts().to_dict()
    ts_df = tm.build_time_series_features(PRE_DIR, window_size=5)
    sensors = sorted(ts_df["sensor"].unique())
    results["dataset"] = {
        "readings": int(len(raw)), "windows": int(len(ts_df)),
        "sensor_files": len(sensors), "sensors": sensors,
        "label_distribution": {k: int(v) for k, v in dist.items()},
        "windows_per_sensor": {s: int(n) for s, n in ts_df["sensor"].value_counts().items()},
    }
    log(f"Readings: {len(raw)} | windows: {len(ts_df)} | sensor files: {len(sensors)}")
    log(f"Label distribution: {dist}")

    # ---------------- C: condition model vs rules ----------------
    log("\n=== C: Condition model vs rule baseline ===")
    data_df = tm.prepare_features_from_df(raw)
    X, y = data_df[tm.FEATURES], data_df["label"]
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=SEED, stratify=y)
    cond = RandomForestClassifier(n_estimators=120, random_state=SEED, n_jobs=-1).fit(X_tr, y_tr)
    t_inf = time.perf_counter()
    pred = cond.predict(X_te)
    rf_ms = (time.perf_counter() - t_inf) * 1000 / len(X_te)
    t_rule = time.perf_counter()
    rule_pred = [tm.label_by_cold_storage(t, h) for t, h in zip(X_te["temp_c"], X_te["humidity"])]
    rule_ms = (time.perf_counter() - t_rule) * 1000 / len(X_te)
    order = ["Normal", "Warning", "Critical"]
    results["condition"] = {
        "test_size": int(len(X_te)),
        "rf_accuracy": round(accuracy_score(y_te, pred), 4),
        "rule_accuracy": round(accuracy_score(y_te, rule_pred), 4),
        "rf_vs_rule_agreement": round(float(np.mean(np.array(pred) == np.array(rule_pred))), 4),
        "confusion_matrix_rf": confusion_matrix(y_te, pred, labels=order).tolist(),
        "labels_order": order,
        "rf_ms_per_reading_batch": round(rf_ms, 5),
        "rule_ms_per_reading": round(rule_ms, 5),
    }
    log(json.dumps(results["condition"], indent=1))

    # ---------------- E1: known anomaly types ----------------
    log("\n=== E1: Anomaly detection, known anomaly types ===")
    train_rows, test_rows = chronological_split(ts_df)
    tr_anom = make_anomalies(train_rows, 0.05, TYPES, SEED)
    te_anom = make_anomalies(test_rows, 0.10, TYPES, SEED + 1)
    rf = fit_rf(train_rows, tr_anom)
    X_te = pd.DataFrame(test_rows + te_anom)[FEATURES]
    y_te = np.array([0] * len(test_rows) + [1] * len(te_anom))
    rf_score = rf.predict_proba(X_te)[:, 1]
    rf_pred = (rf_score >= 0.5).astype(int)
    iso = IsolationForest(contamination=0.12, random_state=SEED, n_jobs=-1)
    iso.fit(pd.DataFrame(train_rows)[FEATURES])
    iso_score = -iso.score_samples(X_te)
    iso_pred = (iso.predict(X_te) == -1).astype(int)
    e1 = {
        "train": {"normal": len(train_rows), "anomaly": len(tr_anom)},
        "test": {"normal": len(test_rows), "anomaly": len(te_anom)},
        "random_forest": metrics(y_te, rf_pred, rf_score),
        "isolation_forest": metrics(y_te, iso_pred, iso_score),
        "curves": {"random_forest": curve_points(y_te, rf_score),
                   "isolation_forest": curve_points(y_te, iso_score)},
    }
    types_te = np.array([None] * len(test_rows) + [a["anomaly_type"] for a in te_anom])
    e1["per_type_recall_rf"] = {}
    for t in TYPES:
        mask = types_te == t
        e1["per_type_recall_rf"][t] = round(float(rf_pred[mask].mean()), 4) if mask.any() else None
    # threshold trade-off for the discussion (missed anomalies vs false alarms)
    e1["rf_threshold_tradeoff"] = {}
    for th in [0.5, 0.3, 0.2, 0.1]:
        p = (rf_score >= th).astype(int)
        mm = metrics(y_te, p)
        e1["rf_threshold_tradeoff"][str(th)] = {k: mm[k] for k in ["FP", "FN", "f1", "cost"]}
    importances = dict(zip(FEATURES, rf.feature_importances_))
    e1["rf_feature_importance"] = {k: round(float(v), 4) for k, v in sorted(importances.items(), key=lambda x: -x[1])}
    results["E1"] = e1
    log(json.dumps(e1, indent=1))

    # ---------------- E2: leave one anomaly type out ----------------
    log("\n=== E2: Leave-one-anomaly-type-out ===")
    tr_norm_sub = subsample(train_rows, MAX_TRAIN_NORMALS_E2_E3, SEED)
    e2 = {}
    for held in TYPES:
        seen = [t for t in TYPES if t != held]
        tr_a = make_anomalies(tr_norm_sub, 0.05, seen, SEED)
        te_a = make_anomalies(test_rows, 0.10, [held], SEED + 2)
        model = fit_rf(tr_norm_sub, tr_a)
        Xh = pd.DataFrame(test_rows + te_a)[FEATURES]
        yh = np.array([0] * len(test_rows) + [1] * len(te_a))
        sc = model.predict_proba(Xh)[:, 1]
        e2[held] = metrics(yh, (sc >= 0.5).astype(int), sc)
        log(f"{TYPE_NAMES[held]:24s} unseen recall={e2[held]['recall']:.3f}  F1={e2[held]['f1']:.3f}  FPR={e2[held]['FPR']:.4f}")
    results["E2"] = e2

    # ---------------- E3: unseen sensor ----------------
    log("\n=== E3: Unseen sensor ===")
    by_sensor = {s: g.to_dict("records") for s, g in ts_df.groupby("sensor")}
    e3 = {}
    for held in sensors:
        if len(by_sensor[held]) < 20:
            continue
        tr = [r for s, rows in by_sensor.items() if s != held for r in rows]
        tr = subsample(tr, MAX_TRAIN_NORMALS_E2_E3, SEED)
        te = by_sensor[held]
        model = fit_rf(tr, make_anomalies(tr, 0.05, TYPES, SEED))
        te_a = make_anomalies(te, 0.10, TYPES, SEED + 3)
        Xs = pd.DataFrame(te + te_a)[FEATURES]
        ys = np.array([0] * len(te) + [1] * len(te_a))
        sc = model.predict_proba(Xs)[:, 1]
        e3[held] = metrics(ys, (sc >= 0.5).astype(int), sc)
        log(f"{held:32s} F1={e3[held]['f1']:.3f}  recall={e3[held]['recall']:.3f}  FPR={e3[held]['FPR']:.4f}")
    f1s = [v["f1"] for v in e3.values()]
    results["E3"] = {"per_sensor": e3,
                     "mean_f1": round(float(np.mean(f1s)), 4) if f1s else None,
                     "sd_f1": round(float(np.std(f1s)), 4) if f1s else None}
    log(f"Unseen sensor F1: mean {results['E3']['mean_f1']} +/- {results['E3']['sd_f1']}")

    results["runtime_minutes"] = round((time.time() - t0) / 60, 1)
    with open(os.path.join(OUT_DIR, "review_experiments.json"), "w") as f:
        json.dump(results, f, indent=2)
    with open(os.path.join(OUT_DIR, "review_experiments.txt"), "w") as f:
        f.write("\n".join(LOG))
    log(f"\nDone in {results['runtime_minutes']} min. Results saved in {OUT_DIR}/")


if __name__ == "__main__":
    main()
