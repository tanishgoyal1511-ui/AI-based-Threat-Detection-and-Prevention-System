"""Detection models.

1. Supervised multi-class Random Forest  -> recognises KNOWN attack types.
2. Isolation Forest trained on BENIGN only -> flags UNKNOWN / zero-day anomalies.
3. Hybrid rule: RF decision first, Isolation Forest as a safety net.
"""
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest

BENIGN = "benign"


def train_rf(X, y, seed=42, n_estimators=150):
    rf = RandomForestClassifier(n_estimators=n_estimators, min_samples_leaf=2,
                                class_weight="balanced", n_jobs=-1, random_state=seed)
    return rf.fit(X, y)


def train_iforest(X_benign, seed=42, benign_fpr=0.03, calib_share=0.25):
    """Fit on benign data only. The alert threshold is calibrated on a HELD-OUT slice of benign
    data (scores on the training slice are optimistically high, which would give too lenient a
    threshold and ~2x the intended false-positive rate on new data)."""
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(X_benign))
    n_cal = int(calib_share * len(idx))
    cal, fit = X_benign[idx[:n_cal]], X_benign[idx[n_cal:]]
    iso = IsolationForest(n_estimators=200, random_state=seed, n_jobs=-1).fit(fit)
    thr = np.quantile(iso.score_samples(cal), benign_fpr)  # lower score = more anomalous
    return iso, thr


def hybrid_predict(rf, iso, thr, X, min_conf=0.5):
    """Return (label, source). source in {'rf', 'anomaly', 'none'}."""
    proba = rf.predict_proba(X)
    classes = rf.classes_
    top = classes[proba.argmax(1)]
    conf = proba.max(1)
    rf_any = top != BENIGN
    rf_sure = rf_any & (conf >= min_conf)
    anomalous = iso.score_samples(X) < thr
    # confident RF verdict -> named attack; RF doubt or statistical oddity -> 'unknown_anomaly'
    # (low-priority analyst triage). Hybrid therefore never detects LESS than the RF alone.
    label = np.where(rf_sure, top, np.where(rf_any | anomalous, "unknown_anomaly", BENIGN))
    source = np.where(rf_sure, "rf", np.where(rf_any | anomalous, "anomaly_net", "none"))
    return label, source
