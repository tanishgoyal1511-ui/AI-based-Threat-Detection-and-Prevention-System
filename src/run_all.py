"""Run the whole experiment: data -> features -> models -> evaluation -> adversarial -> XAI.

Usage (from the repo root):   python src/run_all.py
Outputs: results/metrics.json, results/example_alerts.txt, results/fig_*.png
"""
import json
import os
import sys
import warnings

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance
from sklearn.metrics import (classification_report, confusion_matrix, f1_score,
                             roc_auc_score)
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.dirname(__file__))
import adversarial as adv
from data_gen import CLASSES, generate
from explain import explain_alert
from features import FEATURES, build_features
from models import BENIGN, hybrid_predict, train_iforest, train_rf

warnings.filterwarnings("ignore")
SEED = 42
ATTACKS = [c for c in CLASSES if c != BENIGN]
os.makedirs("results", exist_ok=True)
os.makedirs("data", exist_ok=True)
M = {}  # all metrics land here

# ----------------------------------------------------------------------------- 1. data
print("[1/8] generating data + engineering features ...")
flows = generate(n_windows=6000, seed=SEED)
feats = build_features(flows)
M["dataset"] = dict(n_flows=int(len(flows)), n_windows=int(len(feats)), n_features=len(FEATURES),
                    windows_per_class=feats["label"].value_counts().to_dict())
X_all, y_all = feats[FEATURES].values, feats["label"].values
sub_all = flows.groupby("window_id")["sub"].first().reindex(feats.index).values   # benign sub-type
Xtr, Xte, ytr, yte, _, ste = train_test_split(X_all, y_all, sub_all, test_size=0.30,
                                              stratify=y_all, random_state=SEED)
M["dataset"]["train_windows"], M["dataset"]["test_windows"] = int(len(ytr)), int(len(yte))

# ----------------------------------------------------------------------------- 2. RF
print("[2/8] training Random Forest ...")
rf = train_rf(Xtr, ytr, seed=SEED)
pred = rf.predict(Xte)
rep = classification_report(yte, pred, output_dict=True, zero_division=0)
M["rf"] = dict(accuracy=rep["accuracy"], macro_f1=f1_score(yte, pred, average="macro"),
               per_class={c: {k: rep[c][k] for k in ("precision", "recall", "f1-score", "support")}
                          for c in CLASSES},
               benign_false_positive_rate=float((pred[yte == BENIGN] != BENIGN).mean()),
               attack_detection_rate=float((pred[yte != BENIGN] != BENIGN).mean()))
labels_order = CLASSES
cm = confusion_matrix(yte, pred, labels=labels_order)

# ----------------------------------------------------------------------------- 3. IF
print("[3/8] training Isolation Forest (benign only) ...")
iso, thr = train_iforest(Xtr[ytr == BENIGN], seed=SEED, benign_fpr=0.03)
sc = iso.score_samples(Xte)
is_attack = (yte != BENIGN).astype(int)
M["iforest"] = dict(roc_auc=float(roc_auc_score(is_attack, -sc)),
                    benign_false_positive_rate=float((sc[yte == BENIGN] < thr).mean()),
                    detection_rate_by_class={c: float((sc[yte == c] < thr).mean()) for c in ATTACKS})

# ----------------------------------------------------------------------------- 4. hybrid
hy_lab, hy_src = hybrid_predict(rf, iso, thr, Xte)
M["hybrid"] = dict(
    benign_false_positive_rate=float((hy_lab[yte == BENIGN] != BENIGN).mean()),
    attack_detection_rate=float((hy_lab[yte != BENIGN] != BENIGN).mean()),
    detection_rate_by_class={c: float((hy_lab[yte == c] != BENIGN).mean()) for c in ATTACKS},
    false_alarm_rate_by_benign_type={s: float((hy_lab[(yte == BENIGN) & (ste == s)] != BENIGN).mean())
                                     for s in ["normal", "heartbeat", "backup", "scanner_tool"]},
    share_caught_by_anomaly_net=float((hy_src[yte != BENIGN] == "anomaly_net").mean()))

# ----------------------------------------------------------------------------- 5. zero-day
print("[4/8] zero-day simulation (leave-one-attack-out) ...")
zd = {}
for c in ATTACKS:
    keep = ytr != c
    rf_z = train_rf(Xtr[keep], ytr[keep], seed=SEED, n_estimators=100)
    Xc = Xte[yte == c]
    rf_only = float((rf_z.predict(Xc) != BENIGN).mean())
    lab, _ = hybrid_predict(rf_z, iso, thr, Xc)
    zd[c] = dict(rf_only=rf_only, iforest_only=float((iso.score_samples(Xc) < thr).mean()),
                 hybrid=float((lab != BENIGN).mean()))
M["zero_day"] = zd

# ----------------------------------------------------------------------------- 6. importance
print("[5/8] group permutation importance ...")
from features import FEATURE_GROUPS
rng_pi = np.random.default_rng(SEED)
base_f1 = f1_score(yte, rf.predict(Xte), average="macro")
imp = {}
for gname, gf in FEATURE_GROUPS.items():
    cols = [FEATURES.index(f) for f in gf]
    drops = []
    for _ in range(5):
        Xp = Xte.copy()
        Xp[:, cols] = Xte[rng_pi.permutation(len(Xte))][:, cols]   # shuffle the whole group together
        drops.append(base_f1 - f1_score(yte, rf.predict(Xp), average="macro"))
    imp[gname] = float(np.mean(drops))
imp = pd.Series(imp).sort_values(ascending=False)
M["group_importance"] = imp.to_dict()

# ----------------------------------------------------------------------------- 7. adversarial
print("[6/8] adversarial evasion attack (this is the slow step) ...")
rf_detect = lambda Z: rf.predict(Z) != BENIGN
hy_detect = lambda Z: hybrid_predict(rf, iso, thr, Z)[0] != BENIGN
atk_mask = yte != BENIGN
Xa, ya = Xte[atk_mask], yte[atk_mask]
Q = 300
knobs_test = adv.sample_knobs(Q, np.random.default_rng(1))
ev_rf, _, _ = adv.evasion_report(rf_detect, Xa, ya, knobs_test)
ev_hy, _, _ = adv.evasion_report(hy_detect, Xa, ya, knobs_test)

print("[7/8] adversarial training defence ...")
tr_atk = ytr != BENIGN
knobs_train = adv.sample_knobs(150, np.random.default_rng(2))
Xadv, yadv = adv.build_adversarial_training_set(rf_detect, Xtr[tr_atk], ytr[tr_atk], knobs_train,
                                                per_window=2, rng=np.random.default_rng(3))
rf2 = train_rf(np.vstack([Xtr, Xadv]), np.concatenate([ytr, yadv]), seed=SEED)
rf2_detect = lambda Z: rf2.predict(Z) != BENIGN
hy2_detect = lambda Z: hybrid_predict(rf2, iso, thr, Z)[0] != BENIGN
knobs_fresh = adv.sample_knobs(Q, np.random.default_rng(4))   # attacker tries NEW configurations
ev_rf2, _, _ = adv.evasion_report(rf2_detect, Xa, ya, knobs_fresh)
ev_hy2, _, _ = adv.evasion_report(hy2_detect, Xa, ya, knobs_fresh)
pred2 = rf2.predict(Xte)
M["adversarial"] = dict(
    queries_per_window=Q, adversarial_training_samples_added=int(len(yadv)),
    rf_undefended=ev_rf, hybrid_undefended=ev_hy,
    rf_adv_trained=ev_rf2, hybrid_adv_trained=ev_hy2,
    clean_after_adv_training=dict(macro_f1=float(f1_score(yte, pred2, average="macro")),
                                  accuracy=float((pred2 == yte).mean()),
                                  benign_false_positive_rate=float((pred2[yte == BENIGN] != BENIGN).mean()),
                                  attack_detection_rate=float((pred2[yte != BENIGN] != BENIGN).mean())))

# ----------------------------------------------------------------------------- 8. XAI
print("[8/8] explaining example alerts ...")
baseline = np.median(Xtr[ytr == BENIGN], axis=0)
texts = []
for c in ["c2_beacon", "bruteforce", "exfiltration"]:
    idx = np.where((yte == c) & (pred == c))[0]
    if len(idx):
        ex = explain_alert(rf, Xte[idx[0]], baseline)
        texts.append(f"=== Example alert for true class: {c} ===\n{ex['text']}\n")
with open("results/example_alerts.txt", "w") as fh:
    fh.write("\n".join(texts))
M["example_alert_classes"] = ["c2_beacon", "bruteforce", "exfiltration"]

with open("results/metrics.json", "w") as fh:
    json.dump(M, fh, indent=2, default=float)

# ----------------------------------------------------------------------------- figures
plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
PAL = ["#4C78A8", "#E45756", "#F58518", "#72B7B2", "#B279A2", "#54A24B"]

fig, ax = plt.subplots(figsize=(6, 3.2))
vc = feats["label"].value_counts().reindex(CLASSES)
ax.bar(vc.index, vc.values, color=PAL)
ax.set_ylabel("Windows"); ax.set_title("Dataset: windows per class (60 s per host)")
plt.xticks(rotation=25, ha="right"); plt.tight_layout(); plt.savefig("results/fig_class_dist.png", dpi=160); plt.close()

fig, ax = plt.subplots(figsize=(5.6, 4.6))
cmn = cm / cm.sum(1, keepdims=True)
im = ax.imshow(cmn, cmap="Blues", vmin=0, vmax=1)
ax.set_xticks(range(6), CLASSES, rotation=35, ha="right"); ax.set_yticks(range(6), CLASSES)
for i in range(6):
    for j in range(6):
        ax.text(j, i, f"{cm[i, j]}", ha="center", va="center",
                color="white" if cmn[i, j] > 0.5 else "black", fontsize=8)
ax.set_xlabel("Predicted"); ax.set_ylabel("True"); ax.set_title("Random Forest confusion matrix (test)")
plt.tight_layout(); plt.savefig("results/fig_confusion.png", dpi=160); plt.close()

fig, ax = plt.subplots(figsize=(6, 3.4))
top = imp[::-1]
ax.barh(top.index, top.values, color="#4C78A8"); ax.set_xlabel("Drop in macro-F1 when the feature group is shuffled")
ax.set_title("Group permutation importance")
plt.tight_layout(); plt.savefig("results/fig_importance.png", dpi=160); plt.close()

fig, ax = plt.subplots(figsize=(6, 3.4))
ax.hist(sc[yte == BENIGN], bins=50, alpha=.7, label="benign", color="#4C78A8", density=True)
ax.hist(sc[yte != BENIGN], bins=50, alpha=.7, label="attack", color="#E45756", density=True)
ax.axvline(thr, color="k", ls="--", label="alert threshold")
ax.set_xlabel("Isolation Forest score (lower = more anomalous)"); ax.set_ylabel("Density")
ax.set_title(f"Anomaly detector (AUC = {M['iforest']['roc_auc']:.3f})"); ax.legend()
plt.tight_layout(); plt.savefig("results/fig_iforest.png", dpi=160); plt.close()

fig, ax = plt.subplots(figsize=(6.6, 3.5))
w = 0.27; xs = np.arange(len(ATTACKS))
ax.bar(xs - w, [zd[c]["rf_only"] for c in ATTACKS], w, label="RF (class never seen in training)", color="#B8B8B8")
ax.bar(xs, [zd[c]["iforest_only"] for c in ATTACKS], w, label="Isolation Forest (benign-only)", color="#F58518")
ax.bar(xs + w, [zd[c]["hybrid"] for c in ATTACKS], w, label="Hybrid", color="#54A24B")
ax.set_xticks(xs, ATTACKS, rotation=20); ax.set_ylim(0, 1.15); ax.set_ylabel("Fraction flagged as suspicious")
ax.set_title("Zero-day simulation: attack class removed from training"); ax.legend(fontsize=7.5, loc="upper right")
plt.tight_layout(); plt.savefig("results/fig_zero_day.png", dpi=160); plt.close()

fig, ax = plt.subplots(figsize=(7, 3.6))
series = [("RF (undefended)", ev_rf, "#E45756"), ("Hybrid (undefended)", ev_hy, "#F58518"),
          ("RF + adversarial training", ev_rf2, "#72B7B2"), ("Hybrid + adv. training", ev_hy2, "#54A24B")]
keys = ATTACKS + ["ALL"]; w = 0.2; xs = np.arange(len(keys))
for k, (nm, ev, col) in enumerate(series):
    ax.bar(xs + (k - 1.5) * w, [ev[c]["evasion_success"] for c in keys], w, label=nm, color=col)
ax.set_xticks(xs, keys, rotation=20); ax.set_ylim(0, 1.05)
ax.set_ylabel("Evasion success rate (lower is better)")
ax.set_title(f"Black-box evasion attack ({Q} attempts per attack window)"); ax.legend(fontsize=7.5, ncol=2)
plt.tight_layout(); plt.savefig("results/fig_evasion.png", dpi=160); plt.close()

print("done. metrics -> results/metrics.json")
print(json.dumps({k: M[k] for k in ("rf", "iforest", "hybrid")}, indent=1, default=float)[:1800])
