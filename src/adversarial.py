"""Black-box evasion attack + adversarial-training defence.

Threat: an attacker who can only observe "was I blocked or not?" (label-only access) tries
Q different behavioural configurations ("knobs") and keeps whichever one slips through.

Knobs are applied consistently to the *engineered features* (a feature-space approximation of
what a real attacker could change in their tooling):

    s  rate scale     : slow the attack down            (kept >= 0.4 so the attack still works)
    j  timing jitter  : randomise beacon / request timing
    p  padding        : pad or randomise payload sizes
    d  daytime shift  : run the activity during office hours
    q  login dilution : interleave successful logins to hide failed ones
    r  handshake fix : complete TCP handshakes / avoid resets (fewer half-open flows)
"""
import numpy as np
from features import FEATURES

IDX = {f: i for i, f in enumerate(FEATURES)}


def sample_knobs(Q, rng):
    s = np.where(rng.random(Q) < 0.6, rng.uniform(0.4, 1.0, Q), 1.0)
    j = np.where(rng.random(Q) < 0.5, rng.uniform(0.0, 1.2, Q), 0.0)
    p = np.where(rng.random(Q) < 0.5, rng.uniform(0.0, 3.0, Q), 0.0)
    d = (rng.random(Q) < 0.5).astype(float)
    q = np.where(rng.random(Q) < 0.4, rng.uniform(0.0, 1.0, Q), 0.0)
    r = np.where(rng.random(Q) < 0.4, rng.uniform(0.0, 1.0, Q), 0.0)
    return np.stack([s, j, p, d, q, r], axis=1)


def apply_knobs(X, knobs):
    """X: (N, F) -> (N, Q, F) perturbed copies."""
    N, F = X.shape
    Q = knobs.shape[0]
    V = np.repeat(X[:, None, :], Q, axis=1).astype(float)
    s, j, p, d, q, r = (knobs[:, i][None, :] for i in range(6))
    g = lambda name: V[:, :, IDX[name]]

    # --- rate scale
    V[:, :, IDX["n_flows"]] = np.maximum(1, g("n_flows") * s)
    V[:, :, IDX["flow_rate"]] = g("flow_rate") * s
    V[:, :, IDX["n_unique_dst_port"]] = np.maximum(1, g("n_unique_dst_port") * s)
    for name in ("total_fwd_bytes_log", "total_bwd_bytes_log"):
        V[:, :, IDX[name]] = np.log1p(np.expm1(g(name)) * s)
    V[:, :, IDX["iat_mean"]] = g("iat_mean") / s
    V[:, :, IDX["iat_std"]] = g("iat_std") / s
    # --- jitter
    V[:, :, IDX["iat_cv"]] = g("iat_cv") + j
    V[:, :, IDX["iat_std"]] = g("iat_cv") * g("iat_mean")
    # --- padding
    V[:, :, IDX["mean_fwd_bytes"]] = g("mean_fwd_bytes") * (1 + p)
    V[:, :, IDX["mean_bwd_bytes"]] = g("mean_bwd_bytes") * (1 + p)
    V[:, :, IDX["total_fwd_bytes_log"]] = g("total_fwd_bytes_log") + np.log1p(p)
    V[:, :, IDX["bytes_cv"]] = g("bytes_cv") + 0.5 * p
    # --- daytime shift
    day = d == 1
    V[:, :, IDX["hour"]] = np.where(day, 13, g("hour"))
    V[:, :, IDX["is_night"]] = np.where(day, 0, g("is_night"))
    # --- login dilution
    V[:, :, IDX["auth_fail_ratio"]] = g("auth_fail_ratio") * (1 - 0.8 * q)
    # --- handshake fix
    V[:, :, IDX["syn_only_ratio"]] = g("syn_only_ratio") * (1 - r)
    V[:, :, IDX["rst_ratio"]] = g("rst_ratio") * (1 - r)
    # --- derived
    V[:, :, IDX["fwd_bwd_ratio_log"]] = g("total_fwd_bytes_log") - g("total_bwd_bytes_log")
    return V


def evade(detect_fn, X, knobs):
    """detect_fn: (M, F) -> bool array (True = detected).
    Returns (evaded[N], variants[N, Q, F], detected[N, Q])."""
    V = apply_knobs(X, knobs)
    N, Q, F = V.shape
    det = detect_fn(V.reshape(-1, F)).reshape(N, Q)
    return ~det.all(axis=1), V, det


def evasion_report(detect_fn, X, y, knobs):
    """Per attack class: baseline detection rate and evasion success among detected windows."""
    base = detect_fn(X)
    evaded_any, V, det = evade(detect_fn, X, knobs)
    rows = {}
    for c in sorted(set(y)):
        m = (y == c) & base
        rows[c] = dict(n=int((y == c).sum()),
                       baseline_detection=float(base[y == c].mean()),
                       evasion_success=float(evaded_any[m].mean()) if m.any() else float("nan"))
    m = base
    rows["ALL"] = dict(n=int(len(y)), baseline_detection=float(base.mean()),
                       evasion_success=float(evaded_any[m].mean()))
    return rows, V, det


def build_adversarial_training_set(detect_fn, X, y, knobs, per_window=2, rng=None):
    """For each training attack window keep up to `per_window` variants that fooled the model,
    labelled with their TRUE class (adversarial training)."""
    rng = rng or np.random.default_rng(0)
    _, V, det = evade(detect_fn, X, knobs)
    Xs, ys = [], []
    for i in range(len(X)):
        fooled = np.where(~det[i])[0]
        if len(fooled):
            pick = rng.choice(fooled, size=min(per_window, len(fooled)), replace=False)
            Xs.append(V[i, pick])
            ys.extend([y[i]] * len(pick))
    if not Xs:
        return np.empty((0, X.shape[1])), np.array([])
    return np.vstack(Xs), np.array(ys)
