"""Explainable AI (XAI) for individual alerts.

Method: *group occlusion* (a model-agnostic local explanation, in the spirit of LIME/SHAP):
  1. Take the alert's feature vector x and the predicted class c.
  2. For each feature GROUP (timing, volume, login behaviour, ...), replace the group's
     features with the median value seen in benign traffic.
  3. The drop in P(c | x) is that group's contribution: "how much did this behaviour
     push the model towards calling it an attack?"
  4. Convert the top groups into plain English using templates + the real numbers.
"""
import numpy as np
from features import FEATURES, FEATURE_GROUPS

IDX = {f: i for i, f in enumerate(FEATURES)}

ATTACK_TITLE = {
    "ddos": "a flood of connection requests (possible DDoS)",
    "portscan": "systematic probing of many network doors (port scan)",
    "bruteforce": "repeated password guessing against a login service (brute force)",
    "c2_beacon": "robot-like 'phone home' traffic (possible malware command-and-control)",
    "exfiltration": "an unusually large upload to an outside destination (possible data theft)",
}
ACTION = {
    "ddos": "Rate-limit the source at the firewall and notify the network team.",
    "portscan": "Block the source host temporarily and check whether it is an authorised scanner.",
    "bruteforce": "Lock the targeted account, force a password reset and enable MFA.",
    "c2_beacon": "Isolate the computer from the network and start an endpoint malware scan.",
    "exfiltration": "Pause the transfer, isolate the device and contact the data owner to confirm.",
}


def group_contributions(rf, x, baseline, cls):
    ci = list(rf.classes_).index(cls)
    p0 = rf.predict_proba(x[None, :])[0, ci]
    out = {}
    for g, feats in FEATURE_GROUPS.items():
        xo = x.copy()
        for f in feats:
            xo[IDX[f]] = baseline[IDX[f]]
        out[g] = p0 - rf.predict_proba(xo[None, :])[0, ci]
    return p0, out


def _evidence(group, x, base):
    v = lambda n: x[IDX[n]]
    b = lambda n: base[IDX[n]]
    if group == "Timing regularity":
        if v("iat_cv") < 0.3:
            return (f"Connections occur every ~{v('iat_mean'):.1f}s with variation of only "
                    f"{v('iat_cv'):.2f} (normal traffic is irregular: ~{b('iat_cv'):.1f})")
        return (f"Connections arrive every ~{v('iat_mean'):.2f}s on average, much faster than the "
                f"normal ~{b('iat_mean'):.1f}s")
    if group == "Traffic volume":
        sent_mb = np.expm1(v("total_fwd_bytes_log")) / 1e6
        norm_mb = np.expm1(b("total_fwd_bytes_log")) / 1e6
        if v("n_flows") >= 3 * b("n_flows"):
            return f"{v('n_flows'):.0f} connections in 60 s (normal: ~{b('n_flows'):.0f})"
        if sent_mb >= 10 * max(norm_mb, 0.01):
            return f"≈{sent_mb:.1f} MB sent out in 60 s (normal: ~{norm_mb:.2f} MB)"
        return (f"Only small messages (~{v('mean_fwd_bytes'):.0f} bytes per connection vs "
                f"~{b('mean_fwd_bytes'):.0f} normally)")
    if group == "Target spread":
        return (f"Touched {v('n_unique_dst_port'):.0f} different ports on {v('n_unique_dst_ip'):.0f} "
                f"machine(s) (normal: ~{b('n_unique_dst_port'):.0f} ports)")
    if group == "Login behaviour":
        return (f"{v('auth_fail_ratio') * 100:.0f}% of login attempts failed "
                f"(normal: ~{b('auth_fail_ratio') * 100:.0f}%)")
    if group == "Connection flags":
        return (f"{v('syn_only_ratio') * 100:.0f}% of connections were never completed and "
                f"{v('rst_ratio') * 100:.0f}% were abruptly reset")
    if group == "Time of day":
        return (f"Activity at {int(v('hour')):02d}:00, outside normal working hours" if v("is_night")
                else f"Activity at {int(v('hour')):02d}:00")
    if v("bytes_cv") < 0.3:
        return f"Messages are almost identical in size (variation {v('bytes_cv'):.2f}) - typical of automated tools"
    return f"Connection durations/sizes are unusual (avg duration {v('mean_duration'):.1f}s)"


def explain_alert(rf, x, baseline, top_k=3):
    proba = rf.predict_proba(x[None, :])[0]
    cls = rf.classes_[proba.argmax()]
    if cls == "benign":
        return None
    p0, contrib = group_contributions(rf, x, baseline, cls)
    top = sorted(contrib.items(), key=lambda kv: -kv[1])[:top_k]
    top = [(g, c) for g, c in top if c > 0.01] or top[:1]
    lines = [f"ALERT — the system believes this host is performing {ATTACK_TITLE[cls]}.",
             f"Confidence: {p0 * 100:.0f}%.", "", "Why the system thinks so:"]
    for g, c in top:
        lines.append(f"  • [{g}] {_evidence(g, x, baseline)}  (influence {c * 100:+.0f} pts)")
    lines += ["", f"Recommended action: {ACTION[cls]}",
              "Note: this is a statistical judgement, not proof. An analyst should confirm "
              "before any irreversible action."]
    return dict(cls=cls, confidence=float(p0), contributions=contrib, text="\n".join(lines))
