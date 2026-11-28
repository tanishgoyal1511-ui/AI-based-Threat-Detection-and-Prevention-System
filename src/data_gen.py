"""
Synthetic enterprise network-flow generator.

Each *window* = one source host observed for 60 seconds. A window contains many
flows (connections). The window label is one of:

    benign, ddos, portscan, bruteforce, c2_beacon, exfiltration

The generator deliberately includes "benign confusers" (software-update
heartbeats, nightly backups, authorised vulnerability scanners) so the problem
is not trivially separable. Parameters are inspired by the behaviour described in
public datasets (CIC-IDS2017, MITRE ATT&CK) but the data is SYNTHETIC.
"""
import numpy as np
import pandas as pd

CLASSES = ["benign", "ddos", "portscan", "bruteforce", "c2_beacon", "exfiltration"]
WINDOW_SEC = 60
AUTH_PORTS = (22, 3389, 445)
_COMMON_PORTS = np.array([443, 80, 53, 445, 22, 993, 3389, 8080])
_COMMON_P = np.array([.45, .20, .15, .05, .03, .04, .02, .06])


def _hour(rng, night_prob):
    if rng.random() < night_prob:
        return int(rng.choice([0, 1, 2, 3, 4, 5, 22, 23]))
    return int(np.clip(rng.normal(13, 3), 7, 20))


def _flows(rng, label, wid):
    """Return a dict of arrays (one entry per flow) for a single window."""
    sub = None
    if label == "benign":
        sub = rng.choice(["normal", "heartbeat", "backup", "scanner_tool"],
                         p=[.87, .05, .05, .03])
        night = 0.15 if sub != "backup" else 0.7
        hour = _hour(rng, night)
        if sub == "normal":
            k = max(3, rng.poisson(18))
            ips = rng.integers(0, rng.integers(2, 9), k)
            ports = rng.choice(_COMMON_PORTS, k, p=_COMMON_P)
            dur = rng.lognormal(-0.7, 1.2, k)
            fp, bp = rng.poisson(12, k) + 1, rng.poisson(18, k) + 1
            fb = fp * rng.lognormal(5.0, 0.8, k)
            bb = bp * rng.lognormal(6.2, 0.8, k)
            syn = rng.random(k) < 0.02
            rst = rng.random(k) < 0.03
            iat = rng.exponential(WINDOW_SEC / k, k)
            fail_p = 0.05
        elif sub == "heartbeat":  # update checks / NTP / telemetry (looks like beaconing)
            k = int(rng.integers(6, 30))
            ips = np.zeros(k, int)
            ports = rng.choice([443, 80], k)
            dur = rng.lognormal(-1.0, 0.4, k)
            fp, bp = rng.poisson(4, k) + 1, rng.poisson(6, k) + 1
            fb = fp * rng.normal(150, 60, k).clip(40)
            bb = bp * rng.normal(300, 120, k).clip(40)
            syn = rng.random(k) < 0.02
            rst = rng.random(k) < 0.02
            iat = (WINDOW_SEC / k) * (1 + rng.normal(0, rng.uniform(0.08, 0.35), k)).clip(0.05)
            fail_p = 0.0
        elif sub == "backup":  # nightly backup / large upload (looks like exfiltration)
            k = int(rng.integers(3, 16))
            ips = np.zeros(k, int)
            ports = rng.choice([443, 22, 445], k)
            dur = rng.lognormal(2.0, 0.8, k)
            fp, bp = rng.poisson(900, k) + 10, rng.poisson(60, k) + 5
            fb = fp * rng.normal(1200, 150, k).clip(200)
            bb = bp * 60.0
            syn = rng.random(k) < 0.01
            rst = rng.random(k) < 0.02
            iat = rng.exponential(WINDOW_SEC / k, k)
            fail_p = 0.01
        else:  # authorised vulnerability scanner (looks like port scan)
            k = int(rng.integers(40, 160))
            ips = rng.integers(0, 4, k)
            ports = rng.integers(1, 10000, k)
            dur = rng.lognormal(-2.5, 0.6, k)
            fp, bp = rng.poisson(2, k) + 1, rng.poisson(1, k)
            fb, bb = fp * 70.0, bp * 70.0
            syn = rng.random(k) < 0.35
            rst = rng.random(k) < 0.20
            iat = rng.exponential(WINDOW_SEC / k, k)
            fail_p = 0.0
    elif label == "ddos":
        st = rng.random() < 0.30                      # low-and-slow variant
        hour = _hour(rng, 0.3)
        k = int(rng.integers(25, 90)) if st else int(rng.integers(120, 520))
        ips = rng.integers(0, 2, k)
        ports = rng.choice([80, 443], k)
        dur = rng.lognormal(-3.5, 0.7, k)
        fp, bp = rng.poisson(2, k) + 1, rng.poisson(0.6, k)
        fb, bb = fp * rng.normal(80, 20, k).clip(40), bp * 60.0
        syn = rng.random(k) < (rng.uniform(0.05, 0.3) if st else rng.uniform(0.35, 0.8))
        rst = rng.random(k) < 0.10
        iat = rng.exponential(WINDOW_SEC / k, k)
        fail_p = 0.0
    elif label == "portscan":
        st = rng.random() < 0.30
        hour = _hour(rng, 0.3)
        k = int(rng.integers(14, 45)) if st else int(rng.integers(50, 380))
        ips = rng.integers(0, int(rng.integers(1, 8)), k)
        ports = rng.integers(1, 65535, k)
        dur = rng.lognormal(-3.0, 0.6, k)
        fp, bp = rng.poisson(1.3, k) + 1, rng.poisson(0.4, k)
        fb, bb = fp * 60.0, bp * 60.0
        syn = rng.random(k) < (rng.uniform(0.1, 0.3) if st else rng.uniform(0.3, 0.7))
        rst = rng.random(k) < (rng.uniform(0.05, 0.15) if st else rng.uniform(0.12, 0.35))
        iat = rng.exponential(WINDOW_SEC / k, k)
        fail_p = 0.0
    elif label == "bruteforce":
        st = rng.random() < 0.30
        hour = _hour(rng, 0.35)
        k = int(rng.integers(6, 20)) if st else int(rng.integers(18, 160))
        ips = rng.integers(0, 2, k)
        ports = rng.choice([22, 3389, 445], k)
        dur = rng.lognormal(-0.8, 0.4, k)
        fp, bp = rng.poisson(11, k) + 1, rng.poisson(10, k) + 1
        fb, bb = fp * rng.lognormal(4.8, 0.3, k), bp * rng.lognormal(5.2, 0.3, k)
        syn = rng.random(k) < 0.03
        rst = rng.random(k) < 0.05
        iat = rng.exponential(WINDOW_SEC / k, k)
        fail_p = rng.uniform(0.2, 0.5) if st else rng.uniform(0.55, 0.97)
    elif label == "c2_beacon":
        st = rng.random() < 0.30
        hour = _hour(rng, 0.35)
        k = int(rng.integers(8, 45))
        ips = np.zeros(k, int)
        ports = rng.choice([443, 8080, 53], k)
        dur = rng.lognormal(-1.2, 0.3, k)
        fp, bp = rng.poisson(3, k) + 1, rng.poisson(4, k) + 1
        fb = rng.normal(300, 40, k).clip(60)
        bb = rng.normal(520, 120, k).clip(60)
        syn = rng.random(k) < 0.02
        rst = rng.random(k) < 0.02
        iat = (WINDOW_SEC / k) * (1 + rng.normal(0, rng.uniform(0.2, 0.45) if st else rng.uniform(0.02, 0.18), k)).clip(0.05)
        fail_p = 0.0
    elif label == "exfiltration":
        st = rng.random() < 0.30
        hour = _hour(rng, 0.25 if st else 0.7)
        k = int(rng.integers(3, 22))
        ips = rng.integers(0, 2, k)
        ports = rng.choice([443, 22, 21, 80], k)
        dur = rng.lognormal(2.2, 0.8, k)
        fb = rng.lognormal(rng.uniform(10.8, 12.0) if st else rng.uniform(12.3, 13.8), 0.9, k)
        fp = (fb / 1300).astype(int) + 1
        bp = rng.poisson(30, k) + 1
        bb = bp * 60.0
        syn = rng.random(k) < 0.01
        rst = rng.random(k) < 0.02
        iat = rng.exponential(WINDOW_SEC / k, k)
        fail_p = 0.0
    else:
        raise ValueError(label)

    is_auth = np.isin(ports, AUTH_PORTS)
    fail = (rng.random(k) < fail_p) & is_auth
    return dict(window_id=np.full(k, wid), label=np.full(k, label), sub=np.full(k, sub or ""),
                hour=np.full(k, hour), dst_ip=ips, dst_port=ports, duration=dur,
                fwd_pkts=fp, bwd_pkts=bp, fwd_bytes=fb, bwd_bytes=bb,
                syn_only=syn.astype(int), rst=rst.astype(int),
                auth_fail=fail.astype(int), iat=iat)


def generate(n_windows=6000, seed=42, attack_share=0.30, label_noise=0.015):
    rng = np.random.default_rng(seed)
    p = [1 - attack_share] + [attack_share / 5] * 5
    labels = rng.choice(CLASSES, n_windows, p=p)
    parts = []
    for i, lab in enumerate(labels):
        d = pd.DataFrame(_flows(rng, lab, i))
        if rng.random() < label_noise:                # imperfect ground truth
            d["label"] = rng.choice([c for c in CLASSES if c != lab])
        parts.append(d)
    return pd.concat(parts, ignore_index=True)


if __name__ == "__main__":
    df = generate()
    df.to_csv("data/flows.csv", index=False)
    print(df.shape, df.groupby("label").window_id.nunique().to_dict())
