"""Feature engineering: flow records -> one feature vector per (host, 60 s) window."""
import numpy as np
import pandas as pd
from data_gen import AUTH_PORTS, WINDOW_SEC

# Feature groups: used for explainability (explain.py) and for readability in the report.
FEATURE_GROUPS = {
    "Timing regularity": ["iat_mean", "iat_std", "iat_cv"],
    "Traffic volume": ["n_flows", "flow_rate", "total_fwd_bytes_log", "total_bwd_bytes_log",
                       "mean_fwd_bytes", "mean_bwd_bytes", "fwd_bwd_ratio_log", "pkts_per_flow"],
    "Target spread": ["n_unique_dst_ip", "n_unique_dst_port", "unique_port_ratio"],
    "Login behaviour": ["auth_flow_ratio", "auth_fail_ratio"],
    "Connection flags": ["syn_only_ratio", "rst_ratio"],
    "Time of day": ["hour", "is_night"],
    "Payload shape": ["bytes_cv", "mean_duration"],
}
FEATURES = [f for g in FEATURE_GROUPS.values() for f in g]


def build_features(flows: pd.DataFrame) -> pd.DataFrame:
    fl = flows.copy()
    fl["is_auth"] = fl["dst_port"].isin(AUTH_PORTS).astype(int)
    fl["pkts"] = fl["fwd_pkts"] + fl["bwd_pkts"]
    g = fl.groupby("window_id")

    f = pd.DataFrame(index=g.size().index)
    f["n_flows"] = g.size()
    f["flow_rate"] = f["n_flows"] / WINDOW_SEC
    f["n_unique_dst_ip"] = g["dst_ip"].nunique()
    f["n_unique_dst_port"] = g["dst_port"].nunique()
    f["unique_port_ratio"] = f["n_unique_dst_port"] / f["n_flows"]
    f["mean_duration"] = g["duration"].mean()
    fwd, bwd = g["fwd_bytes"].sum(), g["bwd_bytes"].sum()
    f["total_fwd_bytes_log"] = np.log1p(fwd)
    f["total_bwd_bytes_log"] = np.log1p(bwd)
    f["fwd_bwd_ratio_log"] = np.log1p(fwd) - np.log1p(bwd)
    f["mean_fwd_bytes"] = g["fwd_bytes"].mean()
    f["mean_bwd_bytes"] = g["bwd_bytes"].mean()
    f["bytes_cv"] = (g["fwd_bytes"].std().fillna(0) / (f["mean_fwd_bytes"] + 1))
    f["pkts_per_flow"] = g["pkts"].mean()
    f["syn_only_ratio"] = g["syn_only"].mean()
    f["rst_ratio"] = g["rst"].mean()
    f["auth_flow_ratio"] = g["is_auth"].mean()
    f["auth_fail_ratio"] = g["auth_fail"].sum() / g["is_auth"].sum().clip(lower=1)
    f["iat_mean"] = g["iat"].mean()
    f["iat_std"] = g["iat"].std().fillna(0)
    f["iat_cv"] = f["iat_std"] / (f["iat_mean"] + 1e-6)   # ~0 for machine-regular beacons
    hour = g["hour"].first()
    f["hour"] = hour
    f["is_night"] = ((hour < 6) | (hour >= 21)).astype(int)

    out = f[FEATURES].copy()
    out["label"] = g["label"].first()
    return out


if __name__ == "__main__":
    flows = pd.read_csv("data/flows.csv")
    feats = build_features(flows)
    feats.to_csv("data/features.csv")
    print(feats.shape)
    print(feats.groupby("label")[["n_flows", "iat_cv", "auth_fail_ratio", "n_unique_dst_port"]].median())
