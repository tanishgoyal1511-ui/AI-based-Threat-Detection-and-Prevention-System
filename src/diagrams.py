"""Draws the system-architecture diagram used in the report -> results/fig_architecture.png"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

fig, ax = plt.subplots(figsize=(11, 5.6))
ax.set_xlim(0, 110); ax.set_ylim(0, 56); ax.axis("off")

def box(x, y, w, h, title, lines, color):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3,rounding_size=1.2",
                                fc=color, ec="#333", lw=1.1))
    ax.text(x + w / 2, y + h - 2.2, title, ha="center", va="top", fontsize=9.5, weight="bold")
    ax.text(x + w / 2, y + h - 5.6, "\n".join(lines), ha="center", va="top", fontsize=7.6, linespacing=1.35)

def arrow(x1, y1, x2, y2):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", lw=1.5, color="#333"))

W, H = 19.5, 24
box(1, 28, W, H, "1  Data sources", ["NetFlow / Zeek", "Firewall + DNS logs", "AD / SSH auth logs", "EDR endpoint events", "Email gateway", "Threat-intel feeds"], "#DCE9F7")
box(23, 28, W, H, "2  Ingestion", ["Collectors / agents", "Kafka message queue", "Schema + validation", "Data lake (Parquet)", "PII masking at source"], "#E3F2E1")
box(45, 28, W, H, "3  Feature engineering", ["60 s host windows", "Rate, spread, timing", "Login-failure ratios", "Payload shape, time-of-day", "Drift monitoring"], "#FFF1D6")
box(67, 28, W, H + 0, "4  Detection (ML / DL)", ["Random Forest / GBM  (known)", "Isolation Forest  (unknown)", "Autoencoder / LSTM (proposed)", "Rules + threat-intel match", "Ensemble risk score"], "#F9DCDC")
box(89, 28, 19.5, H, "5  Explainability", ["Group-occlusion / SHAP", "Plain-English narrative", "Top contributing", "behaviours + evidence", "Confidence score"], "#EBDDF3")
box(67, 2, W + 1, 22, "6  Alerting", ["SIEM / SOAR ticket", "Severity from risk score", "Low-conf. -> triage queue", "Analyst dashboard"], "#DDF1F1")
box(45, 2, W, 22, "7  Response", ["Auto: rate-limit, block IP", "Human-approved: isolate host,", "lock account, force MFA", "Playbooks + audit log"], "#FDE7D3")
box(23, 2, W, 22, "8  Feedback loop", ["Analyst verdicts = labels", "Scheduled retraining", "Adversarial training", "Model registry / rollback"], "#EEEEEE")
box(1, 2, W, 22, "Governance layer", ["Privacy-by-design (DPDP/GDPR)", "Retention limits, RBAC", "Bias + FP review", "Human oversight"], "#F4F4D0")
for x in (20.5, 42.5, 64.5, 86.5):
    arrow(x, 40, x + 2.5, 40)
arrow(98.5, 28, 80, 24.5)      # explain -> alert
arrow(67, 13, 64.5, 13)        # alert -> response
arrow(45, 13, 42.5, 13)        # response -> feedback
arrow(23, 13, 20.5, 13)        # feedback -> governance
ax.text(55, 54.5, "AI-based Threat Detection & Prevention System - end-to-end pipeline", ha="center", fontsize=11.5, weight="bold")
plt.tight_layout(); plt.savefig("results/fig_architecture.png", dpi=170); plt.close()
print("saved results/fig_architecture.png")
