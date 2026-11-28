"""Builds report/Capstone_Report.md (+ PDF via pandoc/wkhtmltopdf) from results/metrics.json.

Run AFTER src/run_all.py and src/diagrams.py:
    python report/build_report.py
Every number in the report is read from results/metrics.json, so the report always matches the code.
"""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
M = json.load(open(ROOT / "results/metrics.json"))
ALERTS = (ROOT / "results/example_alerts.txt").read_text()
ALERT_C2 = ALERTS.split("=== Example alert for true class: bruteforce ===")[0].split("===\n", 1)[1].strip()

pc = lambda v: f"{100 * v:.1f}%"
pc0 = lambda v: f"{100 * v:.0f}%"
rf, iso, hy, zd, ad, ds = M["rf"], M["iforest"], M["hybrid"], M["zero_day"], M["adversarial"], M["dataset"]
ATT = ["ddos", "portscan", "bruteforce", "c2_beacon", "exfiltration"]
NICE = {"ddos": "DDoS flood", "portscan": "Port scan", "bruteforce": "Brute force",
        "c2_beacon": "C2 beaconing", "exfiltration": "Data exfiltration", "benign": "Benign"}

per_class_rows = "\n".join(
    f"| {NICE[c]} | {rf['per_class'][c]['precision']:.3f} | {rf['per_class'][c]['recall']:.3f} | "
    f"{rf['per_class'][c]['f1-score']:.3f} | {int(rf['per_class'][c]['support'])} |"
    for c in ["benign"] + ATT)
iso_rows = "\n".join(f"| {NICE[c]} | {pc0(iso['detection_rate_by_class'][c])} | {pc0(hy['detection_rate_by_class'][c])} |" for c in ATT)
zd_rows = "\n".join(f"| {NICE[c]} | {pc0(zd[c]['rf_only'])} | {pc0(zd[c]['iforest_only'])} | {pc0(zd[c]['hybrid'])} |" for c in ATT)
gi = M["group_importance"]
gi_rows = "\n".join(f"| {g} | {v:.3f} |" for g, v in gi.items())
ev = lambda key, c: pc0(ad[key][c]["evasion_success"])
ev_rows = "\n".join(
    f"| {NICE.get(c, 'All attacks')} | {pc0(ad['rf_undefended'][c]['baseline_detection'])} | "
    f"{ev('rf_undefended', c)} | {ev('hybrid_undefended', c)} | {ev('rf_adv_trained', c)} | {ev('hybrid_adv_trained', c)} |"
    for c in ATT + ["ALL"])
ca = ad["clean_after_adv_training"]
top_group = max(gi, key=gi.get)

REPORT = f"""---
title: "AI-Based Threat Detection and Prevention System for a Mid-Sized Enterprise"
subtitle: "Capstone Project Design Report"
---

**Student:** [Your Name] &nbsp;|&nbsp; **Roll No.:** [Your Roll No.] &nbsp;|&nbsp; **Course:** [Course Name]
**Submission date:** 30 November 2026 &nbsp;|&nbsp; **Repository:** [GitHub link]

# 1. Executive Summary

**Scope.** This report designs an AI-based Threat Detection and Prevention System (TDPS) for a
hypothetical mid-sized enterprise (about 1,000 employees, 1,500 endpoints, a hybrid on-premise/cloud
network, and a small security team of 4–6 analysts). The design covers the full path from raw logs to an
automated or human-approved response. A working prototype of the detection, adversarial-robustness and
explainability components accompanies the design and is included in the repository.

**Objectives.**

1. Detect the five highest-priority network and identity threats quickly enough to act within minutes.
2. Detect *known* attacks accurately and flag *unknown* behaviour for analyst review.
3. Keep false alarms low enough that analysts can trust and act on alerts.
4. Be robust to attackers who adapt to the detector (adversarial machine learning).
5. Explain every alert in plain language, including to non-technical stakeholders.
6. Respect employee privacy and applicable data-protection law.

**Key design decisions.**

| # | Decision | Reason |
|---|---|---|
| 1 | **Hybrid detection**: supervised Random Forest for known attacks + Isolation Forest (trained on benign traffic only) as a safety net | Supervised models are accurate on known attacks but blind to new ones; anomaly detectors cover the gap at the cost of more false alarms |
| 2 | **Host-window features** (one vector per host per 60 s) instead of single-packet features | Attacks such as scans, brute force and beaconing are visible only in *behaviour over time* |
| 3 | **Tree-based models first, deep learning as a planned extension** | Tree ensembles are strong on tabular data, cheap to run and easier to explain; autoencoder/LSTM models are added where sequence context matters |
| 4 | **Tiered response**: low-impact actions automatic, high-impact actions need human approval | A wrong automatic action (isolating a CEO's laptop) can cost more than a missed alert |
| 5 | **Adversarial training and defence in depth** | Evaluated below: a simple attacker evaded the undefended model on {pc0(ad['rf_undefended']['c2_beacon']['evasion_success'])} of beaconing windows |
| 6 | **Explanations attached to every alert** | Analysts and managers must understand *why* before acting |
| 7 | **Privacy-by-design**: metadata only, no payload content, pseudonymised identities | Data minimisation reduces legal and ethical risk |

**Prototype headline results** (synthetic data, {ds['test_windows']:,} held-out test windows; see Section 5 for caveats):
Random Forest accuracy **{pc(rf['accuracy'])}**, macro-F1 **{rf['macro_f1']:.3f}**, benign false-positive rate
**{pc(rf['benign_false_positive_rate'])}**, attack detection rate **{pc(rf['attack_detection_rate'])}**.
The undefended model was evaded by a black-box attacker on **{pc0(ad['rf_undefended']['ALL']['evasion_success'])}** of
attack windows; after adversarial training this fell to **{pc0(ad['rf_adv_trained']['ALL']['evasion_success'])}**
with only a small change in clean performance.

# 2. Threat Model

## 2.1 Assumptions and assets

* **Assets to protect:** customer and employee data, intellectual property, authentication systems (Active Directory/SSO), public-facing web services and employee endpoints.
* **Attacker profiles:** (a) opportunistic external attackers using automated tools; (b) organised criminals (ransomware, data theft); (c) malicious or compromised insiders.
* **Defender constraints:** a small team, so **alert quality matters more than alert volume**.
* **Frameworks used:** MITRE ATT&CK for naming behaviours; NIST Cybersecurity Framework (Detect / Respond functions) for structure.

## 2.2 Top-5 threats the system is designed to detect

Threats were ranked by *likelihood × impact*, and by whether they leave a **measurable behavioural signal in
network and authentication metadata** that an ML model can learn from.

| Rank | Threat | MITRE ATT&CK | Why it is in the top 5 | Main detection signal |
|---|---|---|---|---|
| 1 | **Credential attacks (brute force / credential stuffing)** | T1110 | Stolen or guessed credentials are the most common way into enterprises and the first step of ransomware and data-theft campaigns | High login-failure ratio, many attempts to SSH/RDP/SMB in a short window |
| 2 | **Command-and-control (C2) beaconing** | T1071 | Malware that has already got in must "phone home"; catching it early limits damage from ransomware and spyware | Machine-regular connection timing, uniform small messages |
| 3 | **Data exfiltration** | T1041, T1048 | Direct business, legal and reputational impact; the final goal of many intrusions and insider incidents | Very large outbound transfers, off-hours activity, high outbound/inbound ratio |
| 4 | **Reconnaissance / port scanning** | T1046 | Precedes lateral movement and exploitation; an early-warning signal | Many distinct destination ports/hosts, half-open and reset connections |
| 5 | **Denial of service (DDoS / flooding)** | T1498 | Directly interrupts revenue-generating services | Extreme connection rate, tiny packets, incomplete handshakes |

## 2.3 Threats considered but not in the top 5

| Threat | Why it is handled differently |
|---|---|
| **Phishing** (T1566) | Very important, but detected mainly from *email content and sender reputation* rather than network flow features. In the architecture it is covered by the email-gateway data source and an NLP classifier (future work); credential attacks in the top 5 capture its follow-on effect. |
| **Ransomware encryption** (T1486) | Best detected at the endpoint (EDR: mass file renames, entropy spikes). The network signals that precede it (C2, scanning, credential attacks) are in the top 5. |
| **Zero-day exploits / supply-chain compromise** | Cannot be named in advance; handled by the unsupervised anomaly detector. |
| **Insider misuse** | Partly covered by exfiltration and off-hours features; full coverage needs user-behaviour analytics, which raises privacy issues (Section 8). |

## 2.4 Adversary against the *model*

The detector is itself a target. Section 6 covers evasion (changing behaviour to look benign), poisoning
(corrupting training data or analyst labels) and model-extraction (probing to learn how the detector decides).

# 3. System Architecture

![End-to-end pipeline. Boxes 1–5 form the detection path, 6–8 the response and learning path.](../results/fig_architecture.png)

## 3.1 Data ingestion

* **Sources:** NetFlow/Zeek network metadata, firewall and DNS logs, authentication logs (AD, SSH, VPN), endpoint (EDR) events, email-gateway logs and threat-intelligence feeds.
* **Transport and storage:** lightweight collectors send events to a message queue (e.g., Apache Kafka) for buffering and replay; raw data lands in a data lake (Parquet) for retraining and investigations.
* **Quality and privacy at the door:** schema validation, time synchronisation, and **pseudonymisation of user identities and removal of payload content** before storage.

## 3.2 Feature engineering

Raw events are grouped into **one record per source host per 60-second window** and turned into
{ds['n_features']} behavioural features (Section 4.2). A streaming job (Spark/Flink) computes these windows
in near real time; the same code produces training features offline, which avoids *training/serving skew*.

## 3.3 ML/DL detection layer

| Component | Role | Status |
|---|---|---|
| Random Forest / gradient-boosted trees | Classifies windows into benign or a named attack type | **Implemented** |
| Isolation Forest (benign-only) | Flags statistically unusual behaviour, including unseen attacks | **Implemented** |
| Autoencoder (deep) | Learns to reconstruct normal traffic; high reconstruction error = anomaly | Proposed |
| LSTM / temporal model | Learns sequences across windows (slow campaigns, lateral movement) | Proposed |
| Rules + threat-intel matching | Instantly blocks known-bad indicators; cheap and precise | Proposed |
| Ensemble risk scorer | Combines the above into one risk score and priority | Hybrid rule implemented |

**Hybrid rule (implemented).** If the Random Forest names an attack with confidence ≥ 50%, the alert carries that
attack name. If the forest is unsure, or the Isolation Forest finds the window statistically unusual, the window is
raised as *"unknown anomaly"* for low-priority analyst triage. The hybrid therefore never detects less than the forest alone.

## 3.4 Alerting

Alerts are sent to the SIEM/SOAR platform with: attack type, risk score, confidence, the plain-language
explanation (Section 7) and the evidence windows. Severity is derived from the risk score and the criticality of
the affected asset. Low-confidence and "unknown anomaly" alerts go to a triage queue so that they do not interrupt analysts.

## 3.5 Response (prevention)

| Tier | Example actions | Who decides |
|---|---|---|
| **Automatic** (reversible, low impact) | Rate-limit a source, temporary firewall block, raise logging level, step-up MFA challenge | System, always logged |
| **Human-approved** (higher impact) | Isolate a host, disable an account, block a subnet | Analyst confirms using the explanation |
| **Strategic** | Patch, policy change, user training | Security team after incident review |

## 3.6 Feedback loop and operations

Analyst verdicts (true/false positive) become new labels. Models are retrained on a schedule, with **drift monitoring**
(feature distributions and alert rates), a **model registry** with rollback, and **adversarial training** (Section 6)
included in each retraining cycle.

# 4. Detection Strategy and Feature Engineering

## 4.1 Attack types and ML strategy

| Attack | Learning strategy | Why |
|---|---|---|
| DDoS, port scan, brute force, C2, exfiltration (known) | **Supervised multi-class classification** (Random Forest) | Labelled examples exist; classes have distinct behaviour; the named class directly selects the response playbook |
| New / unknown behaviour | **Unsupervised anomaly detection** (Isolation Forest on benign data only) | Needs no attack labels; flags what is *unlike normal* |
| Sequences and slow campaigns | **Deep sequence models** (LSTM / autoencoder), proposed | Capture time dependence the 60 s window cannot |

Tree ensembles were chosen as the first model family because they perform very well on tabular data of this type,
train and predict quickly, handle mixed feature scales without preprocessing and support explanation (Grinsztajn et al., 2022).

## 4.2 Engineered features and why

| Group | Features | Why they help |
|---|---|---|
| **Timing regularity** | `iat_mean`, `iat_std`, `iat_cv` (coefficient of variation of gaps between connections) | Humans and normal applications are irregular (cv ≈ 1); beacon malware is clock-driven (cv near 0) |
| **Traffic volume** | `n_flows`, `flow_rate`, total outbound/inbound bytes (log), mean bytes per connection, outbound/inbound ratio, packets per flow | Floods have extreme connection counts; exfiltration has extreme outbound volume; beacons have tiny messages |
| **Target spread** | `n_unique_dst_ip`, `n_unique_dst_port`, `unique_port_ratio` | Scans touch many ports; floods hit one or two |
| **Login behaviour** | `auth_flow_ratio`, `auth_fail_ratio` (failed ÷ attempted logins on ports 22/3389/445) | Password guessing produces many failures |
| **Connection flags** | `syn_only_ratio`, `rst_ratio` | Half-open and reset connections are typical of floods and scans |
| **Time of day** | `hour`, `is_night` | Exfiltration and intrusions favour off-hours, when few people are watching |
| **Payload shape** | `bytes_cv`, `mean_duration` | Automated tools send near-identical messages; transfers are long-lived |

Two engineering choices matter: **(1) aggregating over a window** turns individual connections, which look innocent
alone, into behaviour that is clearly suspicious; **(2) ratios and coefficients of variation** make features comparable across
hosts of different size and activity. Log transforms tame heavy-tailed byte counts.

# 5. Prototype Implementation and Evaluation

## 5.1 Data

Public datasets such as CIC-IDS2017 (Sharafaldin et al., 2018) are the standard choice, but they were
not available offline in the build environment, so the prototype uses a **synthetic enterprise traffic generator** (`src/data_gen.py`) whose
behaviour follows published descriptions of each attack. It produces **{ds['n_flows']:,} flows** grouped into
**{ds['n_windows']:,} host-windows** (70% / 30% stratified train/test split: {ds['train_windows']:,} / {ds['test_windows']:,}).

![Windows per class](../results/fig_class_dist.png){{width=60%}}

To avoid an artificially easy problem the generator includes (i) **benign look-alikes** (update heartbeats, nightly backups, authorised
vulnerability scanners), (ii) **30% stealthy "low-and-slow" variants** of every attack, and (iii) **1.5% label noise**. Without these, the
Random Forest scored 100% on every class, which is a warning sign rather than a success.

## 5.2 Random Forest (supervised)

Overall accuracy **{pc(rf['accuracy'])}**, macro-F1 **{rf['macro_f1']:.3f}**, benign false-positive rate **{pc(rf['benign_false_positive_rate'])}**, attack detection rate **{pc(rf['attack_detection_rate'])}**.

| Class | Precision | Recall | F1 | Test windows |
|---|---|---|---|---|
{per_class_rows}

![Confusion matrix](../results/fig_confusion.png){{width=62%}}

**What drives the decisions?** Shuffling a whole feature group at a time (features in a group are correlated, so shuffling one alone understates its value):

| Feature group | Drop in macro-F1 when shuffled |
|---|---|
{gi_rows}

![Group permutation importance](../results/fig_importance.png){{width=70%}}

*{top_group}* dominates, partly because it contains the most (eight) features. Login behaviour is the second most important group, as expected for brute force.

## 5.3 Isolation Forest and the hybrid

The Isolation Forest sees **only benign training data** (it separates attack from benign with ROC-AUC {iso['roc_auc']:.3f} when ranking all windows); its alert threshold is calibrated on a held-out slice of benign windows so that about 3% of benign traffic is flagged.
On benign test windows it raises an alert **{pc(iso['benign_false_positive_rate'])}** of the time.

| Attack | Isolation Forest alone | Hybrid (RF + IF) |
|---|---|---|
{iso_rows}

The hybrid raises benign false positives from {pc(rf['benign_false_positive_rate'])} to **{pc(hy['benign_false_positive_rate'])}**. This is why anomaly alerts are labelled
*"unknown anomaly"* and routed to a low-priority queue rather than triggering automatic action.

**Where do the false alarms come from?** Almost entirely from legitimate-but-unusual activity, not from ordinary traffic:

| Benign activity type | Share flagged by hybrid |
|---|---|
| Normal user/application traffic | {pc(hy['false_alarm_rate_by_benign_type']['normal'])} |
| Software-update / telemetry heartbeats | {pc(hy['false_alarm_rate_by_benign_type']['heartbeat'])} |
| Nightly backups and large uploads | {pc(hy['false_alarm_rate_by_benign_type']['backup'])} |
| Authorised vulnerability scanners | {pc(hy['false_alarm_rate_by_benign_type']['scanner_tool'])} |

This is useful operationally: adding **asset context** (a whitelist of the backup server and the approved scanner, with their schedules) would remove most
false alarms without touching real detections. It also shows why benign look-alikes must be present in training data.

![Anomaly scores](../results/fig_iforest.png){{width=62%}}

## 5.4 Zero-day simulation

For each attack in turn, the model was retrained **without any examples of that attack**, then asked whether the unseen attack is flagged as suspicious.
(For the Random Forest, "flagged" includes being labelled as a *different* attack, which is detection but wrong naming.)

| Held-out attack | RF (never saw it) | Isolation Forest | Hybrid |
|---|---|---|---|
{zd_rows}

![Zero-day simulation](../results/fig_zero_day.png){{width=68%}}

**Honest reading.** At a strict false-alarm budget of about 3% of benign traffic, the Isolation Forest is a **weak detector of unseen attacks**: it flags
{pc0(zd['portscan']['iforest_only'])} of unseen port scans, {pc0(zd['ddos']['iforest_only'])} of DDoS, and only {pc0(zd['exfiltration']['iforest_only'])},
{pc0(zd['bruteforce']['iforest_only'])} and {pc0(zd['c2_beacon']['iforest_only'])} of exfiltration, brute force and C2 beaconing. The stealthy attacks sit inside the normal range on any single feature, so a model
that only knows "normal" cannot separate them. The hybrid adds little over the Random Forest in this test. The RF-only bars look high for some classes only because an unseen attack is often
labelled as a *similar known* attack (for example, DDoS as port scan): the alert fires, but with the wrong name and playbook.
The practical lesson is that unsupervised anomaly detection is a **safety net, not a substitute for supervised models**, a well-known limitation of anomaly-based intrusion detection (Sommer & Paxson, 2010).
Section 9 lists improvements (per-host baselines, sequence models, a higher false-alarm budget for the triage queue).

# 6. Adversarial Attacks on the System and Mitigation

## 6.1 How adversaries can compromise the system

| Attack | What the attacker does | Effect |
|---|---|---|
| **Evasion** (test time) | Changes behaviour so malicious windows look benign: adds timing jitter, pads messages, works in office hours, completes handshakes, dilutes failed logins with valid ones | Attack goes undetected |
| **Poisoning** (training time) | Injects crafted traffic that is later labelled benign, or flips analyst labels | Model learns to ignore the attack; a backdoor |
| **Model extraction / probing** | Sends test traffic and watches which is blocked | Attacker learns the decision boundary and then evades |
| **Alert flooding** | Triggers many false positives on purpose | Analyst fatigue; real alert is missed |

## 6.2 Experiment: black-box evasion attack

**Attacker model.** Label-only access (the attacker only learns "blocked or not"). For every attack window, the attacker tries
**{ad['queries_per_window']} behavioural configurations** built from six knobs: slow down (but keep ≥ 40% of attack intensity), timing jitter, message padding, daytime shift,
login dilution and handshake completion (`src/adversarial.py`). The attack **succeeds** if *any* configuration is classified benign.
The knobs modify the engineered features consistently; this is a feature-space approximation of what real tooling could do, **not** a full traffic-level attack.

**Mitigation: adversarial training.** Variants that fooled the first model were added to the training set with their *true* label
({ad['adversarial_training_samples_added']} samples), and the forest was retrained. The defended model was then attacked with **new** random configurations it had never seen.

| Attack | Baseline detection | Evasion: RF | Evasion: Hybrid | Evasion: RF + adv. training | Evasion: Hybrid + adv. training |
|---|---|---|---|---|---|
{ev_rows}

(Evasion rate is measured among windows that were detected without any evasion attempt; lower is better.)

![Evasion results](../results/fig_evasion.png){{width=72%}}

**Findings.**

1. **C2 beaconing is trivially evaded** by adding timing jitter; the undefended forest relied heavily on timing regularity. This mirrors real attacker tooling, which commonly offers a "jitter" setting.
2. Volume-, spread- and login-based attacks resisted these knobs, because evading them means giving up most of the attack's effect (the ≥ 40% intensity limit). A patient attacker willing to slow down much further is **not** modelled and would probably get through; such "low-and-slow" campaigns need long-horizon detection.
3. **Adversarial training** brought the overall evasion rate from **{pc0(ad['rf_undefended']['ALL']['evasion_success'])} to {pc0(ad['rf_adv_trained']['ALL']['evasion_success'])}**. The cost on clean data was small: macro-F1 {rf['macro_f1']:.3f} → {ca['macro_f1']:.3f}, benign false-positive rate {pc(rf['benign_false_positive_rate'])} → {pc(ca['benign_false_positive_rate'])}.

**Caveat.** The defence generalised to *new random configurations from the same family of knobs*. An attacker using a **different strategy** is not covered, so adversarial training must be repeated as new evasion techniques appear.

## 6.3 Layered mitigations (beyond the experiment)

* **Diverse detectors**: the hybrid design means the attacker must beat several models with different weaknesses.
* **Hidden decision thresholds and rate-limited feedback**: do not tell outsiders which configuration was blocked, which slows probing.
* **Data integrity**: signed, access-controlled training data; label review for samples that move a decision boundary; hold-out "canary" attack sets to detect poisoning.
* **Robust features**: prefer features that are costly for the attacker to change (e.g., volume of data actually transferred) over easily faked ones (e.g., a single timing statistic).
* **Monitoring and retraining**: alert-rate and drift dashboards; red-team exercises run against the detector.

# 7. Explainable AI (XAI): Explaining an Alert to a Non-Technical Stakeholder

## 7.1 Method

The prototype uses **group occlusion**, a model-agnostic local explanation in the same family as LIME (Ribeiro et al., 2016) and SHAP (Lundberg & Lee, 2017). For an alert:

1. Take the predicted attack class and its probability.
2. Replace one feature **group** (timing, volume, login behaviour, …) with the *typical benign value*.
3. The drop in probability is that group's **influence** on the alert.
4. The top influences are translated into plain sentences, using the actual numbers and comparing them to what is normal, plus a recommended action (`src/explain.py`).

Groups are used rather than single features because related features move together, and because "login behaviour" means more to a manager than `auth_fail_ratio`.

## 7.2 Worked example (generated by the prototype)

The following alert was produced for a real test window from the prototype's output (`results/example_alerts.txt`):

```
{ALERT_C2}
```

**How this is communicated to a non-technical stakeholder (for example, a department head).**

> "Our monitoring system noticed that one computer in your department is contacting an outside server at almost perfectly regular intervals, with
> messages of nearly identical size, as if on a timer. People do not browse that way; some malware does, in order to check in for instructions. The system
> is highly confident, but it is a statistical judgement, not proof. We recommend temporarily disconnecting that computer and scanning it. This
> should take about an hour, and your colleague's work will be backed up first."

**Design principles:** (i) say what happened, in everyday language; (ii) give the evidence with a "normal" comparison; (iii) state the confidence and its limits;
(iv) recommend a concrete action; (v) keep the human in control of high-impact actions.

## 7.3 Limits of the explanation

Occlusion explains what the *model* relied on, not the attacker's real intent; it can be misled by correlated features; and explanations themselves can reveal how to evade
the model, so detailed explanations are shown to authorised staff and simplified for broad audiences.

# 8. Ethical and Privacy Concerns

**Primary concern: employee surveillance and the privacy of monitored data.**
A system that analyses who connects to what, when, and how often is effectively a record of employees' behaviour. Even without reading message
content, metadata can reveal health appointments, job searches, union activity or personal relationships. Risks include **function creep** (data collected for
security later used for performance management), **chilling effects** on employees, and **insider abuse** of the security team's own access.

**Mitigations built into the design.**

| Principle | Implementation |
|---|---|
| **Data minimisation** | Metadata only; no payload or message content; only the {ds['n_features']} behavioural features are retained for modelling |
| **Pseudonymisation** | User and host identities replaced with tokens; re-identification only by an authorised analyst for a confirmed alert |
| **Purpose limitation** | Written policy that detection data is used for security only, never HR or performance evaluation |
| **Retention limits** | Raw logs kept for a defined short period; aggregated features kept longer |
| **Access control and audit** | Role-based access; every de-pseudonymisation and every automated action is logged and reviewable |
| **Transparency** | Employees are informed through an acceptable-use and monitoring policy |
| **Impact assessment** | A data protection impact assessment before deployment |

**Legal context** (to be confirmed with the organisation's legal counsel): in India, the **Digital Personal Data Protection Act, 2023** governs
processing of digital personal data and expects lawful purpose, purpose limitation and reasonable security safeguards; if the enterprise has EU data subjects or staff, the
**GDPR** applies, including data minimisation, the DPIA requirement and restrictions on solely automated decisions with significant effects.

**Related ethical concerns.**

* **False positives have human costs**: a wrongly flagged employee or a wrongly isolated machine. The prototype's hybrid raises benign false positives to {pc(hy['benign_false_positive_rate'])}, which is a reason for tiered response and human review.
* **Bias**: traffic patterns of night-shift staff, remote workers or technical staff (who legitimately scan or move large files) look "unusual"; their alert rates should be monitored and the model audited for disproportionate flags.
* **Accountability**: automated blocking must have a named owner, an appeal path and an audit trail.

# 9. Limitations and Future Work

* **Synthetic data.** The prototype's numbers show that the *design works on data with known structure*; they **do not predict real-world performance**, which will be lower and must be measured on real or public benchmark data (e.g., CIC-IDS2017) and on the enterprise's own traffic.
* **Random split.** Windows are split randomly; real deployments need *time-based* validation to account for concept drift.
* **Feature-space adversary.** The evasion experiment perturbs features rather than real packets.
* **Weak anomaly detector on stealthy attacks** (Section 5.4); to be improved with per-host baselines, autoencoders and sequence models.
* **Not implemented:** the deep-learning models, phishing/NLP classifier, live streaming pipeline and SOAR integration are designed but not built.
* **Future work:** evaluation on CIC-IDS2017; SHAP for the Random Forest; poisoning experiments; online learning with analyst feedback; cost-sensitive thresholds.

# 10. Conclusion

The report designed an end-to-end AI-based threat detection and prevention system for a mid-sized enterprise, centred on five threats that leave
behavioural traces in network metadata. A hybrid of supervised and unsupervised models, trained on engineered host-window features, detected known attacks with a macro-F1 of {rf['macro_f1']:.3f} on
synthetic data, while the experiments exposed realistic weaknesses: timing-based detection is easy to evade, unsupervised anomaly detection struggles with stealthy attacks and the hybrid adds false alarms.
Adversarial training, tiered human-in-the-loop response, plain-language explanations and privacy-by-design controls address these weaknesses.
The design treats a security model as a system that *attackers will study, employees will be affected by and analysts must trust*.

# References

1. Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
2. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation Forest. *IEEE International Conference on Data Mining (ICDM)*.
3. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward generating a new intrusion detection dataset and intrusion traffic characterization. *ICISSP*.
4. Sommer, R., & Paxson, V. (2010). Outside the closed world: On using machine learning for network intrusion detection. *IEEE Symposium on Security and Privacy*.
5. Goodfellow, I., Shlens, J., & Szegedy, C. (2015). Explaining and harnessing adversarial examples. *ICLR*.
6. Biggio, B., & Roli, F. (2018). Wild patterns: Ten years after the rise of adversarial machine learning. *Pattern Recognition*, 84, 317–331.
7. Lundberg, S. M., & Lee, S.-I. (2017). A unified approach to interpreting model predictions. *NeurIPS*.
8. Ribeiro, M. T., Singh, S., & Guestrin, C. (2016). "Why should I trust you?": Explaining the predictions of any classifier. *KDD*.
9. Grinsztajn, L., Oyallon, E., & Varoquaux, G. (2022). Why do tree-based models still outperform deep learning on typical tabular data? *NeurIPS Datasets and Benchmarks*.
10. Pedregosa, F., et al. (2011). Scikit-learn: Machine learning in Python. *JMLR*, 12, 2825–2830.
11. MITRE. *ATT&CK knowledge base*. https://attack.mitre.org
12. NIST. *Cybersecurity Framework 2.0* (2024).
13. Regulation (EU) 2016/679 (General Data Protection Regulation).
14. Government of India. *Digital Personal Data Protection Act, 2023*.

# Appendix A. Reproducing the results

```
pip install -r requirements.txt
python src/run_all.py        # data -> features -> models -> adversarial -> XAI  (about 1-2 min)
python src/diagrams.py       # architecture figure
python report/build_report.py
```

Random seeds are fixed (`SEED = 42`), so the numbers in this report are reproducible.
"""

(ROOT / "report/Capstone_Report.md").write_text(REPORT, encoding="utf-8")
print("wrote report/Capstone_Report.md")

CSS = """
body{font-family:'DejaVu Sans',Arial,sans-serif;font-size:10.5pt;line-height:1.45;color:#1b1b1b;max-width:100%;}
h1{font-size:17pt;color:#12355b;border-bottom:2px solid #12355b;padding-bottom:3px;margin-top:26px;page-break-after:avoid;}
h2{font-size:13pt;color:#1f5a99;margin-top:18px;page-break-after:avoid;}
header h1.title{font-size:23pt;border:none;margin-bottom:0;text-align:center;}
p.subtitle{font-size:14pt;text-align:center;color:#555;margin-top:2px;}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:9pt;page-break-inside:auto;}
tr{page-break-inside:avoid;}
th{background:#12355b;color:#fff;padding:5px 6px;text-align:left;}
td{border:1px solid #c8c8c8;padding:4px 6px;vertical-align:top;}
tr:nth-child(even) td{background:#f4f7fb;}
img{max-width:100%;display:block;margin:8px auto;}
figure{margin:8px 0;page-break-inside:avoid;}
figcaption{font-size:9pt;color:#555;text-align:center;}
pre{background:#f1f1f1;border:1px solid #ccc;padding:8px;font-size:8.6pt;white-space:pre-wrap;}
code{font-size:9pt;background:#f1f1f1;padding:0 2px;}
blockquote{border-left:4px solid #1f5a99;margin:10px 0;padding:4px 12px;background:#f4f7fb;}
"""
(ROOT / "report/style.css").write_text(CSS)
# For the PDF build only, use absolute image paths (the saved .md keeps relative paths for GitHub).
tmp_md = ROOT / "report/_pdf_build.md"
tmp_md.write_text(REPORT.replace("../results/", f"{ROOT}/results/"), encoding="utf-8")
cmd = ["pandoc", str(tmp_md), "-o", str(ROOT / "report/Capstone_Report.pdf"),
       "--pdf-engine=wkhtmltopdf", "--pdf-engine-opt=--enable-local-file-access",
       "--pdf-engine-opt=--margin-top", "--pdf-engine-opt=16mm",
       "--pdf-engine-opt=--margin-bottom", "--pdf-engine-opt=16mm",
       "--pdf-engine-opt=--margin-left", "--pdf-engine-opt=15mm",
       "--pdf-engine-opt=--margin-right", "--pdf-engine-opt=15mm",
       "--pdf-engine-opt=--footer-center", "--pdf-engine-opt=Page [page] of [topage]",
       "--pdf-engine-opt=--footer-font-size", "--pdf-engine-opt=8",
       "-c", str(ROOT / "report/style.css"), "--standalone", "--metadata", "pagetitle=Capstone Report",
       f"--resource-path={ROOT}/report"]
r = subprocess.run(cmd, capture_output=True, text=True)
tmp_md.unlink(missing_ok=True)
print(r.stderr[-800:] if r.returncode else "wrote report/Capstone_Report.pdf")
