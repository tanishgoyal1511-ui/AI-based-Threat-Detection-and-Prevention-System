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
title: "AI-Based Threat Detection and Prevention System for a Mid-Sized Company"
subtitle: "Capstone Project Design Report"
---

**Student:** Tanishq Goyal &nbsp;|&nbsp; **Roll No.:** 2401010299 &nbsp;|&nbsp; **Course:** B.Tech CSE (Core)
**Submission date:** 30 November 2026 &nbsp;|&nbsp; **Repository:** https://github.com/tanishgoyal1511-ui/AI-based-Threat-Detection-and-Prevention-System

> **Simple words used in this report**
>
> * **Attack / threat:** someone trying to break into or damage a computer system.
> * **Network traffic:** the data moving between computers. A **flow** is one connection between two computers.
> * **Detection:** noticing that an attack is happening.
> * **ML model:** a program that learns patterns from examples instead of being given fixed rules.
> * **Feature:** one measured fact about behaviour, for example "how many failed logins in one minute".
> * **False alarm (false positive):** the system raises an alert, but nothing bad is happening.
> * **XAI (explainable AI):** telling a person *why* the model raised an alert.
> * **Zero-day:** a new attack that nobody has seen before.

# 1. Executive Summary

**What this project is about.** I designed an AI system that finds and stops cyber attacks in a mid-sized company
(about 1,000 employees, 1,500 computers, and a small security team of 4 to 6 people).
The design covers the whole path: collecting data, finding attacks, raising alerts and responding.
I also built a working prototype of the detection part, the attack-on-the-model test and the explanation part.

**Goals.**

1. Find the five most important attacks quickly, so the team can act within minutes.
2. Recognise *known* attacks accurately, and flag *new or strange* behaviour for a human to check.
3. Keep false alarms low, so the security team still trusts the alerts.
4. Stay strong even when an attacker tries to trick the system.
5. Explain every alert in simple words, even for people who are not technical.
6. Protect employee privacy and follow data-protection law.

**Main design decisions.**

| # | Decision | Why |
|---|---|---|
| 1 | **Two models working together:** a Random Forest for known attacks, and an Isolation Forest (trained only on normal traffic) to catch strange behaviour | The first is accurate on attacks it has seen. The second can notice unusual things, but gives more false alarms |
| 2 | **Look at one computer for 60 seconds** instead of one packet at a time | Scans, password guessing and malware check-ins only show up as a *pattern over time* |
| 3 | **Start with tree models, add deep learning later** | Tree models work very well on table-like data, run fast and are easy to explain |
| 4 | **Safe actions are automatic; risky actions need a human** | A wrong automatic action (like cutting off the CEO's laptop) can cost more than a missed alert |
| 5 | **Train the model against tricks** (adversarial training) | In my test, a simple trick fooled the plain model on {pc0(ad['rf_undefended']['c2_beacon']['evasion_success'])} of malware check-in cases |
| 6 | **Every alert comes with a reason** | People must understand *why* before they act |
| 7 | **Privacy first:** only connection details, no message content, names hidden behind codes | Collecting less data means less risk for employees and the company |

**Main results of the prototype** (made-up *synthetic* data, {ds['test_windows']:,} test samples; see Section 5):
the Random Forest was correct **{pc(rf['accuracy'])}** of the time (macro-F1 **{rf['macro_f1']:.3f}**).
It raised a false alarm on only **{pc(rf['benign_false_positive_rate'])}** of normal samples and caught **{pc(rf['attack_detection_rate'])}** of attacks.
A trick-based attacker could hide **{pc0(ad['rf_undefended']['ALL']['evasion_success'])}** of attacks from the plain model.
After adversarial training this dropped to **{pc0(ad['rf_adv_trained']['ALL']['evasion_success'])}**, and normal accuracy hardly changed.

# 2. Threat Model

## 2.1 What we protect and who attacks

* **What we protect:** customer and employee data, company secrets, login systems, public websites and employee computers.
* **Who attacks:** (a) random attackers using automatic tools, (b) criminal groups (ransomware, data theft), (c) bad or hacked insiders.
* **Our limit:** the security team is small, so **a few good alerts are better than many noisy alerts**.
* **Standards used:** MITRE ATT&CK (a public list of attacker techniques) and the NIST Cybersecurity Framework.

## 2.2 Top-5 threats the system looks for

I ranked threats by *how likely* they are and *how much damage* they do. I also checked that each one leaves a
**visible pattern in network and login data**, because that is what an ML model can learn from.

| Rank | Threat | MITRE ID | Why it is in the top 5 | Pattern the model looks for |
|---|---|---|---|---|
| 1 | **Password attacks (brute force)** | T1110 | Stolen or guessed passwords are the most common way in. Many bigger attacks start here | Many failed logins in a short time on SSH, remote desktop or file sharing |
| 2 | **Malware "phoning home" (C2 beaconing)** | T1071 | Malware inside the network must contact its boss. Catching this early limits the damage | Connections at perfectly regular times, with small messages of the same size |
| 3 | **Data theft (exfiltration)** | T1041, T1048 | Huge business and legal damage. Often the final goal of an attack | Very large uploads to outside, especially at night |
| 4 | **Scanning (reconnaissance)** | T1046 | Attackers first "knock on many doors" to find a weak one. An early warning | Many different ports and machines touched, many half-open connections |
| 5 | **Flooding (DDoS)** | T1498 | Stops websites and services, so the company loses money | Extremely high number of connections with tiny packets |

## 2.3 Threats I did not put in the top 5 (and why)

| Threat | How it is handled |
|---|---|
| **Phishing emails** (T1566) | Very important, but found by reading *email content*, not network patterns. It is in the design as a data source and future work |
| **Ransomware (files being locked)** (T1486) | Best seen on the computer itself. The steps before it (scan, passwords, malware check-in) are already in my top 5 |
| **Zero-day attacks** | Nobody knows them in advance. The anomaly model tries to notice them |
| **Insider misuse** | Partly covered by the data-theft and night-time features. Full coverage needs tracking people more closely, which is a privacy problem (Section 8) |

## 2.4 Attacks on the AI model itself

The detector can also be attacked. Section 6 explains how: tricking it (evasion), feeding it bad training data (poisoning) and probing it to learn how it decides.

# 3. System Architecture

![The full pipeline. Boxes 1 to 5 find attacks. Boxes 6 to 8 respond and learn.](../results/fig_architecture.png)

## 3.1 Data collection (ingestion)

* **Where data comes from:** network records (NetFlow/Zeek), firewall and DNS logs, login logs, computer-security (EDR) events, email gateway logs and threat-intelligence feeds.
* **How it is moved and stored:** small collector programs send events to a queue (such as Apache Kafka). Raw data is kept in a data lake for later training and investigation.
* **Checks and privacy at the start:** check that data is correctly formatted, and **replace names with codes and remove message content** before saving.

## 3.2 Feature engineering

Events are grouped into **one record per computer per 60 seconds**, and turned into
{ds['n_features']} features (Section 4.2). The same code is used for training and for live use, so the model
sees the same kind of data in both places.

## 3.3 Detection models (ML and deep learning)

| Part | What it does | Status |
|---|---|---|
| Random Forest / boosted trees | Says "normal" or the name of the attack | **Built** |
| Isolation Forest (normal data only) | Flags behaviour that looks unusual, even for new attacks | **Built** |
| Autoencoder (deep learning) | Learns to rebuild normal traffic. A big error means "unusual" | Proposed |
| LSTM (deep learning on sequences) | Learns patterns across many minutes, like slow attacks | Proposed |
| Rules + threat-intel lists | Instantly blocks known bad addresses. Cheap and exact | Proposed |
| Risk scorer | Combines everything into one risk score | Simple version built |

**How the two built models work together.** If the Random Forest names an attack and is at least 50% sure, the alert carries that name.
If it is unsure, or the Isolation Forest finds the behaviour unusual, the alert is called *"unknown anomaly"* and goes to a
low-priority list for a person to check. So the combined system never finds *fewer* attacks than the forest alone.

## 3.4 Alerts

An alert goes to the security dashboard (SIEM/SOAR) with: attack type, risk score, confidence, a simple explanation (Section 7) and the evidence.
The importance of the alert depends on the risk score and how valuable the affected computer is.
Low-confidence and "unknown anomaly" alerts wait in a separate list, so they do not disturb the team.

## 3.5 Response (stopping the attack)

| Level | Examples | Who decides |
|---|---|---|
| **Automatic** (easy to undo, low risk) | Slow down a source, short firewall block, ask for extra login check (MFA) | The system. Everything is logged |
| **Needs human approval** (bigger impact) | Cut a computer off the network, disable an account, block a whole network | An analyst, after reading the explanation |
| **Long-term** | Fix software, change policy, train staff | Security team, after the incident |

## 3.6 Learning from feedback

When analysts say "real attack" or "false alarm", those answers become new training data. The models are retrained regularly.
We also watch for **drift** (traffic slowly changing over time), keep old model versions for rollback, and repeat adversarial training each time (Section 6).

# 4. Detection Strategy and Features

## 4.1 Which learning method for which attack

| Attack | Method | Why |
|---|---|---|
| DDoS, scan, password attack, malware check-in, data theft (known) | **Supervised learning:** Random Forest learns from labelled examples | We have examples. The attack name tells us which response to use |
| New or unknown behaviour | **Unsupervised learning:** Isolation Forest learns only what "normal" looks like | Needs no attack examples. It flags anything unlike normal |
| Slow, long attacks | **Deep learning on sequences** (proposed) | Can follow patterns over a longer time |

I chose tree models first because they work very well on table-style data, are fast, and are easier to explain (Grinsztajn et al., 2022).

## 4.2 Features I created, and why

| Group | Features | Why they help |
|---|---|---|
| **Timing** | `iat_mean`, `iat_std`, `iat_cv` (how much the gaps between connections vary) | People and normal apps are irregular (value around 1). Malware that checks in on a timer is very regular (value near 0) |
| **Volume** | number of connections, rate, bytes sent and received, bytes per connection, sent/received ratio | Floods have a huge number of connections. Data theft has a huge upload. Malware check-ins are tiny |
| **Spread** | number of different machines and ports touched | Scans touch many ports. Floods hit only one or two |
| **Logins** | share of login attempts, share of failed logins (ports 22, 3389, 445) | Password guessing makes many failures |
| **Connection flags** | share of half-open and reset connections | Common in floods and scans |
| **Time of day** | hour, is-night | Attacks and data theft often happen at night when few people watch |
| **Message shape** | how much message sizes vary, average duration | Automatic tools send nearly identical messages |

Two ideas matter most. **(1) Grouping into windows:** one connection looks harmless, but 300 connections in a minute do not.
**(2) Ratios and variation measures:** they let us compare computers of different sizes fairly. Log scaling stops very large numbers from dominating.

# 5. Prototype and Results

## 5.1 Data

Normally one would use a public dataset such as CIC-IDS2017 (Sharafaldin et al., 2018). It was not available offline here,
so I wrote a **generator of synthetic (made-up) company traffic** (`src/data_gen.py`) that copies the known behaviour of each attack.
It makes **{ds['n_flows']:,} connections** grouped into **{ds['n_windows']:,} samples** (one computer for 60 seconds).
70% is used for training ({ds['train_windows']:,}) and 30% for testing ({ds['test_windows']:,}).

![Number of samples per class](../results/fig_class_dist.png){{width=60%}}

To stop the problem from being too easy I added: (i) **normal activities that look suspicious** (update checks, nightly backups, approved security scanners),
(ii) **30% "slow and quiet" versions** of every attack, and (iii) **1.5% wrong labels**. My first version scored 100% on everything. That is a warning sign, not a success.

## 5.2 Random Forest results

Accuracy **{pc(rf['accuracy'])}**, macro-F1 **{rf['macro_f1']:.3f}**, false alarms on normal traffic **{pc(rf['benign_false_positive_rate'])}**, attacks caught **{pc(rf['attack_detection_rate'])}**.
(Precision = of the alerts raised, how many were right. Recall = of the real attacks, how many were found. F1 combines both.)

| Class | Precision | Recall | F1 | Test samples |
|---|---|---|---|---|
{per_class_rows}

![Confusion matrix: rows are the true class, columns are what the model said](../results/fig_confusion.png){{width=62%}}

**Which behaviours matter most?** I shuffled the values of one whole group at a time and measured how much the score dropped. A bigger drop means the group is more important.

| Feature group | Score drop when shuffled |
|---|---|
{gi_rows}

![Importance of each feature group](../results/fig_importance.png){{width=70%}}

*{top_group}* is on top, partly because it has the most features (eight). *Login behaviour* is second, which makes sense for password attacks.

## 5.3 Isolation Forest and the two models together

The Isolation Forest sees **only normal traffic during training** (when ranking all samples it separates attack from normal with ROC-AUC {iso['roc_auc']:.3f}; 1.0 would be perfect).
I set its alert level so that about 3% of normal traffic is flagged. On normal test samples it raised an alert **{pc(iso['benign_false_positive_rate'])}** of the time.

| Attack | Isolation Forest alone | Both models together |
|---|---|---|
{iso_rows}

Using both models raises false alarms on normal traffic from {pc(rf['benign_false_positive_rate'])} to **{pc(hy['benign_false_positive_rate'])}**.
That is why these alerts are called *"unknown anomaly"* and go to a low-priority list instead of causing automatic action.

**Where do the false alarms come from?** Almost all come from normal-but-unusual activity:

| Normal activity type | Share flagged |
|---|---|
| Ordinary user and app traffic | {pc(hy['false_alarm_rate_by_benign_type']['normal'])} |
| Software update and telemetry check-ins | {pc(hy['false_alarm_rate_by_benign_type']['heartbeat'])} |
| Nightly backups and big uploads | {pc(hy['false_alarm_rate_by_benign_type']['backup'])} |
| Approved security scanners | {pc(hy['false_alarm_rate_by_benign_type']['scanner_tool'])} |

This is useful: if we tell the system about the backup server and the approved scanner (and their schedules), most false alarms would disappear
without hurting real detections.

![Anomaly scores: normal vs attack](../results/fig_iforest.png){{width=62%}}

## 5.4 Test with "new" attacks (zero-day simulation)

For each attack, I trained the model **without any example of that attack**, then checked whether the unseen attack was still flagged.
(For the Random Forest, being labelled as a *different* attack also counts as "flagged", though the name is wrong.)

| Hidden attack | Random Forest (never saw it) | Isolation Forest | Both together |
|---|---|---|---|
{zd_rows}

![Detection of attacks that were hidden during training](../results/fig_zero_day.png){{width=68%}}

**Honest conclusion.** With a strict limit of about 3% false alarms, the Isolation Forest is **weak against new attacks**. It flags
{pc0(zd['portscan']['iforest_only'])} of unseen scans and {pc0(zd['ddos']['iforest_only'])} of floods, but only {pc0(zd['exfiltration']['iforest_only'])},
{pc0(zd['bruteforce']['iforest_only'])} and {pc0(zd['c2_beacon']['iforest_only'])} of data theft, password attacks and malware check-ins.
Slow and quiet attacks look normal on every single measurement, so a model that only knows "normal" cannot separate them.
The Random Forest bars look high only because it often calls a new attack by the name of a *similar known* attack (for example, a flood called a scan).
The alert fires, but with the wrong name and the wrong response.
So anomaly detection is a **safety net, not a replacement** for supervised models (Sommer & Paxson, 2010).
Section 9 lists ways to improve it.

# 6. Attacks on the AI System and How to Defend

## 6.1 How an attacker can beat the system

| Attack | What the attacker does | Result |
|---|---|---|
| **Evasion** (at detection time) | Changes behaviour to look normal: adds random delays, pads messages, works in office hours, completes handshakes, mixes in successful logins | The attack goes unnoticed |
| **Poisoning** (at training time) | Sends crafted traffic that gets learned as "normal", or flips labels | The model learns to ignore the attack |
| **Probing / model stealing** | Sends test traffic and watches what gets blocked | Learns the model's limits, then avoids them |
| **Alert flooding** | Causes many false alarms on purpose | The team gets tired and misses the real alert |

## 6.2 My experiment: an evasion attack

**The attacker.** It can only see "blocked" or "not blocked". For every attack sample, it tries
**{ad['queries_per_window']} different settings** of six "knobs": slow down (but keep at least 40% of attack strength), add random delay, pad messages,
move to daytime, mix in good logins, and complete handshakes (`src/adversarial.py`).
The attack **wins** if *any* setting is classified as normal.
The knobs change the features in a consistent way. This is an approximation in feature space, **not** a full attack on real network packets.

**The defence: adversarial training.** I took the tricked samples, gave them their *true* attack label ({ad['adversarial_training_samples_added']} samples), added them to the training data and retrained.
Then I attacked the new model with **new random settings** it had never seen.

| Attack | Caught without tricks | Tricked: RF | Tricked: both models | Tricked: RF + adv. training | Tricked: both + adv. training |
|---|---|---|---|---|---|
{ev_rows}

(Numbers show the share of attacks that were first caught but then hidden by the trick. Lower is better.)

![How often the attacker succeeded](../results/fig_evasion.png){{width=72%}}

**What I found.**

1. **Malware check-ins are easy to hide.** Adding random delays was enough, because the plain model leaned heavily on perfectly regular timing. Real attack tools have a "jitter" setting that does exactly this.
2. Attacks based on volume, spread or failed logins resisted these tricks, because hiding them means giving up most of their strength (my 40% limit). An attacker willing to go *much* slower is **not tested** here and would probably get through. Such slow attacks need longer-term detection.
3. **Adversarial training** reduced the overall success of the attacker from **{pc0(ad['rf_undefended']['ALL']['evasion_success'])} to {pc0(ad['rf_adv_trained']['ALL']['evasion_success'])}**. The cost was small: macro-F1 {rf['macro_f1']:.3f} → {ca['macro_f1']:.3f}, false alarms {pc(rf['benign_false_positive_rate'])} → {pc(ca['benign_false_positive_rate'])}.

**Warning.** The defence worked on *new settings of the same kinds of tricks*. An attacker with a **completely different method** is not covered. Adversarial training must be repeated as new tricks appear.

## 6.3 More ways to protect the model

* **Use different detectors:** the attacker must beat several models that fail in different ways.
* **Do not reveal the rules:** hide thresholds and limit feedback, so probing is slow.
* **Protect the training data:** control who can change it, review labels that shift the model a lot, and keep a "canary" set of known attacks that must always be detected.
* **Use hard-to-fake features:** prefer facts that cost the attacker something to change (like how much data really left) over easy ones (like one timing number).
* **Keep watching:** dashboards for alert rates and drift, and regular red-team tests against the detector.

# 7. Explainable AI (XAI): Explaining an Alert to a Non-Technical Person

## 7.1 Method

I use **group occlusion**. It is a simple method of the same family as LIME (Ribeiro et al., 2016) and SHAP (Lundberg & Lee, 2017). For one alert:

1. Take the attack name the model chose and how sure it is.
2. Replace one feature group (timing, volume, logins, and so on) with *normal* values.
3. See how much the model's confidence drops. A big drop means that group mattered a lot.
4. Turn the top groups into plain sentences using the real numbers and a "normal" comparison, and add a recommended action (`src/explain.py`).

I use groups, not single features, because related features move together, and because "login behaviour" means more to a manager than `auth_fail_ratio`.

## 7.2 Real example from the prototype

This alert was created for a real test sample (see `results/example_alerts.txt`):

```
{ALERT_C2}
```

**What I would say to a non-technical person (for example, a department head):**

> "Our monitoring system noticed that one computer in your department is contacting an outside server at almost perfectly regular times,
> with messages of nearly the same size, like it is following a timer. People do not use computers like that, but some malware does when it checks in for orders.
> The system is very sure, but this is a judgement, not proof. We suggest disconnecting that computer and scanning it. It should take about an hour,
> and we will back up your colleague's work first."

**Rules I follow for good explanations:** (i) say what happened in everyday words, (ii) show the evidence next to what is normal, (iii) say how sure we are and that it can be wrong,
(iv) suggest one clear action, (v) let a human decide on big actions.

## 7.3 Limits of the explanation

It shows what the *model* used, not what the attacker wanted. It can be confused by features that move together.
Detailed explanations could also help an attacker, so full details are for authorised staff and a simpler version is for everyone else.

# 8. Ethical and Privacy Concerns

**Main concern: watching employees and protecting their data.**
A system that studies who connects to what, when and how often is also a record of people's behaviour. Even without reading messages,
this data can show doctor visits, job hunting, union activity or personal relationships. The risks are:
**function creep** (data collected for security later used to judge performance), **fear and loss of trust** among staff, and **misuse by insiders** who have access to the data.

**How the design reduces these risks.**

| Principle | What we do |
|---|---|
| **Collect less** | Only connection details. No message content. Only the {ds['n_features']} features are kept for modelling |
| **Hide identities** | Replace user and computer names with codes. Only an authorised analyst can look up the real name, and only for a confirmed alert |
| **Limited purpose** | A written rule: this data is for security only, never for HR or performance reviews |
| **Limited storage time** | Raw logs are deleted after a short period. Summary features are kept longer |
| **Access control and logs** | Only certain roles can see data. Every name lookup and automatic action is recorded |
| **Be open** | Tell employees about the monitoring through a clear policy |
| **Check before launch** | Do a data protection impact assessment first |

**Laws** (please confirm with the company's legal team): in India, the **Digital Personal Data Protection Act, 2023** covers personal data. It expects a lawful purpose,
use only for that purpose, and reasonable security. If the company has people in the EU, the **GDPR** also applies: collect only what you need, do an impact assessment, and be careful with decisions made only by machines.

**Other ethical points.**

* **False alarms hurt real people:** a wrongly flagged employee or a wrongly disconnected computer. My two-model setup has {pc(hy['benign_false_positive_rate'])} false alarms, so risky actions need human review.
* **Fairness:** night-shift staff, remote workers and technical staff (who may scan networks or move big files for work) can look "unusual". Their alert rates should be checked for unfair patterns.
* **Responsibility:** automatic blocking needs a named owner, a way to appeal, and a record of what happened.

# 9. Limitations and Future Work

* **Synthetic data.** The results show that the *design works on data with a known pattern*. They **do not predict real-world accuracy**, which will be lower. It must be tested on real data or a public dataset (such as CIC-IDS2017).
* **Random split.** Real systems should be tested on *newer* data than they were trained on, because traffic changes over time.
* **Attack tested on features only.** The evasion test changes features, not real network packets.
* **Weak on quiet attacks.** The Isolation Forest struggles with slow and quiet attacks (Section 5.4). Better options: a separate baseline for each computer, autoencoders and sequence models.
* **Not built yet:** the deep-learning models, the phishing email classifier, the live streaming pipeline and the SOAR link are designed but not built.
* **Next steps:** test on CIC-IDS2017, use SHAP on the Random Forest, test poisoning attacks, learn from analyst feedback, and use costs of mistakes to choose thresholds.

# 10. Conclusion

I designed an AI system for finding and stopping attacks in a mid-sized company. It focuses on five threats that leave visible patterns in network data.
Two models work together, trained on features built from one-minute activity of each computer. On synthetic data it found known attacks with macro-F1 {rf['macro_f1']:.3f}.
The experiments also showed real weaknesses: timing-based detection is easy to trick, the anomaly model misses quiet attacks, and using both models adds false alarms.
Adversarial training, human approval for risky actions, simple explanations and privacy-first rules help to handle these weaknesses.
The main lesson is that a security model is a system that *attackers will study, employees will be affected by, and analysts must be able to trust*.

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

# Appendix A. How to run the project again

```
pip install -r requirements.txt
python src/run_all.py        # data -> features -> models -> attack test -> explanations (about 1-2 minutes)
python src/diagrams.py       # architecture picture
python report/build_report.py
```

Random seeds are fixed (`SEED = 42`), so you get the same numbers every time.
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
