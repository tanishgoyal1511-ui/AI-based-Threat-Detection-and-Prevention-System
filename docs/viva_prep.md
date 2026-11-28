# Viva Preparation: Likely Questions and Model Answers

Read the report once, run `python src/run_all.py` once, and open each file in `src/` so you can say "this is the function that does that".
Answers below are written so you can say them in your own words. **Do not memorise; understand the *why*.**

## 0. The 30-second pitch
"I designed an AI-based threat detection and prevention system for a mid-sized company. It watches network and login metadata, turns
60 seconds of each computer's activity into 22 behavioural features, and uses a Random Forest to name known attacks and an Isolation Forest to flag
unusual behaviour. I also attacked my own model with an evasion attack, defended it with adversarial training, and built an explanation module that
turns an alert into plain English. I used synthetic data, so the results show the design works, not real-world accuracy."

## 1. Project and design

**Q1. Why these five threats?**
Ranked by likelihood × impact *and* by whether they leave a measurable signal in network/auth metadata: credential attacks, C2 beaconing, exfiltration, scanning, DDoS (report §2.2). They also form a kill chain: scan → guess password → install malware → beacon → steal data.

**Q2. Why isn't phishing or ransomware in the top 5?**
Phishing is detected mainly from email content (NLP), not flow features. Ransomware encryption is best seen at the endpoint (EDR); the network steps before it (scan, credentials, C2) are in my top 5. Both are in the architecture as data sources / future work (§2.3).

**Q3. Walk me through the architecture.**
Sources → ingestion (Kafka, data lake, PII masking) → feature engineering (60 s windows) → detection (RF, IF, proposed autoencoder/LSTM, rules) → explainability → alerting (SIEM/SOAR) → tiered response → feedback loop with retraining and adversarial training. A governance layer covers privacy and oversight (diagram, §3).

**Q4. Where is the deep learning?**
Designed (autoencoder, LSTM) but not implemented in the prototype. I started with tree ensembles because they are strong on tabular data, fast, and easy to explain. I can say honestly what's built and what's proposed (table in §3.3).

**Q5. What is automatic and what needs a human?**
Reversible, low-impact actions (rate-limit, temporary block, step-up MFA) are automatic. High-impact actions (isolate a host, disable an account) need analyst approval, because a wrong automatic action can hurt the business more than a missed alert.

## 2. Features and models

**Q6. Why windows instead of individual packets/flows?**
A single connection looks innocent. A scan, brute-force or beacon is only visible as a *pattern* over many connections.

**Q7. Explain the most important features.**
`iat_cv` = std ÷ mean of gaps between connections: ≈ 1 for humans, near 0 for clock-driven beacons. `auth_fail_ratio` = failed ÷ attempted logins: high for brute force. `n_unique_dst_port` high for scans. Total outbound bytes and night-time flag for exfiltration. `syn_only_ratio` for floods/scans.

**Q8. Why Random Forest?**
Good on tabular data, no scaling needed, robust to noise, handles non-linear interactions, gives probabilities and supports explanation. Trade-off: less suited to raw sequences, where LSTM/transformers are better.

**Q9. Why Isolation Forest, and why train it on benign data only?**
It needs no attack labels, so it can flag attacks never seen before. It isolates points that are easy to separate with random splits; anomalies need fewer splits. Trained on benign only so "normal" is the reference.

**Q10. How did you set the anomaly threshold?**
On a *held-out* slice of benign data at a 3% false-alarm target. (Scores on the training slice are too optimistic, so calibrating there gives too lenient a threshold.)

**Q11. Your Random Forest got ~98%. Isn't that suspiciously high?**
My first version got 100% on every class, which I treated as a warning: the data was too easy. I added benign look-alikes (backups, update heartbeats, authorised scanners), 30% stealthy variants of each attack, and 1.5% label noise. It is still synthetic, so real-world performance will be lower; I would validate on CIC-IDS2017.

**Q12. Why macro-F1, not just accuracy?**
Benign windows are ~70% of the data, so accuracy can look good while missing rare attacks. Macro-F1 averages per-class F1 equally.

**Q13. Precision vs recall: which matters more here?**
Depends on the response. For automatic blocking, precision (avoid false alarms). For triage/alerting on severe threats like exfiltration, recall. That's why the hybrid routes uncertain cases to a low-priority queue.

## 3. Zero-day, false positives, limits

**Q14. Does the Isolation Forest catch zero-days?**
Honestly: only partly. At a strict 3% false-alarm budget it flags about two-thirds of unseen port scans but very few of the stealthy attacks (brute force, C2 beaconing ≈ 1%). It's a safety net, not a replacement. Improvements: per-host baselines, autoencoders, sequence models (§5.4, §9).

**Q15. Where do false positives come from?**
Almost entirely from legitimate-but-unusual activity: nightly backups and authorised vulnerability scanners (§5.3). Normal traffic and update heartbeats are rarely flagged. Fix: asset context/whitelisting with schedules.

**Q16. What are the main limitations?**
Synthetic data; random (not time-based) split; evasion tested in feature space not real packets; weak anomaly detection on stealthy attacks; DL/NLP/streaming only designed.

## 4. Adversarial ML

**Q17. How can an attacker compromise your system?**
Evasion (change behaviour to look benign), poisoning (corrupt training data/labels), model extraction (probe to learn the boundary), alert flooding (cause analyst fatigue). §6.1.

**Q18. Describe your experiment.**
Black-box, label-only attacker. For each attack window it tries 300 configurations of six knobs (slow down but keep ≥ 40% intensity, timing jitter, padding, daytime shift, login dilution, handshake completion). It succeeds if any configuration is classified benign. Result: the undefended model was evaded on about 20% of attack windows overall, and C2 beaconing ≈ 99% (jitter defeats timing regularity).

**Q19. What was your mitigation, and did it work?**
Adversarial training: add the variants that fooled the model, labelled with their true class, retrain. Then test against *new* random configurations. Evasion fell to ~0% with a small clean-data cost (macro-F1 0.971 → 0.968; benign FPR 0.4% → 0.7%).

**Q20. Is that proof it is robust?**
No. It generalised to new configurations from the *same family* of tactics. A different strategy (e.g., very slow campaigns) isn't covered. I'd repeat adversarial training as new techniques appear and use diverse detectors, rate-limited feedback, and red-teaming.

**Q21. How would you detect poisoning?**
Signed/access-controlled training data, review of samples that move the decision boundary, canary hold-out sets of known attacks that must always be detected, and drift/alert-rate monitoring.

## 5. XAI

**Q22. How does your explanation work?**
Group occlusion: replace one feature *group* (timing, volume, login…) with typical benign values and measure the drop in the predicted-attack probability. Biggest drops = most influential. Then templates turn them into sentences with real numbers and a "normal" comparison. Same family as LIME/SHAP.

**Q23. Why groups instead of single features?**
Features in a group are correlated (e.g., three timing features), so occluding one alone barely changes the prediction. Groups are also more meaningful to a manager.

**Q24. Explain an alert to a non-technical manager.**
"One computer is contacting an outside server at almost perfectly regular intervals, with messages of nearly identical size, like a timer. People don't browse that way; some malware does to check in for instructions. We're highly confident but it's a judgement, not proof. We recommend disconnecting and scanning it." (§7.2)

**Q25. Limits of your XAI?**
Explains what the model used, not the attacker's intent; can be misled by correlated features; detailed explanations can help attackers, so they're restricted to authorised staff.

## 6. Ethics and privacy

**Q26. Main ethical/privacy concern?**
Employee surveillance: metadata can reveal personal behaviour (health, job search, union activity). Risks: function creep, chilling effect, insider abuse. Mitigations: metadata only, pseudonymisation, purpose limitation (security only, never HR), retention limits, RBAC + audit logs, transparency, DPIA (§8).

**Q27. Which laws apply?**
In India, the Digital Personal Data Protection Act, 2023; GDPR if EU data subjects are involved. I would confirm specifics with legal counsel; I'm not giving legal advice.

**Q28. What if the system wrongly flags an employee?**
Tiered response with human review for high-impact actions, an appeal path, audit trail, and monitoring alert rates across groups (e.g., night-shift or technical staff) for bias.

## 7. Curveballs

* **"Why not just use rules/signatures?"** They're precise on known indicators but blind to new variants. I keep them in the design and add ML for behaviour.
* **"What would you do with real data?"** Time-based split, per-host baselines, cost-sensitive thresholds, SHAP on the RF, and validation on CIC-IDS2017 plus the enterprise's own traffic.
* **"What if I change one parameter in your code?"** Know `run_all.py`, `features.py` and the knobs in `adversarial.py` well enough to explain what changes.
* **"Did you write this yourself?"** Be ready to explain every file. If you used AI assistance, say so honestly and show you understand it. Run the code in front of them if asked.
