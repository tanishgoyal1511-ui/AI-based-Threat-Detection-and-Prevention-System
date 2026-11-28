# AI-Based Threat Detection and Prevention System (Capstone)

Design and working prototype of an AI/ML threat-detection system for a mid-sized enterprise.
**Full report:** [`report/Capstone_Report.pdf`](report/Capstone_Report.pdf) (Markdown version: [`report/Capstone_Report.md`](report/Capstone_Report.md))

> **Student:** [Your Name] · **Roll No.:** [Your Roll No.] · **Course:** [Course Name]

## What this project covers (maps to the capstone brief)

| Brief requirement | Where |
|---|---|
| Identify attack types and propose an AI/ML detection strategy | Report §2 (threat model), §4.1; `src/models.py` |
| Features engineered for the ML model, and why | Report §4.2; `src/features.py` |
| How adversarial attacks could compromise the system + one mitigation | Report §6; `src/adversarial.py` (evasion attack + adversarial training) |
| XAI to explain an alert to a non-technical stakeholder | Report §7; `src/explain.py`; `results/example_alerts.txt` |
| One ethical / privacy concern | Report §8 |
| Executive summary, threat model (top 5), system architecture | Report §1, §2, §3 |

## The five threats detected
Credential brute force · C2 beaconing · Data exfiltration · Port scanning (reconnaissance) · DDoS flooding

## Approach in one paragraph
Flow records are aggregated into **one feature vector per host per 60-second window** (22 behavioural features: timing regularity,
volume, target spread, login failures, connection flags, time of day, payload shape). A **Random Forest** names known attacks; an
**Isolation Forest** trained only on benign traffic acts as a safety net for unknown behaviour. A black-box **evasion attack** is
simulated against the model, then mitigated by **adversarial training**. Each alert is explained in plain English using
**group-occlusion XAI**.

## Quick start
```bash
pip install -r requirements.txt
python src/run_all.py          # ~1–2 min: data → features → models → adversarial → XAI; writes results/
python src/diagrams.py         # architecture figure
python report/build_report.py  # rebuilds the report from results/metrics.json (PDF needs pandoc + wkhtmltopdf)
```
All seeds are fixed (`SEED = 42`), so results are reproducible.

## Repository layout
```
src/
  data_gen.py      synthetic enterprise traffic generator (6 classes, benign look-alikes, stealth variants, label noise)
  features.py      flow records → 22 window-level features, feature groups
  models.py        Random Forest, Isolation Forest, hybrid decision rule
  adversarial.py   black-box evasion attack (6 attacker "knobs") + adversarial-training set builder
  explain.py       group-occlusion explanations → plain-English alert text
  run_all.py       runs everything, writes results/metrics.json and figures
  diagrams.py      architecture diagram
results/           metrics.json, example_alerts.txt, figures
report/            Capstone_Report.pdf / .md, build_report.py
docs/              viva_prep.md
```

## Headline results (synthetic data, 1,800 test windows)
See `results/metrics.json` and report §5–6. Random Forest: ~98% accuracy, macro-F1 ≈ 0.97, ~0.4% benign false-positive rate.
Undefended model evaded on ~20% of attack windows (C2 beaconing ≈ 99% evaded by timing jitter); ~0% after adversarial training.

## Honest limitations
* **Data is synthetic.** The numbers show the design works on data with known structure; they do **not** predict real-world accuracy.
  Next step: validate on a public benchmark such as CIC-IDS2017.
* Evasion experiment perturbs *features*, not real packets; the defence is shown against the same family of attacker tactics only.
* Isolation Forest is weak on stealthy attacks (report §5.4). Deep-learning models, phishing NLP and live streaming are designed but not implemented.
