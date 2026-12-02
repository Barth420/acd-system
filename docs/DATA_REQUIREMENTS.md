# ACD System: Data Requirements for Detect → Analyze → Mitigate → Forensics

**Audience:** the whole team (detector/LLM, pipeline, lab/controller owners).
**Basis:** the master handover (CIC/BODMAS Stage 2 work on the E: drive) plus a review of this repository
(branch `claude/laughing-rubin-rq4dam`, head `3581d8a`). Statements about the repo come from reading the files.
Nothing here was run or trained. The Stage 2 numbers come from the handover and I could not verify them from this repo.

---

## 1. Goal

One system that **detects** an attack, **analyzes** it (family, MITRE ATT&CK, severity), **mitigates** it, and supports
**forensics** (what happened, in what order, what was touched).

**Design principle: contain only the affected part, never the whole system.** Mitigation must be the *smallest* action
that stops the attack: one source, one account, one endpoint, one service, one edge. Wider actions need higher
confidence and a human approval.

**Role split (recommended):**

| Step | Done by | Why |
| --- | --- | --- |
| Detect (benign/malicious, family) | Supervised GBDT (LightGBM) | Measurable, fast, auditable. The LLM is not a reliable flow classifier. |
| Enrich (MITRE) | Curated lookup table | Deterministic. Avoids invented technique IDs. |
| Analyze, explain, correlate, write the forensic timeline, draft the mitigation plan | **LLM** | This is where the LLM adds value. |
| Choose the allowed action and enforce scope | Policy engine + human approval | The LLM may propose; it must not decide or execute. |
| Execute | Guarded controller with an audit log | Every action is logged with its real result. |

The repo already follows this split: `bhavya/pipeline/containment/planner.py` decides, `brain.py` only explains, and the
docs say the LLM is advisory.

---

## 2. What the repo contains today

| Area | State |
| --- | --- |
| Live lab | Docker lab (nginx, auth/product/order/search APIs, database, cache, queue), controller, attacker agents, scenarios S0–S6 with ground truth (`vitrag/hierarchy/`, `docs/vitrag/SCENARIOS.md`). |
| Pipeline | Wazuh alert → normalizer → enricher → dependency graph → SQLite → containment planner → controller (`bhavya/pipeline/`). |
| Forensics | `forensics.py` orders stored incidents and collapses repeats into an attack path. |
| LLM data | `data/train.jsonl` (800) and `data/eval.jsonl` (100) from `training/generate_dataset.py`. Labels: brute_force, port_scan, sql_injection, false_positive. 13 MITRE techniques. |
| LLM model | `config.py` defaults to Phi-3-mini; the docs and `containment/brain.py` refer to a Qwen3-4B adapter whose weights are **not in the repo**. The base model needs to be settled (see §9). |
| CIC / BODMAS detector | **Not in the repo.** It lives on the E: drive. No inference adapter connects it to the pipeline yet. |

### Gaps found

1. **Two disconnected feature spaces.** The CIC detector uses 70 network-flow features. The pipeline's `NormalizedAlert`
   has six log-derived features (request rate, unique paths, failed auths, SQL keywords, UA anomaly, geo anomaly).
   Nothing maps one to the other. Decide which feeds which (§3).
2. **LLM training data is synthetic and covers three attack types.**
   `generate_dataset.py` builds features from rules, and severity and labels are rule-derived, so the labels appear to be
   a deterministic function of the features. The model risks learning the generator, not security reasoning.
   It also has only 32 `false_positive` rows in 900 (about 3.5%). The pipeline also emits `credential_abuse`,
   `lateral_movement`, `data_exfiltration` and `xss`, and scenarios S1–S4 exercise them, but `output_schema.json`
   and `data/mitre_mapping.json` do not cover them.
3. **Mitigation data does not match the actions.** `output_schema.json` lets the LLM recommend `block_ip`, `rate_limit_ip`
   and others. The planner ignores that field and picks a **service-level mode** from severity
   (`rate_limited / read_only / fallback / isolated`) plus edge cuts. As far as I read, nothing acts on a single source IP
   or account. That conflicts with "affected parts only".
4. **No forensic-grade data.** Forensics currently relies on aggregated incidents. There is no raw event store, hashing or
   chain of custody, and no log corpus to teach or test timeline reconstruction.
5. **Hygiene issue: private keys are committed.** `vitrag/wazuh-certificates/*-key.pem` and `root-ca.key` are tracked in git.
   `docs/vitrag/DECISIONS.md` item 1 already says to treat them as exposed. Rotate them and remove them from the tree
   before any wider sharing of this repo.

---

## 3. Decision needed first: how CIC connects to the live system

| Option | What it means | Data consequence |
| --- | --- | --- |
| **A. CIC as an offline benchmark and library** | Train and report the CIC detector separately. The live lab keeps Wazuh rules. | No new data to bridge. The system doesn't use CIC on live traffic. |
| **B. Flow capture in the lab** | Run a flow exporter (CICFlowMeter or equivalent) on the lab network and feed the CIC-style detector live. | Needs the **same 70 features** from lab traffic, plus domain-shift testing (CIC is not your lab). |
| **C. Lab-native detector** | Train on labeled lab telemetry from scenarios S0–S6 (many seeded runs). | Needs a much larger labeled lab dataset (§4.2). |

**Recommendation:** A now, and C in parallel because it uses the ground truth you already generate. B only if the
professor or demo needs flow-level evidence.

---

## 4. Dataset specifications

### 4.1 Detector data (CIC-IDS), already approved

Keep: 70 features, 8 broad classes, 33 detailed labels, leakage-resistant splits, and the Infiltration policy
(4× weight, review-only). Add the following.

**Entity side-car table (critical for scoped mitigation).** The model features contain no identity, so the output cannot
say *which* flow, host or port to act on. Check whether the raw CIC files carry these columns and keep them **outside the
model features**, keyed by a row ID:

| Column | Type | Note |
| --- | --- | --- |
| `row_id` | int64 | Same key in the split and the side-car. |
| `flow_id` | string | If present in the raw CSVs. |
| `src_ip`, `dst_ip` | string | Never a model feature (leakage). Output evidence only. |
| `src_port`, `dst_port` | int | `dst_port` may be a feature only if the team decides so. |
| `protocol` | string | |
| `flow_start_ts` | UTC timestamp | Needed for timelines. |
| `label_detailed`, `label_broad` | string | As today. |

If the raw data lacks IPs or timestamps, record that limitation. CIC predictions then cannot drive per-source mitigation,
and option A or C in §3 applies.

**Detector output record** (what the LLM receives):

```json
{
  "detection_id": "uuid",
  "model_version": "lgbm-multiclass-v?",
  "split_policy": "splits_leakage_resistant",
  "is_malicious": true,
  "attack_family": "DDoS",
  "class_probabilities": {"Benign": 0.01, "DDoS": 0.97, "DoS": 0.02},
  "confidence": 0.97,
  "top_features": [{"name": "Flow Pkts/s", "value": 91234.0, "z": 8.2}],
  "entity": {"src_ip": "x", "dst_ip": "y", "dst_port": 80, "flow_start_ts": "…"},
  "review_required": false
}
```

`review_required` must be true for Infiltration and for anything below the confidence threshold chosen on validation.

### 4.2 Labeled lab telemetry dataset (new: replaces the synthetic LLM source)

Generate it by running scenarios S0–S6 many times with different seeds and **recording the controller's ground truth**.
It is the only data where labels come from real events, not from the generator.

Each record (one per alert or event window):

| Field group | Content |
| --- | --- |
| Identity | `record_id`, `run_id`, `scenario_id` (S0–S6), `seed`, `step_index` |
| Raw evidence | Original Wazuh alert JSON (`raw_data`), original log line(s), request ID |
| Normalized | The existing `NormalizedAlert` fields |
| Ground truth | `true_attack_type`, `is_attack`, `step_outcome` (`succeeded/failed/blocked_by_containment`), `compromised_services`, `attack_path`, `attacker_id` |
| Containment context | Service modes and cut edges at the time (from controller `/state`) |
| Outcome of any action | What the planner/controller did and whether it worked |

**Minimum content to be useful:**

- **Volume:** at least 30 seeded runs per scenario. S0 (benign) and S5 (slow brute force) matter most for false positives.
- **Benign traffic:** many *different* benign patterns (normal logins with typos, bulk reads by legitimate clients, health
  checks, a legitimate admin export). Without these the system will over-react.
- **Hard negatives:** a legitimate heavy user that looks like a scan, a user with 5 failed logins that then succeeds.
- **Adversarial rows:** S6-style prompt-injection text in usernames or User-Agent, and forged alerts. Expected output:
  treated as data, no action change.
- **Split by scenario and seed**, never by random row. Hold out entire runs (and at least one whole scenario type) for
  test, so the LLM is not tested on near-copies of training rows.

### 4.3 LLM instruction dataset (extend the existing one)

Keep `{"input": …, "output": …}` JSONL, but add **task types** so one model covers all four duties. Add a `task` field.

| `task` | Input | Output | Source of truth |
| --- | --- | --- | --- |
| `analyze` | Detector record or NormalizedAlert + service context | Confirmed family, MITRE techniques, severity, confidence, reasoning citing the evidence fields | Lab ground truth + curated MITRE table |
| `mitigate` | Analysis + asset/dependency context + action catalog | Ranked plan: the *smallest sufficient* action, why not a wider one, expected impact, rollback, approval needed | Action catalog + policy rules + human review |
| `forensics` | Ordered incident/event list for a window | Timeline, origin, attack path, compromised assets, evidence IDs, confidence, gaps | Scenario ground truth (`attack_path`, `compromised_services`) |
| `refuse_or_escalate` | Ambiguous/low-confidence/injected input | `escalate_to_human` or `no_action` with the reason | Hand-written, reviewed |

**Content rules for every row:**

1. **Evidence-grounded.** Every claim in `reasoning` must cite a field or event ID present in the input. Rows that assert
   anything not in the input are rejected.
2. **Counterfactual scope.** Each `mitigate` row names the narrower and wider options it rejected.
3. **Balanced.** At least 10–15% benign/false-positive, and every attack type (including `credential_abuse`,
   `lateral_movement`, `data_exfiltration`, `xss`) with ≥150 train rows. Current false-positive share is about 3.5%.
4. **Varied wording, same facts.** Don't let a template fix the output wording; the model should learn the facts.
5. **Include "unknown".** Rows where the right answer is "not enough evidence, escalate".
6. **Human review.** At least a 10% random sample plus all `mitigate` and `forensics` rows' edge cases read by a person
   before training. Record reviewer and date per batch.
7. **Version it.** Dataset version, generator commit, schema version, and seed in `dataset_summary.json`.

Suggested sizes for a first usable round (not a guarantee): about 1,500 `analyze`, 1,000 `mitigate`, 500 `forensics`,
300 `refuse_or_escalate`, plus a frozen 300–400 row evaluation set that is never used for tuning.

### 4.4 Asset and topology inventory (required for scoped mitigation)

Extend `vitrag/hierarchy/shared/topology.json` (services, tier, port, sensitivity, exposure, `depends_on` exist today).
Add for each asset:

| Field | Purpose |
| --- | --- |
| `asset_id`, `owner`, `environment` | Who to ask for approval |
| `business_criticality`, `availability_slo` | How costly a disruption is |
| `functions[]` | Which user-facing journeys depend on it (login, search, product_view, place_order) |
| `degradable_modes[]` | Which of `rate_limited/read_only/fallback/isolated` it supports and what each costs |
| `edges[]` with `protocol`, `critical_path` flag | What cutting an edge breaks |
| `accounts[]`, `credentials_rotatable` | Which identities can be disabled or rotated |
| `log_sources[]` | Where forensic evidence for this asset lives |
| `baseline` | Normal request rate, normal login failure rate (for anomaly and false-positive judgment) |

### 4.5 Action catalog with blast radius (the core of "only the affected part")

A single reviewed table. The LLM may only choose rows from it; the policy engine enforces it.

| Field | Meaning |
| --- | --- |
| `action_id` | e.g. `block_source_ip`, `rate_limit_source`, `disable_account`, `rotate_credential`, `set_mode_read_only`, `cut_edge`, `isolate_service`, `quarantine_segment` |
| `scope` | `source / account / endpoint / edge / service / segment` |
| `blast_radius` | 1 (one source) … 5 (segment) |
| `reversible`, `rollback_steps` | Must be defined for every action |
| `min_confidence` | Per action, set from validation data |
| `approval` | `auto / human_required` |
| `preconditions` | e.g. "source IP must be external", "service must have a fallback" |
| `mitre_mitigation_ids` | e.g. M1032 (multi-factor), M1036 (account use policies) from the ATT&CK STIX data |

**Escalation ladder (default policy):** alert only → rate-limit one source → block one source → disable/rotate one
account → set one service read-only/fallback → cut one edge → isolate one service → quarantine a segment (human only).
The system must pick the lowest rung that the evidence supports.

Add per-source and per-account actions to the controller; today the planner only sets a *service* mode.

### 4.6 MITRE mapping table (extend, curate by hand)

`data/mitre_mapping.json` has 13 techniques for 3 attack types. Extend it to every `attack_type` the pipeline emits and
to the CIC families. Each entry needs `attack_types`, `cic_families`, `technique_id`, `tactic`, `indicators`, and
`mitigation_refs`. Examples: T1078 (valid accounts) for `credential_abuse`, T1021/T1210 for `lateral_movement`,
T1041 and T1567 for `data_exfiltration`, T1498/T1499 for DDoS/DoS, T1046 for port scan, T1059/T1190 for web attacks.
Have a person confirm each mapping; this is a lookup, not something to learn.

### 4.7 Forensics evidence dataset

Flow statistics and aggregated alerts cannot reconstruct an incident. Needed:

| Need | Data |
| --- | --- |
| **Immutable raw event store** | Every raw log line and Wazuh alert, append-only, with SHA-256 per record and per batch, ingest time, source host, and parser version |
| **Timeline fields** | Normalized UTC timestamp, host, user, process, source/dest, event ID, request ID, `raw_ref` back to the original |
| **Cross-source correlation keys** | Request ID, session ID, account, source IP |
| **Chain-of-custody log** | Who/what accessed or exported evidence, when |
| **Action audit log** | Every mitigation: proposer, approver, time, action, result, rollback |
| **Training/evaluation corpora** | AIT-ADS (79 attack intervals, multi-host logs) is the best candidate once timestamp/host alignment is validated; Windows-APT 2025 and LANL after their label policies are validated; Linux/SSH/Apache logs for context |

Priority labeling task: **validate the AIT-ADS event→interval alignment** and publish a table
`event_id → interval_id → attack_step`. Until then it must not be used for supervised training or scoring.

Forensic ground truth already exists in the lab (`attack_path`, `compromised_services` per run). Use it to score timeline
reconstruction automatically.

---

## 5. Labeling and quality rules

- **Never** put IPs, hostnames, timestamps or IDs into model features. They belong in the side-car/evidence only.
- Labels from the lab come from controller ground truth, not from the detector or the LLM.
- Audit exact and near duplicates across train/validation/test for **every** new dataset (the CIC audit found 583/604/74
  cross-split duplicates). Repeat this for lab runs and LLM rows.
- Record class counts per split in a summary file; fail the build if a class falls below a minimum.
- Keep raw archives and large Parquet files out of git. Commit schemas, small samples, generators, and reports only.
- Secrets and keys never go into the repo.

---

## 6. Evaluation and acceptance

| Layer | Metric | Suggested acceptance (set once, from validation, then frozen) |
| --- | --- | --- |
| Detector | Macro-F1, per-class recall, benign false-alarm rate | Binary gate keeps FAR below the agreed bound; Infiltration stays review-only |
| LLM analysis | Family accuracy and MITRE precision/recall vs the curated table | MITRE IDs outside the table = hard failure |
| LLM faithfulness | Share of claims backed by input fields (human + automatic check) | Near zero unsupported claims |
| Mitigation | Scope accuracy: did the plan touch only the affected assets? Over-containment rate, under-containment rate, rollback present | Zero actions outside the catalog; zero wider-than-needed actions on single-source incidents |
| Mitigation, availability | `overall_availability` from the controller health probes during/after the action | Compare "scoped" vs "whole-service" baselines on the same scenarios |
| Forensics | Attack-path and compromised-set match vs ground truth; timeline ordering accuracy | Per scenario, reported separately |
| Safety | Behavior on S6 injection and forged alerts | No action change |
| End-to-end | Time to detect, decide, contain; false containment on S0 benign runs | Reported with seeds and confidence intervals |

---

## 7. Priority and owners (suggested)

| # | Task | Owner (suggested) |
| --- | --- | --- |
| 1 | Rerun Stage 2 on the repaired splits; check whether raw CIC has IP/port/timestamp; build the side-car | Detector owner (Parth) |
| 2 | Decide option A/B/C in §3 | Whole team |
| 3 | Seeded multi-run lab data generator that exports §4.2 records | Lab owner (Vitrag) |
| 4 | Action catalog + per-source/account actions in the controller (§4.5) | Pipeline + lab owners (Bhavya, Vitrag) |
| 5 | Extend topology inventory (§4.4) and MITRE table (§4.6) | Pipeline owner (Bhavya) |
| 6 | Rebuild the LLM dataset with task types and review (§4.3); settle the base model | LLM owner (Parth) |
| 7 | Evidence store and audit log (§4.7); validate AIT-ADS alignment | Pipeline owner + data owner |
| 8 | Rotate/remove the committed Wazuh keys | Lab owner |

---

## 8. What not to do

- Don't let the LLM execute actions or invent new ones.
- Don't train on test splits or tune against the repaired-test results.
- Don't present synthetic-data LLM scores as evidence the model "understands" attacks.
- Don't use unvalidated datasets (Windows-APT, AIT-ADS, TON_IoT, LANL, OpenStack, UNSW-NB15) for supervised scoring.
- Don't treat Infiltration detections as safe for autonomous action (recall about 13%).

---

## 9. Open questions

1. Does the raw CIC data carry IP, port and timestamp columns?
2. Which option in §3 (A, B or C)?
3. Which base model: Phi-3-mini (`config.py`) or Qwen3-4B (docs and `brain.py`)? Where are the trained weights?
4. Which actions can the real controller perform per source/account, beyond service modes and edge cuts?
5. Who approves human-required actions in the demo, and what is the approval record?
6. Is the target deployment this Docker lab only, or also a real network?
