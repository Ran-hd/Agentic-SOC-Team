# Cerberus — Agentic AI SOC System

**Cerberus** is a single-node Security Operations Center (SOC) prototype built as a Cybersecurity Final Year Project. It ingests [Zeek](https://zeek.org/) network logs into a transactional SQLite store, detects anomalous traffic via time-windowed graph analysis, learns clean per-device behavioral baselines, enriches alerts with specialized LLM agents, executes deterministic containment actions (dry-run, local simulated firewall, or OPNsense), and presents the complete evidence chain in a Flask analyst web UI.

> [!NOTE]
> Cerberus is an academic prototype designed to demonstrate an explainable, safe agentic SOC workflow—not a drop-in replacement for a production SIEM or SOAR platform. Deterministic collection, detection, and execution form the backbone; LLM agents are strictly limited to contextual reasoning and reporting and never directly modify firewall state.

---

## Table of Contents

- [Architecture & Pipeline Flow](#architecture--pipeline-flow)
- [Key Components](#key-components)
- [Repository Structure](#repository-structure)
- [Prerequisites & Installation](#prerequisites--installation)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [SQLite Architecture](#sqlite-architecture)
- [Live Mode & Catch-Up Semantics](#live-mode--catch-up-semantics)
- [Validation Dataset & Results](#validation-dataset--results)
- [Security & Secrets](#security--secrets)
- [Limitations & Future Work](#limitations--future-work)

---

## Architecture & Pipeline Flow

```text
Zeek logs (zeek_files/*.log)
  │
  ▼
collector.py               ──▶ SQLite: raw_events, collector_offsets, collector_checkpoints
  │
  ▼
graph_detector.py          ──▶ SQLite: detector_windows, alerts (+ network_graph.png)
  │
  ▼
baseline_builder.py        ──▶ SQLite: device_baselines (clean windows only)
  │
  ├──▶ baseline_llm_agent.py   ──▶ SQLite: baseline_findings
  ├──▶ knowledge_llm_agent.py  ──▶ SQLite: knowledge_findings
  └──▶ decision_llm_agent.py   ──▶ SQLite: decision_findings (verdict, severity, response)
         │
         ▼
response_executor.py       ──▶ SQLite: response_actions (dry-run / Simulated Firewall / OPNsense)
         │
         ▼
report_llm_agent.py        ──▶ SQLite: reports (+ reports/*.md, notifications/*.txt, SMTP email)
         │
         ▼
web_ui/app.py              ──▶ Flask Analyst Dashboard (http://127.0.0.1:5000)
```

All stages are orchestrated end-to-end by `soc_manager.py` and share `soc_events.db` (SQLite in WAL mode) as the single source of truth. Compatibility JSON/JSONL files are still exported for inspection, but pipeline stages read from SQLite.

---

## Key Components

| Component | Script | Role |
| --- | --- | --- |
| **Database Layer** | `soc_db.py` | Initializes the 12-table SQLite schema (`soc_events.db`) with WAL mode and foreign keys enabled. |
| **Zeek Collector** | `collector.py` | Spawns concurrent reader threads for `conn.log`, `dns.log`, `ssl.log`, `http.log`, and `files.log` plus a single writer thread. Tracks byte offsets and file generations (`collector_offsets`) to prevent duplicate ingestion across restarts/rotations and writes `collector_checkpoints` so downstream stages know when logs are caught up and flushed. |
| **Graph Detector** | `graph_detector.py` | Analyzes `raw_events` in finalized 5-minute windows (`300s` non-overlapping by default, configurable via `detector_config.json`). Builds a directed NetworkX communication graph, computes node and edge features (degree, weighted degree, unique ports/domains/user-agents, failed DNS ratio, byte volumes), exempts known infrastructure/local DNS noise, suppresses repeat alerts, and assigns a **priority score** (not final severity). Also renders `network_graph.png`. |
| **Baseline Builder** | `baseline_builder.py` | Builds per-device behavioral profiles from finalized windows. Excludes any window in which a node alerted so malicious traffic is never learned as normal. Assigns maturity labels: `learning` (<12 clean windows), `usable_limited` (≥12), and `mature` (≥288). |
| **Baseline LLM Agent** | `baseline_llm_agent.py` | Compares each unprocessed alert against that device's profile in `device_baselines` to determine whether the behavior is unusual for that specific host. |
| **Knowledge LLM Agent** | `knowledge_llm_agent.py` | Interprets the alert and recent related alert history using general cybersecurity knowledge (attack patterns vs. benign explanations), without relying on device baselines. |
| **Decision LLM Agent** | `decision_llm_agent.py` | Synthesizes detector evidence, baseline assessment, knowledge assessment, and related alert history (24h correlation window by default) with post-LLM calibration rules to output final `verdict`, `severity`, `confidence`, `notify_analyst`, and recommended `response_actions`. |
| **Response Executor** | `response_executor.py` | **Deterministic (non-LLM).** Evaluates `decision_findings` and handles `no_action`, `report_only`, `notify_analyst`, `block_ip`, `unblock_ip`, `quarantine_host`, and `block_domain`. Supports `dry_run` mode, the local simulated firewall API, or OPNsense firewall aliases. |
| **Simulated Firewall API** | `simulated_firewall_api.py` | Local Flask demo service (default port `5055`) exposing `/health`, `/blocked-hosts`, `/block-host`, `/unblock-host`, and `/reset`. Persists state to `simulated_firewall_state.json` and `simulated_firewall_actions.jsonl` without touching OS or real network firewalls. |
| **Report LLM Agent** | `report_llm_agent.py` | Generates Markdown incident reports (`reports/`), analyst notification texts (`notifications/`), and optional SMTP email notifications when `notification_required` is true. Falls back to deterministic templates if LLM calls fail or `mock` mode is selected. |
| **Pipeline Manager** | `soc_manager.py` | Coordinates `collector.py` and runs detector, baseline builder, LLM agents, executor, and reporter on a schedule (`live` or `once` mode). Skips AI/response/report stages when there are no new unprocessed alerts and marks alerts `processed_by_manager = 1` only after enabled downstream stages succeed. |
| **Web UI** | `web_ui/app.py` | Flask analyst workstation (`http://127.0.0.1:5000`) providing operational dashboards, pipeline controls, collector offset monitoring, window/alert inspection, interactive incident detail views, network graph view, device baselines, AI agent outputs, simulated firewall & response actions, rendered Markdown reports, masked configuration editing, logs, statistics charts, and a Demo Mode view. |
| **Reset Utility** | `reset_cerberus.py` | Clears `soc_events.db*`, JSONL exports, `reports/`, `notifications/`, `network_graph.png`, simulator state, and `web_ui/logs/*.log` while preserving `zeek_files/` and configuration files. |

---

## Repository Structure

```text
Agentic-SOC-Team/
├── soc_db.py                      # SQLite schema & connection helpers
├── collector.py                   # Multi-threaded Zeek log collector
├── graph_detector.py              # Windowed NetworkX graph anomaly detector
├── baseline_builder.py            # Clean-window per-device baseline builder
├── baseline_llm_agent.py          # Device baseline reasoning agent
├── knowledge_llm_agent.py         # Cyber knowledge reasoning agent
├── decision_llm_agent.py          # Final verdict & response decision agent
├── response_executor.py           # Deterministic containment executor
├── simulated_firewall_api.py      # Safe local demo firewall API (port 5055)
├── report_llm_agent.py            # Markdown report, notification & email generator
├── soc_manager.py                 # End-to-end pipeline orchestrator
├── reset_cerberus.py              # Runtime data & log cleanup helper
├── detector_config.json           # Detector window, scoring & network allowlist config
├── manager_config.example.json    # Template for manager_config.json
├── llm_config.example.json        # Template for llm_config.json
├── executor_config.example.json   # Template for executor_config.json
├── report_llm_config.example.json # Template for report_llm_config.json
├── zeek_files/                    # Active Zeek TSV logs (conn, dns, http, ssl, files)
├── web_ui/                        # Flask analyst dashboard, templates, static assets
│   ├── app.py
│   ├── templates/
│   └── static/
└── Cerberus_Report.pdf            # Project technical report
```

---

## Prerequisites & Installation

- **Python 3.9+** (standard library covers `sqlite3`, `urllib`, `smtplib`, `threading`, `ipaddress`, etc.)
- **Third-party Python packages:**
  - `networkx` and `matplotlib` — required by `graph_detector.py`
  - `flask` — required by `web_ui/app.py` and `simulated_firewall_api.py`
  - `markdown` *(optional)* — used by `web_ui/app.py` for rich HTML rendering of incident reports (falls back to a built-in renderer if not installed)

Install dependencies:

```bash
pip install flask networkx matplotlib markdown
```

---

## Quick Start

### 1. Initialize the SQLite database

```bash
python soc_db.py
```

### 2. Configure local settings (optional for mock/dry-run demo)

Out of the box, missing local config files fall back to safe defaults (`mock` rule-based LLM mode and `dry_run: true`). To use a real LLM provider, OPNsense, email alerts, or custom manager timings, either:

- Copy the `*.example.json` files to their local untracked names (`manager_config.json`, `llm_config.json`, `executor_config.json`, `report_llm_config.json`) and edit them, **or**
- Start the Web UI and configure everything through the **Configuration** page (secrets are masked automatically in the UI).

### 3. Run via the Web UI (recommended for demos)

```bash
cd web_ui
python app.py
```

Open `http://127.0.0.1:5000` in your browser, go to **Pipeline Control**, and start **Live Manager** or **Run Analysis Cycle**.

### 4. Or run via the CLI

Run the orchestrated pipeline:

```bash
python soc_manager.py
```

Or run individual stages manually for debugging:

```bash
python collector.py        # Continuous; stop with Ctrl+C
python graph_detector.py
python baseline_builder.py
python baseline_llm_agent.py
python knowledge_llm_agent.py
python decision_llm_agent.py
python response_executor.py
python report_llm_agent.py
```

### 5. Simulated Firewall Demo (safe containment)

To see real containment calls without touching your OS or network firewall:

1. Start the local simulator in a separate terminal:

   ```bash
   python simulated_firewall_api.py
   ```

2. In `executor_config.json` (or Web UI **Configuration → Executor**), set:
   - `"dry_run": false`
   - `"enable_simulated_firewall": true`
   - `"simulated_firewall_base_url": "http://127.0.0.1:5055"`
3. Run an analysis cycle or `python response_executor.py`.
4. View blocked hosts and audit logs on the **Response Actions** page in the Web UI.

### 6. Resetting between test runs

```bash
python reset_cerberus.py
python soc_db.py
```

---

## Configuration

Settings follow this precedence: **Environment variables → Local JSON config file → Script defaults**.

### Config files

| Local file (untracked) | Template | Purpose |
| --- | --- | --- |
| `manager_config.json` | `manager_config.example.json` | `mode` (`live`/`once`), `analysis_interval_seconds`, `max_live_iterations`, `collector_read_existing_logs`, `collector_warmup_seconds`, per-stage toggles, `skip_ai_when_no_new_alerts`, `stop_on_step_error`, `python_executable`. |
| `detector_config.json` | *(tracked)* | `window_size_seconds` (`300`), `window_mode` (`non_overlapping`), `window_step_seconds` (`300`), `alert_history_hours` (`24`), `min_priority_score_to_alert` (`3`), `suppress_repeat_seconds` (`3600`), `local_dns_resolvers`, `infrastructure_nodes`. |
| `llm_config.json` | `llm_config.example.json` | `llm_provider` (`mock`, `openai_compatible`, `ollama`), `llm_base_url`, `llm_api_key`, `llm_model`, `temperature`. |
| `executor_config.json` | `executor_config.example.json` | `dry_run`, `enable_simulated_firewall`, `simulated_firewall_base_url`, `target_firewall` (`opnsense`), `opnsense_base_url`, `opnsense_api_key`, `opnsense_api_secret`, `opnsense_verify_ssl`, alias names. |
| `report_llm_config.json` | `report_llm_config.example.json` | `reports_dir`, `notifications_dir`, `force_regenerate_reports`, `send_email`, `email_subject_prefix`, `analyst_email`, `from_email`, `smtp_host`, `smtp_port`, `smtp_username`, `smtp_password`, `smtp_use_tls`. |

### Key environment variable overrides

- **LLM agents:** `LLM_PROVIDER` (`mock` \| `openai_compatible` \| `ollama`), `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `LLM_TEMPERATURE`, `LLM_TIMEOUT_SECONDS`, `FALLBACK_TO_MOCK_ON_ERROR`
- **Collector:** `COLLECTOR_READ_EXISTING_LOGS` (`true` \| `false`)
- **Executor & Simulator:** `EXECUTOR_DRY_RUN`, `ENABLE_SIMULATED_FIREWALL`, `SIMULATED_FIREWALL_BASE_URL`, `SIMULATED_FIREWALL_PORT` (default `5055`), `OPNSENSE_BASE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, `OPNSENSE_VERIFY_SSL`
- **Reporting & Web UI:** `SEND_EMAIL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_USE_TLS`, `ANALYST_EMAIL`, `FROM_EMAIL`, `SOC_UI_SECRET_KEY`

---

## SQLite Architecture

`soc_events.db` uses SQLite WAL mode (`PRAGMA journal_mode=WAL`) so the Web UI and pipeline stages can read safely while `collector.py` writes.

| Table | Purpose |
| --- | --- |
| `raw_events` | Parsed Zeek events with indexed timestamps, IPs, ports, protocols, and `UNIQUE(log_name, log_generation, file_offset)`. |
| `collector_offsets` | Last committed byte offset, file size, generation, and caught-up status per Zeek log. |
| `collector_checkpoints` | Periodic snapshots recording `all_logs_caught_up` and `writer_queue_empty` for safe window finalization. |
| `detector_windows` | Finalized 5-minute analysis windows and window-level graph summaries. |
| `alerts` | Detector alerts, priority scores, repeat flags, and `processed_by_manager` state. |
| `device_baselines` | Clean-window behavioral profile and maturity status per IP/node. |
| `baseline_findings` | Baseline LLM Agent output per alert. |
| `knowledge_findings` | Knowledge LLM Agent output per alert. |
| `decision_findings` | Decision LLM Agent verdict, severity, confidence, and recommended actions. |
| `response_actions` | Deterministic executor results, dry-run flags, target system, and rollback metadata. |
| `reports` | File paths and metadata for generated Markdown reports and notifications. |
| `manager_state` | Persistent manager run ID, iteration count, and timestamps. |

---

## Live Mode & Catch-Up Semantics

Cerberus does not require a separate offline/replay mode. `collector_read_existing_logs` only governs behavior when **no saved SQLite offset exists** for a log file:

- **`true`:** Starts at byte `0` to ingest existing Zeek logs as startup catch-up, then continues tailing new lines live.
- **`false`:** Starts at the current end of each log file and processes only newly appended lines.

Saved SQLite offsets in `collector_offsets` always take precedence over `collector_read_existing_logs`. `collector_warmup_seconds` is only a startup breathing delay before the first manager cycle; correctness is enforced by `collector_checkpoints` (`all_logs_caught_up = 1` and `writer_queue_empty = 1`) before `graph_detector.py` finalizes any time window.

---

## Validation Dataset & Results

The repository's active `zeek_files/` dataset contains a controlled 7-scenario Zeek validation set (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log`) evaluated in `Cerberus_Report.pdf`:

| Metric / Table | Verified Count |
| --- | ---: |
| `raw_events` | 15,622 |
| `detector_windows` (finalized) | 288 |
| `alerts` | 9 |
| `device_baselines` | 14 |
| `baseline_findings` / `knowledge_findings` / `decision_findings` | 9 each |
| `response_actions` | 14 |
| `reports` | 9 |

**Highlighted scenario outcomes (demonstrating context-aware false-positive reduction):**
- **DNS tunneling / suspected exfiltration (`10.0.2.45`):** `likely_malicious` / `high` severity / `high` confidence → `quarantine_host` executed via simulated firewall.
- **Automated web scanning source (`10.0.2.88`):** `likely_malicious` / `high` / `high` → `quarantine_host` executed via simulated firewall.
- **Scanned victim host (`10.0.2.50`):** `suspicious` / `medium` / `high` → `report_only` (avoids quarantining the target).
- **Large outbound transfer (`10.0.2.77`):** `suspicious` / `medium` / `medium` → `report_only` / analyst notification (no blind auto-containment).
- **Benign VS Code / Microsoft telemetry (`10.0.2.15`) & Ubuntu updates (`10.0.2.20`):** Flagged statistically by the detector, then downgraded by the LLM agents to `likely_benign` / `low` severity / `high` confidence with no containment.

Re-running `soc_manager.py` on the same dataset produces zero duplicate events, alerts, findings, actions, or reports (`processed_by_manager = 1`).

---

## Security & Secrets

- **Never commit local secrets:** `llm_config.json`, `executor_config.json`, `report_llm_config.json`, `manager_config.json`, and `.env` are gitignored—use the `*.example.json` templates or environment variables instead.
- **Safe execution defaults:** Keep `dry_run: true` (or `enable_simulated_firewall: true` with OPNsense disabled) until real firewall aliases and rules have been thoroughly tested.
- **Web UI session key:** Set `SOC_UI_SECRET_KEY` in the environment rather than relying on the local development fallback if running beyond localhost. Note that the Flask UI has no built-in authentication/RBAC and binds to `127.0.0.1:5000`.
- **Runtime files:** `soc_events.db*`, `*.jsonl`, `device_baselines.json`, `reports/`, `notifications/`, and `web_ui/logs/` should remain untracked.

---

## Limitations & Future Work

- Single-node prototype architecture; SQLite would need migration (e.g., PostgreSQL / TimescaleDB / OpenSearch) for distributed multi-node scale.
- Detector thresholds in `graph_detector.py` are manually calibrated and should be tuned/evaluated on broader real-world traffic.
- Real firewall integration currently targets OPNsense aliases only (additional firewall/EDR adapters and multi-step approval playbooks are future work).
- Network-only telemetry (no host/endpoint process or command-line context).
- The Flask Web UI lacks multi-user authentication, RBAC, and audit trails required for production deployment.
