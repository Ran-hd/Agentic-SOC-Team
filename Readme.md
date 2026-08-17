# Agentic AI SOC System

This Final Year Project is a single-node Security Operations Center (SOC) prototype. It processes Zeek network logs, detects suspicious behavior with graph-based analysis, learns normal behavior for each device, enriches alerts with multiple AI agents, executes deterministic response actions, and produces incident reports.

The project is not intended to replace a production SIEM or SOAR platform. Its purpose is to demonstrate an agentic SOC workflow in which deterministic collection and detection remain the foundation, while specialized LLM agents add contextual reasoning and help reduce false positives.

## High-level architecture

```text
Zeek logs
  → Collector
  → SQLite database
  → Graph Detector
  → Device Baseline Builder
  → Baseline LLM Agent
  → Knowledge LLM Agent
  → Decision LLM Agent
  → Response Executor
  → Report LLM Agent
  → Markdown report / notification
```

### Collector

The collector reads Zeek `conn`, `dns`, `ssl`, `http`, and `files` TSV logs and converts their records into structured events. It stores those events in SQLite `raw_events`. Persistent `collector_offsets` prevent the same log lines from being ingested after a restart, while `collector_checkpoints` tell the detector when the log readers are caught up and the writer queue is flushed.

### Graph Detector

The detector reads `raw_events` from SQLite and analyzes traffic in non-overlapping five-minute windows. It builds a NetworkX communication graph and extracts graph, DNS, port, protocol, HTTP, traffic-volume, and edge-level features. Threshold-based signals contribute to a priority score.

Finalized windows are stored in `detector_windows`, and detector alerts are stored in `alerts`. The detector does not call an LLM and its priority score is not the final incident severity.

### Device Baseline Builder

The baseline builder reads finalized detector windows and raw events from SQLite. When a node alerts in a window, events involving that node in that window are excluded so suspicious activity is not learned as normal behavior. Per-device profiles are stored in `device_baselines`.

### Baseline LLM Agent

The Baseline Agent compares a detector alert with the affected device's normal profile. It assesses whether the behavior is unusual for that specific device and stores its result in `baseline_findings`.

### Knowledge LLM Agent

The Knowledge Agent analyzes the detector alert and related alert history using general cybersecurity knowledge. It does not use device baselines. Its result is stored in `knowledge_findings`.

### Decision LLM Agent

The Decision Agent combines the detector alert, baseline assessment, knowledge assessment, and related history. It produces the final verdict, severity, confidence, and recommended response actions, then stores the result in `decision_findings`.

### Response Executor

The executor is deterministic and is not LLM-based. It reads `decision_findings` and executes or simulates supported actions such as `report_only`, `notify_analyst`, `block_ip`, `unblock_ip`, `quarantine_host`, and `block_domain`. Results are stored in `response_actions`. Dry-run mode should be used until real integrations have been tested carefully.

### Report LLM Agent

The Report Agent reads the complete incident context from SQLite. It creates Markdown incident reports in `reports/`, notification text files in `notifications/`, and stores report paths and metadata in `reports`.

### Manager

The manager orchestrates the complete pipeline. It can start the collector as a background process and runs the detector, baseline builder, LLM agents, response executor, and report writer in order. It skips AI stages when there are no new unprocessed alerts and marks alerts as processed only after enabled downstream stages complete successfully. Manager metadata is stored in SQLite, with JSONL run summaries retained for readability.

## SQLite architecture

`soc_events.db` is the source of truth for the SOC pipeline. JSON and JSONL outputs remain compatibility exports for inspection, but pipeline stages no longer depend on them as their primary data store.

| Table | Purpose |
| --- | --- |
| `raw_events` | Parsed Zeek events, including indexed timestamps and endpoint fields. |
| `collector_offsets` | Saved byte offset and generation for each Zeek log, preventing duplicate ingestion after restart. |
| `collector_checkpoints` | Collector status snapshots showing whether files are caught up and the writer queue is flushed. |
| `detector_windows` | Finalized five-minute detector analysis windows and their summaries. |
| `alerts` | Detector alerts, including `processed_by_manager` so completed alerts are not reprocessed. |
| `device_baselines` | Normal behavior profile for each observed device or IP. |
| `baseline_findings` | Baseline LLM output for each alert. |
| `knowledge_findings` | Knowledge LLM output for each alert. |
| `decision_findings` | Final verdict, severity, confidence, and decision data for each alert. |
| `response_actions` | Deterministic executor results. |
| `reports` | Report path, notification path, and report metadata. |
| `manager_state` | Manager run and iteration metadata. |

## Why SQLite?

SQLite fits this single-node prototype because it:

- requires no separate database server;
- provides ACID transactions and duplicate-protection constraints;
- supports indexed event-time and window queries;
- uses WAL mode so readers can operate safely while the collector writes;
- is more reliable than passing JSONL files between every pipeline stage;
- keeps deployment straightforward for an FYP demonstration.

The storage layer can later be migrated to PostgreSQL, TimescaleDB, OpenSearch, or another production backend.

## Live mode with startup catch-up

The system does not need a separate replay mode. The `collector_read_existing_logs` manager setting controls only what happens when no saved SQLite offset exists.

### `collector_read_existing_logs: true`

- The collector starts at the beginning of existing Zeek logs.
- Previous log data is processed as startup catch-up.
- After catching up, the collector continues tailing new log lines live.

### `collector_read_existing_logs: false`

- The collector starts at the end of each existing Zeek log.
- Existing log contents are ignored.
- Only lines appended after startup are processed.

Saved SQLite offsets always take precedence. If offsets exist, the collector resumes from the last committed byte positions regardless of this setting.

`collector_warmup_seconds` is only a short delay before the first analysis cycle; it is not the correctness mechanism. Correctness comes from `collector_offsets`, flushed `collector_checkpoints`, finalized detector windows, SQLite transactions, and uniqueness constraints.

## Manager configuration

Copy `manager_config.example.json` to the local-only `manager_config.json`, then adjust these options:

| Key | Meaning |
| --- | --- |
| `mode` | `live` repeats the pipeline; `once` runs one iteration. |
| `analysis_interval_seconds` | How often the manager wakes in live mode. This is not the detector window size. |
| `run_first_analysis_immediately` | Run analysis immediately after startup and collector warmup. |
| `max_live_iterations` | Maximum live iterations; `0` means run forever. |
| `run_collector` | Start `collector.py` as a background child process. |
| `collector_read_existing_logs` | `true` enables startup catch-up; `false` starts from now when no offsets exist. |
| `collector_warmup_seconds` | Small startup delay before the first analysis cycle. |
| `stop_collector_when_manager_stops` | Stop the collector process started by the manager on exit; when `false`, it is left running if possible. |
| `run_detector` | Enable or disable graph detection. |
| `update_baseline` | Enable or disable baseline rebuilding. |
| `run_baseline_llm` | Enable or disable the Baseline LLM Agent. |
| `run_knowledge_llm` | Enable or disable the Knowledge LLM Agent. |
| `run_decision_llm` | Enable or disable the Decision LLM Agent. |
| `run_response_executor` | Enable or disable deterministic response execution. |
| `run_report_llm` | Enable or disable report generation. |
| `skip_ai_when_no_new_alerts` | Avoid unnecessary LLM, executor, and report stages when there are no new alerts. |
| `stop_on_step_error` | Stop the manager when an enabled stage fails. |
| `show_step_output` | Display child-process output in the terminal. |
| `python_executable` | Optional custom Python executable path; an empty value uses the current interpreter. |

## How to run

Place Zeek logs under `zeek_files/`, using the expected filenames (`conn.log`, `dns.log`, `ssl.log`, `http.log`, and `files.log`).

Initialize the database:

```bash
python soc_db.py
```

Run the full manager:

```bash
python soc_manager.py
```

Run individual stages manually when debugging:

```bash
python collector.py
python graph_detector.py
python baseline_builder.py
python baseline_llm_agent.py
python knowledge_llm_agent.py
python decision_llm_agent.py
python response_executor.py
python report_llm_agent.py
```

The collector runs continuously; stop it with Ctrl+C when running it manually.

## Testing evidence

The completed pipeline was tested with the current Zeek dataset and produced:

| SQLite record type | Verified count |
| --- | ---: |
| `raw_events` | 28,495 |
| `detector_windows` | 1,056 |
| `alerts` | 1 |
| `device_baselines` | 168 |
| `baseline_findings` | 1 |
| `knowledge_findings` | 1 |
| `decision_findings` | 1 |
| `response_actions` | 1 |
| `reports` | 1 |

After rerunning the manager, `raw_events` remained at 28,495, alerts remained at one, and all findings, actions, and reports remained at one. The alert had `processed_by_manager = 1`. This demonstrates restart-safe ingestion, finalized-window tracking, and duplicate prevention throughout the pipeline. Additional `collector_checkpoints` are expected because they are runtime status records.

## Current detected alert example

- **Alert ID:** `alert:1778425500-1778425800:10.0.2.15`
- **Node:** `10.0.2.15`
- **Detector priority:** `4`
- **Main triggers:** high weighted out-degree and high DNS query volume
- **Final verdict:** `likely_benign`
- **Severity:** `low`
- **Confidence:** `high`

This example demonstrates the value of the multi-agent design. The deterministic detector flags behavior that crosses its suspicious-activity thresholds. The Baseline Agent checks whether it is unusual for that device, the Knowledge Agent provides broader cybersecurity context, and the Decision Agent combines both assessments to reduce false positives.

## Security and secrets

- `llm_config.json` is local-only and must not be committed.
- Use `llm_config.example.json` as the configuration template.
- API keys and credentials must never be hard-coded or committed.
- Executor, report, and manager configs may contain sensitive local settings and should remain untracked.
- Generated databases, logs, reports, and notifications should not be committed.
- Use environment variables or ignored local configuration files for secrets.

## Generated files

These runtime outputs should normally remain ignored by Git:

```text
soc_events.db
soc_events.db-wal
soc_events.db-shm
zeek_events.jsonl
graph_findings.jsonl
alert_history.jsonl
device_baselines.json
baseline_llm_findings.jsonl
knowledge_llm_findings.jsonl
decision_llm_findings.jsonl
response_actions.jsonl
report_llm_findings.jsonl
manager_runs.jsonl
manager_state.json
reports/
notifications/
```

Legacy collector/detector state exports are also ignored because SQLite now owns their state.

## Limitations and future work

- This is a single-node prototype.
- SQLite is suitable for this scope but can be replaced by a production storage backend later.
- Detector thresholds are manually tuned and require evaluation on more environments.
- The response executor should remain in dry-run mode until every real integration is tested carefully.
- A user interface and analyst dashboard are future work.
- More attack datasets and live-network testing are needed.
- Production deployment would require authentication, authorization, access control, audit logging, stronger secrets management, operational monitoring, backups, and recovery procedures.

## Demo flow

1. Start the manager.
2. The collector ingests Zeek logs into SQLite.
3. The detector finalizes five-minute windows.
4. The detector creates one alert.
5. The baseline builder updates device profiles while excluding the alerted behavior.
6. The Baseline LLM checks whether the alert is abnormal for the device.
7. The Knowledge LLM provides a general cybersecurity interpretation.
8. The Decision LLM produces the final verdict, severity, and confidence.
9. The executor records a `report_only` action in dry-run mode.
10. The Report Agent creates a Markdown report and notification.
11. Rerun the manager to demonstrate that no events, alerts, findings, actions, or reports are duplicated.
## Web UI

The first local web interface provides SQLite-backed dashboards, incident drill-down, safe predefined pipeline controls, masked configuration editing, statistics, reports, and a presentation-oriented demo view.

```bash
cd web_ui
python app.py
```

Then open `http://127.0.0.1:5000`. Install Flask first with `pip install flask` if it is not already available. The UI reads the existing `soc_events.db` and does not change backend detection, baseline, agent, response, or reporting logic.

## Simulated firewall demo

1. Start the local demo firewall:

   ```bash
   python simulated_firewall_api.py
   ```

2. In `executor_config.json`, set `dry_run` to `false`, `enable_simulated_firewall` to `true`, and `simulated_firewall_base_url` to `http://127.0.0.1:5055`.
3. Run the response executor or a manager analysis cycle.
4. Open **Response Actions** in the Cerberus UI to view blocked hosts and simulator activity.

The simulator only updates `simulated_firewall_state.json` and `simulated_firewall_actions.jsonl`. It never touches the real system firewall.
