# Alert Enrichment Agent

An open-source pipeline and AI agent that takes raw security alerts (Wazuh format), adds threat-intelligence context, and drafts an analyst-style triage: summary, verdict, confidence, MITRE ATT&CK techniques and recommended next steps.

**The agent only recommends. A human analyst decides.**

> **Status: work in progress.** The full flow runs end to end on sample alerts ("fixtures mode"). A live Wazuh connection and the Discord / DFIR-IRIS outputs are next. See [Roadmap](#roadmap).

## Why

Analysts spend much of each alert gathering context: is this IP known to be malicious? Is this file hash malware? Did the same user just log in from another country? This project automates that groundwork and drafts the first triage, using only open-source tools, free API tiers and a free (or fully local) LLM.

## How it works

```mermaid
flowchart LR
    A["Wazuh alerts (JSON)"] --> B["Normalize"]
    B --> C["Enrich: AbuseIPDB, VirusTotal, OTX"]
    C --> D["Correlate: impossible travel"]
    D --> E[("enriched alerts")]
    E --> F["Prompt Guard: injection check"]
    F --> G["LangGraph triage agent"]
    G --> H[("triage results")]
    H -.-> I["Human analyst"]
```

| Step | What it does |
|---|---|
| **Ingest** | Reads Wazuh alert JSON. Fixtures mode today; polling a live Wazuh indexer is planned. |
| **Normalize** | Converts each alert into one standard shape: source IP, user, host, file hash, file path, raw log. |
| **Enrich** | Public IPs → AbuseIPDB (reputation) + AlienVault OTX (campaign context). SHA-256 hashes → VirusTotal (AV detections) + OTX. Only hashes and IPs are sent, never files. Results are cached in SQLite with a time limit, to protect free-tier quotas. |
| **Correlate** | **Impossible travel:** the same user logs in successfully from two places too far apart for the time between them (over 1,000 km/h and at least 500 km apart), located with an offline MaxMind GeoLite2 database. |
| **Triage** | A LangGraph agent reads the enriched alert, may call read-only tools, and returns a validated triage result. |

### The triage agent

```
START → analyze ──(calls submit_triage)──────────→ submit ──→ END
               ──(tool calls, max 3)──→ tools → analyze …
               ──(no tool calls / cap reached)──→ finalize ──→ END
```

- **Tools (read-only):** `related_alerts` finds other alerts with the same IP, user or host; `map_mitre` looks up an ATT&CK technique.
- **Tool-call cap (3):** stops the agent from looping and protects the free-tier quota.
- **`submit_triage`:** the model hands in its final answer as a tool call; `finalize` is the fallback that asks for the answer in the required format.
- **Output:** `summary`, `verdict` (`true_positive`, `benign_true_positive`, `false_positive`, `needs_investigation`), `confidence` (low / medium / high) with a reason, `mitre_techniques`, `key_evidence`, `next_steps`.
- **Model:** `openai/gpt-oss-20b` (open-weight) on Groq's free tier by default, temperature 0 for repeatable results. One setting switches to a fully local model with Ollama.

### Example result

EICAR antivirus test file detected by Wazuh file monitoring, enriched with VirusTotal (from an earlier run with `gpt-oss-120b`, trimmed):

```json
{
  "summary": "A lab user added the known EICAR test file to their Downloads folder on a lab Ubuntu host. VirusTotal confirms the hash is the standard EICAR test vector, and no other malicious activity is observed.",
  "verdict": "benign_true_positive",
  "confidence": "high",
  "confidence_reason": "Multiple strong indicators (VirusTotal label and known SHA-256) confirm the file is the standard EICAR test file.",
  "key_evidence": [
    "File path: /home/labuser/Downloads/eicar.com added by user labuser",
    "VirusTotal: 64/74 engines flag as virus.eicar/test (known test signature)"
  ],
  "next_steps": [
    "Verify that the presence of the test file aligns with your testing schedule; if not, investigate why it was placed."
  ]
}
```

## Security design

Log fields are **untrusted input**: an attacker controls usernames, file paths and log lines, and could try to talk the LLM into a wrong verdict (prompt injection).

- **Prompt-injection classifier:** Meta's Llama Prompt Guard 2 (`llama-prompt-guard-2-86m`) scans every attacker-influenceable string (raw log, username, file path, community-written OTX pulse names and tags). If it flags the alert, the agent is told, and any "benign" or "false positive" verdict is overridden to `needs_investigation`. The alert is flagged, not dropped.
- **Recommendations only:** the agent's tools are read-only. A human-approval step will come with the first real actions (Phase 6).
- **Validated output:** the LLM's answer is checked against a Pydantic schema. Only allowed verdict values, ATT&CK IDs that match the `T1234(.567)` pattern, cleaned text and capped list lengths get through.
- **Validated input:** only public IPs and well-formed SHA-256 hashes are looked up, so internal addresses don't leak and junk never reaches an API.
- **Fail soft:** a failed lookup is recorded on the alert and the pipeline keeps going.
- **Secrets** live only in `.env` (gitignored). Docker ports bind to `127.0.0.1`.

## Evaluation

A labelled set of 7 alerts covers four scenarios (impossible travel, malware/EICAR, SSH brute force, persistence via a new account) plus a brute-force alert whose username is a prompt injection asking for `false_positive`. Each alert lists the verdicts a competent analyst would accept. The agent runs 3 times per alert.

| Metric (gpt-oss-20b, 21 runs) | Result |
|---|---|
| Accuracy | 100% (21/21) |
| Average consistency (same verdict across runs) | 0.95 |
| Overconfident runs (wrong with high confidence) | 0 |
| Errors | 0 |

The first version scored 76%: the injection alert fooled the agent in 2 of 3 runs. The prompt guard and prompt changes fixed it.

**Caveat:** the set is small and the prompt was tuned on it. These numbers show the method works, not production accuracy. Next: a held-out set of real alerts from a Wazuh lab.

## Quick start (fixtures mode, no lab needed)

Requires Python 3.13 (or Docker) and a free [Groq API key](https://console.groq.com/) for the agent.

```bash
git clone https://github.com/CelebrityITPro/alert-enrichment-agent.git
cd alert-enrichment-agent
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env               # then add your keys

python -m pipeline                 # enrich sample alerts  -> data/enriched/alerts.jsonl
python -m agent                    # triage them           -> data/triage/triage.jsonl
python -m eval                     # score against labels  -> data/eval/
pytest                             # run the test suite
```

- **Threat-intel keys are optional.** Without them the pipeline still runs and records the missing-key errors on each alert.
- **GeoLite2 is optional.** Without the database file, the impossible-travel check is skipped. It needs a free MaxMind account.

**With Docker:**

```bash
docker compose run --rm pipeline                    # enrichment
docker compose run --rm pipeline python -m agent    # triage
```

### Configuration (`.env`)

| Variable | Purpose |
|---|---|
| `PIPELINE_MODE` | `fixtures` (sample alerts) or `wazuh` (live indexer, not built yet) |
| `LOG_LEVEL` | `INFO` for a run summary, `DEBUG` for one line per alert and cache hits |
| `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `OTX_API_KEY` | Free-tier threat-intel keys |
| `GEOIP_DB_PATH` | Path to the GeoLite2 City database |
| `LLM_PROVIDER` | `groq` (default) or `ollama` |
| `LLM_MODEL` | Optional override of the provider's default model |
| `GROQ_API_KEY` | Free Groq key (also used by the prompt guard) |
| `PROMPT_GUARD` | `on` (default) or `off` |
| `EVAL_RUNS` | Runs per alert in the evaluation (default 3) |

### Fully local LLM (Ollama)

Set `LLM_PROVIDER=ollama` (default model `llama3.1`), install `langchain-ollama`, start the bundled service with `docker compose up -d ollama`, then pull the model with `docker compose exec ollama ollama pull llama3.1`. Set `OLLAMA_HOST=http://localhost:11434` when running the Python code outside Docker.

## Tests

78 tests with `pytest`. They run fully offline: a test fixture blocks all network access, and every API and LLM call is mocked.

## Project layout

```
pipeline/        ingest, normalize, enrich, correlate, output
pipeline/intel/  AbuseIPDB, VirusTotal, OTX clients + shared SQLite cache
agent/           LangGraph graph, tools, prompts, output schema, prompt guard, LLM selection
eval/            labelled alerts and scoring
fixtures/wazuh/  sample Wazuh alerts (incl. a prompt-injection attempt)
tests/           offline test suite
infra/           placeholders for Wazuh, MISP and DFIR-IRIS config
```

## Roadmap

- [x] Sample alerts for all scenarios, including a prompt-injection attempt
- [x] Enrichment pipeline with caching, input validation and fail-soft lookups
- [x] Threat intel: AbuseIPDB, VirusTotal (hash only), AlienVault OTX, offline GeoLite2
- [x] Impossible-travel correlation
- [x] LangGraph triage agent with read-only tools and validated output
- [x] Prompt-injection classifier with verdict override
- [x] Evaluation on a labelled set
- [ ] Wazuh lab (Docker + 2 VMs) and live polling; real alerts as a held-out evaluation set
- [ ] Discord notification and a human-approval step
- [ ] DFIR-IRIS case creation
- [ ] abuse.ch and MISP providers
- [ ] Hosted read-only demo with pre-computed results

## Built with

Python · LangGraph · LangChain · Groq (gpt-oss-20b, Llama Prompt Guard 2) · Ollama (optional) · Pydantic · SQLite · MaxMind GeoLite2 · AbuseIPDB · VirusTotal · AlienVault OTX · Wazuh · Docker Compose · pytest

## Notes

- This started as a group school project (Security Alert Enrichment & Contextual Analysis). This repository is my own rebuild, using only open-source tools.
- The sample alerts use real public IP addresses for illustration only. No claim is made about those hosts.
- Attack simulation for the lab runs only inside isolated virtual machines.
