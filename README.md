# PulseInfra AI

**Autonomous Self-Healing Infrastructure & Visual Topology Agent**  
Built for the **Create AI Agents Championship** (Dubai Chamber of Digital Economy — *Best Youth AI Agent* track).

> *"Digital Dubai is tasked with digitalizing life in Dubai, not just digitizing Dubai government services."* — H.H. Sheikh Mohammed bin Rashid Al Maktoum

## Overview
PulseInfra AI wraps a 6-layer **zero-trust closed loop** around infrastructure troubleshooting so outages recover in seconds instead of 45–90 minutes — without ever giving an LLM unguarded root access:

```mermaid
flowchart LR
    A["1. Log Compactor<br/>(Secret Redaction + Injection Firewall)"] -->|"3-line crash signature"| B["2. Reasoning Engine<br/>(Groq openai/gpt-oss-120b + RAG)"]
    B -->|"Atomic JSON plan"| C["3. bashlex AST Gatekeeper<br/>(Allowlist-First Security Shield)"]
    C -->|"TIER_0 / TIER_1 Allowed"| D["4. Dual-Mode Sandbox<br/>(Docker --network none / Simulated)"]
    C -->|"TIER_2 Blocked (e.g. r\\m -rf)"| E["Blue Padlock Shield<br/>Human Review Gate"]
    D -->|"Verified Exit 0"| F["5. Snapshot + SHA-256 Ledger<br/>(1-Click Rollback & Disk Integrity)"]
    F --> G["6. Visual Shape Map<br/>(Bright Executive Streamlit UI)"]
```

## What Works Today (Honest MVP Scope)
- **Auto-heals 3 real failure archetypes** on a 3-node Dubai digital-twin (`DubaiNow Citizen Portal`, `RTA Smart Transit`, `Salik Toll Payments DB`):
  1. Missing semicolon / syntax crash in `/etc/nginx/nginx.conf`
  2. Disk exhaustion (`ENOSPC`) on `/var/log/pulseinfra/cache.tmp`
  3. Stopped database listener on Port `5432`
- **Live Groq `openai/gpt-oss-120b` reasoning** with automatic In-Context RAG fallback (and explicit fallback reason surfaced in the UI).
- **Allowlist-first `bashlex` AST Security Shield** catching obfuscation (`r\m`), chaining (`&&`), `grep -f /etc/shadow`, `lsof /etc/shadow`, `tee`, `service`, unsafe `sed` writes, `FunctionNode`/`WhileNode`, and `../` traversal — with non-overridable hard blocks on destructive commands.
- **Pre-mutation gzipped snapshots + 1-click rollback + disk-verified SHA-256 audit chain** (`events.jsonl`).
- **71 automated unit, security, parity, and regression tests** (`81%` coverage).

### Current Boundaries (Roadmap to Production)
- The 3 Dubai nodes run in `SimulatedSandbox` by default (required for Streamlit Community Cloud where Docker daemons are unavailable). `DockerSandbox` (`Dockerfile.sandbox`, `--network none`, `--cap-drop ALL`, 16 MB `tmpfs`) is implemented for local container testing once Docker Desktop is installed.
- By security design, only allowlisted tools (`nginx`, `systemctl`, `sed`, `truncate`) and scoped paths are executable; unknown faults escalate cleanly to human SREs after 2 attempts.
- Downtime savings (`AED 20,500/min` Gartner enterprise benchmark) and the 5-year `AED 117.6M` projection are modeled estimates, not realized cash savings.

## Quickstart (Local)
```powershell
cd d:\AI_Projects\main_project
Copy-Item .env.example .env   # add your GROQ_API_KEY
uv sync
uv run pytest -v --cov=pulseinfra
uv run streamlit run app.py
```

## Deploy to Streamlit Community Cloud
1. Push this repository to GitHub (`.env` and `.pulseinfra_state/` are git-ignored).
2. Create an app pointing to `app.py` on Streamlit Community Cloud.
3. Under **App Settings → Secrets**, add:
```toml
GROQ_API_KEY = "gsk_your_key_here"
GROQ_MODEL = "openai/gpt-oss-120b"
```

## Optional: Local Air-Gapped Docker Sandbox (Phase 2)
Once **Docker Desktop** is installed:
```powershell
.\scripts\build_sandbox.ps1
```
Then set `PULSE_SANDBOX_MODE=docker` in `.env` and run `uv run streamlit run app.py`.

## Project Docs
- [docs/PITCH_DECK.md](docs/PITCH_DECK.md) — 10-slide Championship Pitch Deck
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) — 3-minute live demo & Q&A script
- [PulseInfra_Sample_Walkthrough.txt](PulseInfra_Sample_Walkthrough.txt) — Verified live sample trace
