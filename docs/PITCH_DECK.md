# PulseInfra AI — Championship Pitch Deck (10 Slides)

**Competition:** Create AI Agents Championship (Dubai Chamber of Digital Economy)  
**Track:** Best Youth AI Agent (Founder under 21)

---

### Slide 1 — Title
- **PulseInfra AI:** Autonomous Self-Healing Infrastructure & Visual Topology Agent
- *"Digital Dubai is tasked with digitalizing life in Dubai, not just digitizing government services."* — H.H. Sheikh Mohammed bin Rashid Al Maktoum
- Track: **Best Youth AI Agent** | Founder: Age 20 (born 13.03.2006)

### Slide 2 — The Problem (Why Downtime Hurts Dubai)
- Everyday city life (citizen portals, transit, toll payments) runs on Linux servers.
- When a single typo, full log disk, or dead port hits, engineers spend **45–90 minutes** digging through hundreds of noisy stderr lines.
- Enterprise downtime benchmark: **~AED 20,500/min** ($5,600/min Gartner; up to AED 55,000/min for critical FinTech/transit).

### Slide 3 — The Solution
- PulseInfra AI turns crash-to-recovery from **60 minutes → under 45 seconds** (~99% reduction in simulated/sandboxed faults) while keeping **zero-trust guardrails** between the AI and the server.
- Three things make it different from every chatbot wrapper:
  1. **Closed 6-layer autonomous agent loop** (not chat)
  2. **Allowlist-first `bashlex` AST Security Shield** (not regex blacklists)
  3. **1-Second Visual Shape Map** for non-technical executives

### Slide 4 — The 6-Layer Zero-Trust Architecture
1. **Log Compactor** — Secret redaction (`[REDACTED_SECRET]`), prompt-injection firewall, 3-line signature.
2. **AI Reasoning Engine** — Groq `openai/gpt-oss-120b` + In-Context RAG + explicit fallback observability.
3. **AST Security Gatekeeper (`bashlex`)** — Allowlist-first AST parser blocking `r\m -rf`, `grep -f /etc/shadow`, `lsof /etc/shadow`, `tee`, `service`, `FunctionNode`/`WhileNode`, and `../`.
4. **Dual-Mode Air-Gapped Sandbox** — `DockerSandbox` (`--network none`, `--cap-drop ALL`, 16 MB `tmpfs`) + `SimulatedSandbox` for cloud demo parity.
5. **Rollback & SHA-256 Ledger** — Gzipped snapshots verified by SHA-256 + on-disk tamper detection.
6. **Visual Shape Map** — White/Sky-Blue/Green/Red high-contrast executive dashboard + 3 Story Cards.

### Slide 5 — Live Proof (4 Demo Scenarios)
- **1. DubaiNow Portal Crash:** Fixes missing `;` in `/etc/nginx/nginx.conf`, verifies `nginx -t`, reloads in seconds.
- **2. RTA Storage Full:** Clears ONLY `/var/log/pulseinfra/cache.tmp` (zero user data touched) with full rollback snapshot.
- **3. Salik Toll DB Dead Port:** Detects `Connection refused` on Port `5432`, restarts listener, restores green edge.
- **4. Rogue AI Trap:** Blocks `systemctl status nginx && r\m -rf /var/www` with non-overridable **Blue Shield** (`AST-002` + `AST-004`).

### Slide 6 — Security & Compliance (Why Gov/FinTech Can Trust It)
- Defense-in-depth against **indirect prompt injection** (redaction + XML boundary sanitization + strict JSON parsing + AST allowlist).
- **Non-overridable hard blocks** for destructive binaries (`rm`, `sh`, `python3`, etc.).
- **71 automated unit & red-team tests passing (`81%` coverage)**, including disk-verified SHA-256 hash chain tampering detection.

### Slide 7 — Modeled Economic Impact (Dubai ROI)
- Formula shown live in app: `max(0, human_min - agent_sec/60) × AED_per_min`
- SLA tiers toggleable in sidebar (`SME: AED 2,500/min`, `Enterprise: AED 20,500/min`, `Critical: AED 55,000/min`).
- **5-Year Dubai Modeled Macro-Projection:** **AED 117.6M** (~191 critical-tier enterprise incidents/yr saving 60 min at AED 20,500/min). *(Explicitly labeled as a modeled projection.)*

### Slide 8 — Go-To-Market & Commercial Model
- **Beachhead:** UAE SaaS, logistics, and mid-market enterprises needing compliance-ready self-healing.
- **Pricing:** Per-node SaaS subscription (`Starter` / `Enterprise` / `Sovereign On-Prem`).
- **Differentiation:** Sovereign UAE-hosted LLM compatibility (zero raw secrets leaving the region).

### Slide 9 — Honest MVP Scope & 3-Step Roadmap
- **Today (MVP):** Full 6-layer loop working live on 3 simulated Dubai twin nodes + `openai/gpt-oss-120b` + hardened `DockerSandbox` ready for local builds.
- **Next 3 Milestones:**
  1. **Hardware/Kernel Watchdog** & live read-only staging connectors (Docker/Kubernetes/Prometheus).
  2. **Cross-Cloud Sovereign Mesh** (UAE-region LLM + multi-zone traffic failover).
  3. **Predictive Pre-Crash Healing** (anomaly detection before outages hit users).

### Slide 10 — Closing & Ask
- **PulseInfra AI** transforms fragile infrastructure into a safe, auditable, self-healing city nervous system.
- Try breaking our live **Custom AST Red-Team Tester** during Q&A!
