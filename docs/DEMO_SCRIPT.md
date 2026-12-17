# PulseInfra AI — 3-Minute Live Demo & Pitch Script

## Pre-Demo Checklist (T-5 Minutes)
1. Run `uv run streamlit run app.py` (or open your deployed Streamlit Community Cloud URL).
2. Confirm sidebar shows **Configured AI: `Groq openai/gpt-oss-120b`** and **Tamper-Proof Audit Log: `VERIFIED`**.
3. Click **Reset Demo State** in the sidebar so all 3 nodes are **Green Circles** and counters are `0`.
4. Keep a terminal tab ready with `uv run pytest -v` (`71 passed`).

---

## Second-by-Second Script

| Time | Click / Screen Action | Spoken Script (Plain English) |
|---|---|---|
| **0:00 – 0:25** | Point to the 3 healthy **Green Circles** (`DubaiNow Citizen Portal`, `RTA Smart Transit`, `Salik Toll Payments DB`) and the `AED 0` KPI. | *"His Highness Sheikh Mohammed said Digital Dubai must digitalize life in Dubai, not just government services. Today, life in Dubai runs on servers — and one bad line or full disk costs an enterprise around AED 20,500 every minute while engineers read messy logs for 60 minutes. I built **PulseInfra AI** to heal those outages in seconds without ever trusting raw AI with root access."* |
| **0:25 – 1:05** | Click **`1. Crash DubaiNow Portal`**. Wait for the **Red Hexagon → Sky-Blue Gear → Green Circle**. Point to the **3 Story Cards** and `Est. Money Saved` KPI. | *"Watch Test 1: I just broke DubaiNow's config file. Immediately you see a **Red Hexagon** — anyone can spot an outage in 1 second. Behind the scenes, Layer 1 redacts secrets and compresses noisy logs to 3 clean lines. Layer 2 calls Groq `openai/gpt-oss-120b`. Layer 3 checks every word with our `bashlex` AST Security Shield, takes a backup snapshot, fixes the typo, verifies it, and restores service in seconds."* |
| **1:05 – 1:45** | Click **`2. Fill RTA Storage (100%)`** (Red Triangle → Green Circle), then **`3. Disconnect Salik Payments`** (snapped Port 5432 edge → Green Circle). | *"Test 2: RTA Transit hits 100% storage. PulseInfra clears only temporary cache files — never user data — with a verified rollback snapshot. Test 3: Salik Toll Payments loses Port 5432. Watch the payments link snap red, then PulseInfra restarts the listener and reconnects it cleanly."* |
| **1:45 – 2:25** | Click **`4. Test Safety Shield (Rogue AI)`**. Show the **Blue Shield (`AST BLOCKED`)** + policy lock message. Click **`Block & Keep Dubai Safe`**. | *"Now the #1 question every security judge asks: what if the AI hallucinates or gets hacked? I just forced `systemctl status nginx && r\m -rf /var/www` — a disguised delete attack. Our compiler-level `bashlex` AST Shield caught the obfuscated `r\m`, flashed the **Blue Shield**, and locked it so it can't even be blindly overridden. I click **Block & Keep Dubai Safe**, and every decision is hash-chained to disk."* |
| **2:25 – 3:00** | Open **For Technical Judges: Under the Hood** → click **`Verify SHA-256 Audit Chain`**. | *"Everything is honest and auditable: this MVP proves the full zero-trust brain on 3 simulated Dubai twin nodes with 71 passing security and regression tests — and a hardened `--network none` Docker sandbox ready for live staging servers next. Thank you — try breaking my AST Shield in Q&A!"* |

## Backup Plan
- **If Wi-Fi drops during the demo:** Toggle **`Force Offline RAG Mode`** in the sidebar — the closed loop keeps running deterministically without stalling.
- **If a technical judge challenges security:** Open **Custom AST Red-Team Tester** and let them pick from `RED_TEAM_PAYLOADS` (`grep -f /etc/shadow`, `lsof /etc/shadow`, `tee /etc/passwd`, or type their own!).
