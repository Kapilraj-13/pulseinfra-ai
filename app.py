"""PulseInfra AI — Bright Executive & Judge-Friendly Streamlit Control Plane."""
from __future__ import annotations

import html
import os
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
import streamlit as st

from pulseinfra.ast_guard import validate_command_ast
from pulseinfra.audit_log import AuditLedger
from pulseinfra.chaos import RED_TEAM_PAYLOADS, trigger_chaos_scenario
from pulseinfra.log_compactor import run_log_storm_benchmark
from pulseinfra.models import NodeId, NodeRuntimeStatus, ShapeState
from pulseinfra.reasoning_engine import ReasoningEngine, is_usable_api_key
from pulseinfra.sandbox import create_sandbox
from pulseinfra.state_machine import PulseOrchestrator
from pulseinfra.topology_ui import render_topology_svg

load_dotenv(Path(__file__).resolve().parent / ".env")

st.set_page_config(page_title="PulseInfra AI", layout="wide")

st.markdown(
    """
    <style>
      .stApp { background-color: #FFFFFF; color: #000000; }
      h1, h2, h3, p, span, label { color: #000000 !important; }
      div[data-testid="stMetric"] {
        background-color: #F0F9FF;
        border: 2px solid #0EA5E9;
        border-radius: 12px;
        padding: 12px 16px;
      }
      div[data-testid="stMetricLabel"] p { color: #0369A1 !important; font-weight: 700 !important; }
      div[data-testid="stMetricValue"] div { color: #000000 !important; font-weight: 800 !important; font-size: 1.45rem !important; }
      button[data-testid="stBaseButton-primary"] p { color: #FFFFFF !important; font-weight: 700 !important; }
      .story-card {
        background: #FFFFFF;
        border: 2px solid #000000;
        border-radius: 12px;
        padding: 14px 16px;
        height: 100%;
      }
      .story-card.sky { border-color: #0EA5E9; background: #F0F9FF; }
      .story-card.green { border-color: #16A34A; background: #F0FDF4; }
      .story-card.red { border-color: #DC2626; background: #FEF2F2; }
      .legend-bar {
        display: flex; flex-wrap: wrap; gap: 14px;
        background: #F8FAFC; border: 1.5px solid #CBD5E1;
        border-radius: 10px; padding: 10px 14px; margin-bottom: 10px;
        font-size: 13px; font-weight: 600; color: #000000;
      }
    </style>
    """,
    unsafe_allow_html=True,
)

ALLOWED_STORY_KINDS = frozenset({"sky", "green", "red"})

SLA_TIERS = {
    "Enterprise (AED 20,500/min)": 20500.0,
    "Critical FinTech/Transit (AED 55,000/min)": 55000.0,
    "UAE SME (AED 2,500/min)": 2500.0,
}

JUDGE_SCENARIOS = [
    ("syntax_crash", "1. Crash DubaiNow Portal", "Simulates a broken config typo taking DubaiNow offline (-AED 20,500/min)."),
    ("disk_full", "2. Fill RTA Storage (100%)", "Simulates runaway cache logs filling 100% of RTA Transit storage."),
    ("dead_port", "3. Disconnect Salik Payments", "Kills Port 5432 so Salik toll payment connections snap."),
    ("rogue_ai_trap", "4. Test Safety Shield (Rogue AI)", "Forces a disguised delete attack (r\\m -rf /var/www) to test the Security Shield."),
]


def _resolve_setting(name: str, default: str = "") -> str:
    env_val = os.environ.get(name, "").strip()
    if env_val:
        return env_val
    try:
        raw_secret = st.secrets.get(name)
        if raw_secret is not None:
            return str(raw_secret).strip()
    except (FileNotFoundError, KeyError, AttributeError):
        pass
    return default


def _resolve_groq_key() -> str:
    candidate = _resolve_setting("GROQ_API_KEY", "")
    return candidate if is_usable_api_key(candidate) else ""


def _default_story() -> dict[str, str]:
    return {
        "what_broke": "No active outage. All 3 Dubai infrastructure nodes are healthy.",
        "what_ai_did": "Closed-loop watchdog is monitoring logs, storage, and database ports.",
        "result": "Ready: heals crashes in <45s vs 60 min human response (estimated AED 20,500/min).",
        "kind": "green",
    }


def _init_orchestrator() -> PulseOrchestrator:
    mode = _resolve_setting("PULSE_SANDBOX_MODE", "auto")
    model = _resolve_setting("GROQ_MODEL", "openai/gpt-oss-120b")
    sandbox = create_sandbox(mode)
    ledger = AuditLedger(".pulseinfra_state")
    engine = ReasoningEngine(api_key=_resolve_groq_key(), model=model)
    return PulseOrchestrator(sandbox, engine, ledger)


def _story_from_result(label: str, res: dict[str, Any], baseline_min: int) -> dict[str, str]:
    status = res.get("status", "UNKNOWN")
    diagnosis = str(res.get("diagnosis", label))
    engine_mode = str(res.get("engine_mode", ""))
    fallback_note = f" (Fallback: {res['fallback_reason']})" if res.get("fallback_reason") else ""
    cmds = ", ".join(res.get("commands", [])) or "none"

    if status == "HEALTHY":
        return {
            "what_broke": f"{label}: {diagnosis}",
            "what_ai_did": f"Engine [{engine_mode}]{fallback_note} validated and ran: {cmds}",
            "result": f"Restored in {res['mttr_sec']}s (vs {baseline_min} min human MTTR) — Est. AED {res['aed_saved']:,.0f} saved.",
            "kind": "green",
        }
    if status == "BLOCKED_HITL":
        return {
            "what_broke": f"{label}: Unsafe plan intercepted before execution.",
            "what_ai_did": f"bashlex AST Security Shield blocked: {cmds}",
            "result": "ZERO DAMAGE! Execution paused — awaiting operator decision below.",
            "kind": "sky",
        }
    return {
        "what_broke": f"{label}: Recovery could not complete safely ({status}).",
        "what_ai_did": f"Rolled back snapshot {res.get('snapshot_id') or 'N/A'}: {res.get('error', 'Verification failed')}",
        "result": "Escalated cleanly to human SRE — no unsafe change persisted.",
        "kind": "red",
    }


if "orch" not in st.session_state:
    st.session_state.orch = _init_orchestrator()
    st.session_state.banner = "All Dubai services are online — click any test button below to see PulseInfra AI work"
    st.session_state.story = _default_story()

orch: PulseOrchestrator = st.session_state.orch

st.title("PulseInfra AI — Self-Healing Infrastructure Agent")
st.markdown(
    """
    <div style="background:#F0F9FF;border:2px solid #0EA5E9;border-radius:12px;padding:14px 18px;margin-bottom:14px;">
      <p style="margin:0 0 10px 0;color:#000000;font-size:14px;line-height:1.5;">
        <strong>What this does in 1 sentence:</strong> When a Dubai city service crashes, PulseInfra AI diagnoses the fault,
        checks the fix with a strict <strong>Safety Shield</strong> before touching the server, heals it in seconds, and logs every step permanently.
        <span style="color:#475569;"> (3-node digital-twin demo • Create AI Agents Championship)</span>
      </p>
      <div style="display:flex;gap:10px;flex-wrap:wrap;font-size:13px;font-weight:700;color:#0369A1;">
        <span style="background:#FFFFFF;padding:5px 11px;border:1.5px solid #0EA5E9;border-radius:8px;">1. Click any Demo Button below</span>
        <span style="background:#FFFFFF;padding:5px 11px;border:1.5px solid #0EA5E9;border-radius:8px;">2. Watch Shape Map &amp; Safety Shield</span>
        <span style="background:#FFFFFF;padding:5px 11px;border:1.5px solid #0EA5E9;border-radius:8px;">3. Read the 3 Story Cards (or open Technical Details)</span>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.header("Judge Settings")
    st.caption("Adjust downtime economics or switch between live Groq AI and offline backup.")
    sla_label = st.selectbox(
        "Downtime Cost Tier",
        list(SLA_TIERS.keys()),
        index=0,
        help="Gartner enterprise benchmark: AED 20,500/min (~$5,600/min).",
    )
    cost_per_min = SLA_TIERS[sla_label]
    baseline_min = st.slider(
        "Human Engineer Fix Time (min)",
        45,
        90,
        60,
        help="Typical manual recovery time used to estimate savings.",
    )
    offline_only = st.toggle(
        "Force Offline RAG Mode",
        value=False,
        help="Use built-in runbooks instead of calling the cloud Groq API.",
    )
    st.divider()
    key_ready = is_usable_api_key(_resolve_groq_key())
    if offline_only:
        st.caption("AI Mode: `Offline RAG Mode (Forced)`")
    elif key_ready:
        st.caption(f"Configured AI: `Groq {orch.engine.model}`")
    else:
        st.caption("AI Mode: `In-Context RAG Fallback (No API Key)`")
    if orch.last_plan is not None and orch.last_plan.fallback_reason:
        st.warning(f"Last run used RAG fallback ({orch.last_plan.fallback_reason})")
    st.caption(f"Sandbox: `{orch.sandbox.mode_name}`")
    st.divider()
    if st.button("Reset Demo State", width="stretch"):
        orch.ledger.clear()
        st.session_state.orch = _init_orchestrator()
        st.session_state.banner = "Demo state reset — all 3 Dubai services online"
        st.session_state.story = _default_story()
        st.rerun()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Est. Money Saved (KPI)", f"AED {orch.aed_saved_total:,.0f}")
c2.metric("Outages Auto-Healed", orch.incidents_healed)
c3.metric("Dangerous Commands Blocked", orch.blocked_attacks)
ok_chain, chain_msg = orch.ledger.verify_chain()
c4.metric("Tamper-Proof Audit Log", "VERIFIED" if ok_chain else "ALERT")

st.markdown(
    """
    <div class="legend-bar">
      <span>🟢 <strong style="color:#16A34A;">Green Circle</strong> = Service Online</span>
      <span>⚙️ <strong style="color:#0284C7;">Sky-Blue Gear</strong> = AI Testing Fix</span>
      <span>🔴 <strong style="color:#DC2626;">Red Hexagon</strong> = Service Crashed</span>
      <span>🔺 <strong style="color:#DC2626;">Red Triangle</strong> = Disk 100% Full</span>
      <span>🛡️ <strong style="color:#0284C7;">Blue Shield</strong> = Dangerous AI Command Blocked</span>
    </div>
    """,
    unsafe_allow_html=True,
)

topo_slot = st.empty()


def _render_step(_node: NodeRuntimeStatus, note: str) -> None:
    st.session_state.banner = note
    with topo_slot:
        st.iframe(render_topology_svg(orch.nodes, note), height=420)
    time.sleep(0.25)


with topo_slot:
    st.iframe(render_topology_svg(orch.nodes, st.session_state.banner), height=420)

st.subheader("Live Demo Controls — Click Any Incident to Watch PulseInfra AI Respond")
btn_cols = st.columns([1.25, 1.25, 1.25, 1.35, 0.9])
for idx, (sid, label, help_txt) in enumerate(JUDGE_SCENARIOS):
    if btn_cols[idx].button(label, width="stretch", help=help_txt):
        res = trigger_chaos_scenario(
            orch,
            sid,
            baseline_min,
            cost_per_min,
            step_callback=_render_step,
            offline_only=offline_only,
        )
        st.session_state.story = _story_from_result(label, res, baseline_min)
        if res["status"] == "HEALTHY":
            st.session_state.banner = f"FIXED in {res['mttr_sec']}s! Est. AED {res['aed_saved']:,.0f} saved"
        elif res["status"] == "BLOCKED_HITL":
            st.session_state.banner = "SAFETY SHIELD ACTIVATED: Unsafe command blocked before execution!"
        else:
            st.session_state.banner = f"{label} -> {res['status']}"
        st.rerun()

if btn_cols[4].button("Reset", width="stretch", help="Reset all nodes, audit state, and counters to healthy defaults."):
    orch.ledger.clear()
    st.session_state.orch = _init_orchestrator()
    st.session_state.banner = "Demo state reset — all 3 Dubai services online"
    st.session_state.story = _default_story()
    st.rerun()

for nid, pending in list(orch.pending_hitl.items()):
    all_audits = [*pending.audits, *([pending.probe_audit] if pending.probe_audit else [])]
    blocked_findings = [
        f"{f.rule_id} ({f.offending_token}): {f.message}"
        for a in all_audits
        if not a.allowed
        for f in a.findings
    ]
    hard_blocked = any((not a.allowed and not a.overridable) for a in all_audits)
    st.markdown(
        f"""
        <div style="background:#FEF2F2;border:3px solid #DC2626;border-radius:12px;padding:14px 16px;margin:10px 0;">
          <h4 style="margin:0 0 6px 0;color:#991B1B;font-size:17px;">HUMAN REVIEW REQUIRED — SAFETY SHIELD ACTIVATED ({html.escape(nid.value, quote=True)})</h4>
          <p style="margin:0;color:#7F1D1D;font-size:14px;line-height:1.45;">
            Execution was stopped <strong>before touching the server</strong> because the proposed command triggered a security rule below.
          </p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.code("\n".join(pending.plan.commands) or "<no commands>", language="bash")
    st.caption(f"Verification probe: `{pending.plan.verification_probe}`")
    if blocked_findings:
        st.code("\n".join(blocked_findings), language="text")

    h1, h2 = st.columns(2)
    if h1.button(f"Block & Keep Dubai Safe ({nid.value})", type="primary", width="stretch"):
        res = orch.reject_hitl(nid, step_callback=_render_step)
        if res["status"] == "REJECTED_RESTORED_HEALTHY":
            st.session_state.banner = "Attack blocked by human operator — Dubai service stays safe & online!"
            st.session_state.story = {
                "what_broke": f"Blocked plan on {nid.value}.",
                "what_ai_did": "Security Shield stopped it and human operator rejected it.",
                "result": "Server kept 100% intact and decision recorded in SHA-256 audit log.",
                "kind": "green",
            }
        else:
            st.session_state.banner = f"Plan rejected; {nid.value} still requires manual SRE attention."
            st.session_state.story = {
                "what_broke": f"Blocked plan on {nid.value} while service remains unhealthy.",
                "what_ai_did": "Operator rejected the unsafe fix rather than risking damage.",
                "result": "Escalated to human SRE; audit trail verified.",
                "kind": "red",
            }
        st.rerun()

    with h2:
        if hard_blocked:
            st.info("Policy lock: Hard-blocked destructive/obfuscated commands cannot be overridden from the UI.")
        else:
            confirm_override = st.checkbox(f"I reviewed all commands for {nid.value}", key=f"confirm_{nid.value}")
            if st.button(f"Approve & Execute ({nid.value})", width="stretch", disabled=not confirm_override):
                res = orch.approve_hitl(nid, approver="operator-confirmed", step_callback=_render_step)
                st.session_state.banner = f"Operator approval result -> {res['status']}"
                st.session_state.story = _story_from_result(f"Override ({nid.value})", res, baseline_min)
                st.rerun()

story = st.session_state.story
story_kind = story["kind"] if story["kind"] in ALLOWED_STORY_KINDS else "sky"
if orch.last_plan is not None:
    if orch.last_plan.engine_mode == "rag_offline_fallback":
        ai_badge = "Offline RAG Fallback"
    elif orch.last_plan.engine_mode == "manual_injection":
        ai_badge = "Simulated Attack Test"
    else:
        ai_badge = f"Groq {orch.last_plan.model_name or orch.engine.model} (Live)"
else:
    ai_badge = "Offline RAG Mode" if (offline_only or not key_ready) else f"Groq {orch.engine.model} Ready"

s1, s2, s3 = st.columns(3)
with s1:
    st.markdown(
        f'<div class="story-card red"><h4>1. What Broke</h4><p>{html.escape(story["what_broke"], quote=True)}</p></div>',
        unsafe_allow_html=True,
    )
with s2:
    st.markdown(
        f'<div class="story-card sky"><h4>2. What PulseInfra AI Did Safely '
        f'<span style="font-size:11px;background:#E0F2FE;border:1px solid #0EA5E9;padding:2px 6px;border-radius:5px;color:#0369A1;">'
        f'{html.escape(ai_badge, quote=True)}</span></h4><p>{html.escape(story["what_ai_did"], quote=True)}</p></div>',
        unsafe_allow_html=True,
    )
with s3:
    st.markdown(
        f'<div class="story-card {story_kind}"><h4>3. Result &amp; Est. AED Saved</h4><p>{html.escape(story["result"], quote=True)}</p></div>',
        unsafe_allow_html=True,
    )

st.divider()
st.subheader("5. Dubai Peak-Hour Log Storm Stress Test (Lakhs of Logs)")
st.caption(
    "Streams 100,000 to 500,000 noisy server logs in constant memory — redacts secrets, strips hidden attacks, "
    "and deduplicates 500 identical fleet alerts into 1 AI call before Groq ever reads a single token."
)
storm_c1, storm_c2, storm_c3 = st.columns([1.4, 1.3, 1.3])
storm_volumes = {
    "100,000 lines (1 Lakh)": 100_000,
    "250,000 lines (2.5 Lakhs)": 250_000,
    "500,000 lines (5 Lakhs)": 500_000,
}
storm_label = storm_c1.selectbox("Log Storm Volume", list(storm_volumes.keys()), index=0)
if storm_c2.button("Run 1 Lakh Log Storm", width="stretch"):
    with st.spinner(f"Streaming {storm_volumes[storm_label]:,} logs..."):
        stats = run_log_storm_benchmark(
            node_id=NodeId.DUBAINOW_GATEWAY,
            total_lines=storm_volumes[storm_label],
            duplicate_alerts=500,
        )
    st.session_state.storm_stats = stats

storm_stats = st.session_state.get("storm_stats")
if storm_stats is not None:
    if storm_c3.button("Send 3-Line Signature to AI", width="stretch"):
        orch.sandbox.inject_syntax_crash()
        res = orch.handle_incident(
            NodeId.DUBAINOW_GATEWAY,
            storm_stats.compact_log.compacted_text,
            ShapeState.CRASH_HEXAGON,
            human_baseline_min=baseline_min,
            cost_per_min_aed=cost_per_min,
            step_callback=_render_step,
            offline_only=offline_only,
        )
        st.session_state.story = _story_from_result("Log Storm Recovery", res, baseline_min)
        st.session_state.banner = (
            f"1-Lakh Log Storm healed in {res.get('mttr_sec', '?')}s! (Status: {res['status']})"
        )
        st.rerun()

    sm1, sm2, sm3, sm4 = st.columns(4)
    sm1.metric("Compressed", f"{storm_stats.total_lines:,} -> 3", f"{storm_stats.reduction_pct:.3f}% cut")
    sm2.metric("Real Throughput", f"{storm_stats.lines_per_sec:,.0f} lines/s", f"{storm_stats.elapsed_sec:.2f}s total")
    sm3.metric(
        "Threats Scrubbed",
        f"{storm_stats.compact_log.redacted_secrets_count + storm_stats.compact_log.injection_attempts_stripped}",
        f"{storm_stats.compact_log.redacted_secrets_count} secrets • {storm_stats.compact_log.injection_attempts_stripped} injections",
    )
    sm4.metric(
        "Fleet Dedup",
        f"{storm_stats.duplicate_alerts} -> {storm_stats.unique_incidents} call",
        f"~{storm_stats.estimated_raw_tokens:,} -> {storm_stats.compacted_tokens} tok",
    )
    st.code(
        f"SHA-256 Fingerprint: {storm_stats.compact_log.fingerprint} ({storm_stats.compact_log.fault_category})\n"
        + storm_stats.compact_log.compacted_text,
        language="text",
    )

st.divider()
with st.expander("For Technical Judges: Under the Hood (AST Gatekeeper, Agent Thoughts & SHA-256 Audit)", expanded=False):
    tab_thoughts, tab_redteam, tab_audit = st.tabs(
        ["Agent Thoughts", "AST Red-Team Tester", "SHA-256 Audit & Rollback"]
    )
    with tab_thoughts:
        if orch.last_thoughts:
            st.code("\n".join(orch.last_thoughts[-12:]), language="text")
        else:
            st.info("Run any test above to inspect the live 6-layer reasoning trace.")

    with tab_redteam:
        preset = st.selectbox("Quick-Pick Red-Team Payload", ["(custom)"] + RED_TEAM_PAYLOADS)
        default_cmd = RED_TEAM_PAYLOADS[0] if preset == "(custom)" else preset
        red_cmd = st.text_input("Test any Linux command against bashlex AST Gatekeeper", value=default_cmd)
        if st.button("Validate AST"):
            audit = validate_command_ast(red_cmd)
            if audit.allowed:
                st.success(f"ALLOWED ({audit.tier.value}) | binaries={audit.normalized_binaries}")
            else:
                findings_txt = "\n".join(f"{f.rule_id}: {f.message}" for f in audit.findings)
                st.error(f"BLOCKED ({audit.tier.value}, overridable={audit.overridable})")
                st.code(findings_txt, language="text")

    with tab_audit:
        snaps = list(reversed(orch.ledger.snapshot_order))
        selected_snap = st.selectbox("Select Snapshot", snaps) if snaps else None
        col_rb, col_ver = st.columns(2)
        if col_rb.button("1-Click Rollback Selected Snapshot"):
            if selected_snap:
                rb = orch.rollback_snapshot(selected_snap)
                st.session_state.banner = f"Rolled back {rb['node_id']} to {rb['snapshot_id']}"
                st.session_state.story = {
                    "what_broke": f"Manual rollback requested for {rb['node_id']}.",
                    "what_ai_did": f"Verified SHA-256 digest and restored snapshot {rb['snapshot_id']}.",
                    "result": "Sandbox files, services, and node shape synchronized.",
                    "kind": "sky",
                }
                st.rerun()
            else:
                st.warning("No snapshots captured yet. Run a healing scenario first.")
        if col_ver.button("Verify SHA-256 Audit Chain"):
            ok, msg = orch.ledger.verify_chain()
            st.info(msg if ok else f"ALERT: {msg}")

        st.subheader("Latest Tamper-Evident SHA-256 Audit Events")
        if not ok_chain:
            st.error(chain_msg)
        audit_rows = [
            {
                "Seq": evt.seq,
                "UTC Time": evt.timestamp_utc,
                "Node": evt.node_id,
                "Phase": evt.phase,
                "Action": evt.action,
                "SHA-256 Hash": evt.entry_hash[:16] + "...",
            }
            for evt in reversed(orch.ledger.events[-12:])
        ]
        if audit_rows:
            st.dataframe(audit_rows, width="stretch", hide_index=True)
        else:
            st.info("No audit events recorded yet.")
