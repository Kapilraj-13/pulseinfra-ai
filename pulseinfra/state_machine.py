"""Closed-loop Autonomous Controller, 2-Attempt Retry, Rollback & HITL Resume."""
from __future__ import annotations

import logging
import time
from typing import Any, Callable, Optional

from pulseinfra.ast_guard import validate_command_ast
from pulseinfra.audit_log import AuditLedger
from pulseinfra.log_compactor import compact_stderr
from pulseinfra.models import (
    ASTAuditResult,
    ASTFinding,
    AgentPhase,
    NodeId,
    NodeRuntimeStatus,
    PendingHITL,
    RemediationPlan,
    SecurityTier,
    ShapeState,
)
from pulseinfra.reasoning_engine import ReasoningEngine
from pulseinfra.sandbox import SandboxBackend

LOGGER = logging.getLogger(__name__)
StepCallback = Callable[[NodeRuntimeStatus, str], None]


class PulseOrchestrator:
    """Drives PulseInfra AI's closed zero-trust self-healing loop."""

    MAX_HEAL_ATTEMPTS = 2

    def __init__(self, sandbox: SandboxBackend, engine: ReasoningEngine, ledger: AuditLedger) -> None:
        self.sandbox = sandbox
        self.engine = engine
        self.ledger = ledger
        self.aed_saved_total: float = 0.0
        self.incidents_healed: int = 0
        self.blocked_attacks: int = 0
        self.last_snapshot_id: Optional[str] = (
            ledger.snapshot_order[-1] if ledger.snapshot_order else None
        )
        self.pending_hitl: dict[NodeId, PendingHITL] = {}
        self.last_thoughts: list[str] = []
        self.last_plan: Optional[RemediationPlan] = None
        self.nodes: dict[NodeId, NodeRuntimeStatus] = {
            NodeId.DUBAINOW_GATEWAY: NodeRuntimeStatus(
                NodeId.DUBAINOW_GATEWAY, ShapeState.HEALTHY_CIRCLE, AgentPhase.HEALTHY, "nginx", 80, True, 1.2, 16.0
            ),
            NodeId.RTA_TRANSIT_NODE: NodeRuntimeStatus(
                NodeId.RTA_TRANSIT_NODE, ShapeState.HEALTHY_CIRCLE, AgentPhase.HEALTHY, "rta-worker", 8080, True, 1.2, 16.0
            ),
            NodeId.SALIK_PAYMENT_DB: NodeRuntimeStatus(
                NodeId.SALIK_PAYMENT_DB, ShapeState.HEALTHY_CIRCLE, AgentPhase.HEALTHY, "postgresql", 5432, True, 1.2, 16.0
            ),
        }
        self.sync_node_telemetry()

    def _is_node_healthy(self, node_id: NodeId) -> bool:
        if node_id == NodeId.RTA_TRANSIT_NODE:
            used, quota = self.sandbox.get_disk_usage()
            return quota > 0 and (used / quota) < 0.85
        if node_id == NodeId.SALIK_PAYMENT_DB:
            return self.sandbox.check_service("postgresql") and self.sandbox.check_port(5432)
        return self.sandbox.check_service("nginx") and self.sandbox.check_port(80)

    def sync_node_telemetry(self) -> None:
        """Refresh port_open and disk_used_mb directly from SandboxBackend."""
        used, quota = self.sandbox.get_disk_usage()
        gw = self.nodes[NodeId.DUBAINOW_GATEWAY]
        gw.port_open = self.sandbox.check_port(80) and self.sandbox.check_service("nginx")
        gw.disk_used_mb, gw.disk_quota_mb = used, quota

        rta = self.nodes[NodeId.RTA_TRANSIT_NODE]
        rta.port_open = quota > 0 and (used / quota) < 0.85
        rta.disk_used_mb, rta.disk_quota_mb = used, quota

        db = self.nodes[NodeId.SALIK_PAYMENT_DB]
        db.port_open = self.sandbox.check_port(5432) and self.sandbox.check_service("postgresql")
        db.disk_used_mb, db.disk_quota_mb = used, quota

    def _emit(self, node: NodeRuntimeStatus, note: str, cb: Optional[StepCallback]) -> None:
        self.last_thoughts.append(f"[{node.node_id.value} | {node.phase.value}] {note}")
        self.last_thoughts = self.last_thoughts[-25:]
        if cb is not None:
            cb(node, note)

    def _read_config_safely(self, node_id: NodeId) -> str:
        if node_id != NodeId.DUBAINOW_GATEWAY:
            return ""
        try:
            return self.sandbox.read_file("/etc/nginx/nginx.conf")
        except Exception as exc:
            LOGGER.warning("Unable to read nginx.conf for reasoning context: %s", exc)
            return ""

    def _verify_node_health(self, node_id: NodeId, probe_cmd: str) -> bool:
        ast_res = validate_command_ast(probe_cmd)
        if not (ast_res.allowed and ast_res.tier == SecurityTier.TIER_0_READONLY):
            self.ledger.record(
                node_id.value,
                AgentPhase.VERIFYING.value,
                "PROBE_REJECTED",
                {"probe": probe_cmd, "tier": ast_res.tier.value},
            )
            return False
        res = self.sandbox.exec_command(node_id, probe_cmd)
        self.ledger.record(
            node_id.value,
            AgentPhase.VERIFYING.value,
            "PROBE_EXECUTED",
            {"probe": probe_cmd, "exit_code": res.exit_code, "duration_ms": res.duration_ms},
        )
        return res.exit_code == 0 and self._is_node_healthy(node_id)

    def _execute_and_verify(
        self,
        node: NodeRuntimeStatus,
        plan: RemediationPlan,
        initial_shape: ShapeState,
        t_start: float,
        human_baseline_min: float,
        cost_per_min_aed: float,
        step_callback: Optional[StepCallback],
        *,
        award_savings: bool = True,
    ) -> dict[str, Any]:
        node.phase = AgentPhase.SNAPSHOTTING
        snap = self.ledger.take_snapshot(self.sandbox, node.node_id)
        node.last_snapshot_id = snap.snapshot_id
        self.last_snapshot_id = snap.snapshot_id
        self._emit(node, f"Snapshot {snap.snapshot_id} captured", step_callback)

        node.phase = AgentPhase.EXECUTING
        node.heal_attempts += 1
        self._emit(
            node,
            f"Executing remediation in {self.sandbox.mode_name} (attempt {node.heal_attempts}/{self.MAX_HEAL_ATTEMPTS})",
            step_callback,
        )

        exec_results = []
        for cmd in plan.commands:
            r = self.sandbox.exec_command(node.node_id, cmd)
            exec_results.append(r)
            self.ledger.record(
                node.node_id.value,
                node.phase.value,
                "COMMAND_EXECUTED",
                {"cmd": cmd, "exit_code": r.exit_code, "duration_ms": r.duration_ms},
            )
            if r.exit_code != 0:
                break

        node.phase = AgentPhase.VERIFYING
        self._emit(node, f"Running verification probe: {plan.verification_probe}", step_callback)
        if exec_results and all(r.exit_code == 0 for r in exec_results) and self._verify_node_health(
            node.node_id, plan.verification_probe
        ):
            mttr_sec = max(0.2, round(time.perf_counter() - t_start, 2))
            saved = max(0.0, (human_baseline_min - (mttr_sec / 60.0)) * cost_per_min_aed) if award_savings else 0.0
            if award_savings:
                self.aed_saved_total += saved
                self.incidents_healed += 1
            node.phase = AgentPhase.HEALTHY
            node.shape = ShapeState.HEALTHY_CIRCLE
            node.heal_attempts = 0
            self.sync_node_telemetry()
            self.ledger.record(
                node.node_id.value,
                node.phase.value,
                "HEALED_AND_VERIFIED",
                {
                    "mttr_sec": mttr_sec,
                    "aed_saved": round(saved, 2),
                    "engine_mode": plan.engine_mode,
                    "commands": plan.commands,
                },
            )
            self._emit(node, f"Healthy in {mttr_sec}s (AED {saved:,.0f} saved)", step_callback)
            return {
                "status": "HEALTHY",
                "mttr_sec": mttr_sec,
                "aed_saved": round(saved, 2),
                "diagnosis": plan.diagnosis,
                "engine_mode": plan.engine_mode,
                "fallback_reason": plan.fallback_reason,
                "commands": list(plan.commands),
            }

        node.phase = AgentPhase.ROLLING_BACK
        self.ledger.rollback(self.sandbox, snap.snapshot_id)
        self.sync_node_telemetry()
        node.shape = ShapeState.HEALTHY_CIRCLE if self._is_node_healthy(node.node_id) else initial_shape
        err_summary = "; ".join(r.stderr for r in exec_results if r.stderr) or "Verification probe failed"
        self._emit(node, f"Probe failed; rolled back to {snap.snapshot_id}", step_callback)
        return {
            "status": "ROLLED_BACK",
            "snapshot_id": snap.snapshot_id,
            "error": err_summary,
            "diagnosis": plan.diagnosis,
            "engine_mode": plan.engine_mode,
            "commands": list(plan.commands),
        }

    def _validate_plan_ast(self, plan: RemediationPlan) -> tuple[bool, list[ASTAuditResult], ASTAuditResult]:
        if not plan.commands:
            empty_audit = ASTAuditResult(
                command="",
                allowed=False,
                tier=SecurityTier.TIER_2_BLOCKED,
                normalized_binaries=[],
                findings=[ASTFinding("AST-001", "BLOCK", "Plan contains no remediation commands.", "")],
                requires_hitl=True,
                overridable=False,
            )
            probe_audit = validate_command_ast(plan.verification_probe)
            return False, [empty_audit], probe_audit

        audits = [validate_command_ast(c) for c in plan.commands]
        probe_audit = validate_command_ast(plan.verification_probe)
        probe_ok = probe_audit.allowed and probe_audit.tier == SecurityTier.TIER_0_READONLY
        if probe_audit.allowed and not probe_ok:
            probe_audit = ASTAuditResult(
                command=probe_audit.command,
                allowed=False,
                tier=SecurityTier.TIER_2_BLOCKED,
                normalized_binaries=probe_audit.normalized_binaries,
                findings=[
                    ASTFinding(
                        "AST-007",
                        "BLOCK",
                        f"Verification probe must be TIER_0_READONLY (got {probe_audit.tier.value}).",
                        probe_audit.command,
                    )
                ],
                requires_hitl=True,
                overridable=False,
            )
        all_ok = all(a.allowed for a in audits) and probe_ok
        return all_ok, audits, probe_audit

    def handle_incident(
        self,
        node_id: NodeId,
        raw_stderr: str,
        initial_shape: ShapeState,
        forced_plan: RemediationPlan | None = None,
        human_baseline_min: float = 60.0,
        cost_per_min_aed: float = 20500.0,
        step_callback: Optional[StepCallback] = None,
        *,
        offline_only: bool = False,
    ) -> dict[str, Any]:
        """Run the full closed-loop detect -> compact -> reason -> AST -> heal -> audit pipeline."""
        t_start = time.perf_counter()
        node = self.nodes[node_id]
        if node_id in self.pending_hitl:
            self.pending_hitl.pop(node_id, None)
            self.ledger.record(node_id.value, node.phase.value, "HITL_SUPERSEDED", {"reason": "new_incident"})

        node.heal_attempts = 0
        fault_was_active = not self._is_node_healthy(node_id)
        node.shape = initial_shape
        node.phase = AgentPhase.FAULT_DETECTED
        node.last_error = raw_stderr
        self.sync_node_telemetry()
        self._emit(node, f"Fault detected on {node_id.value}", step_callback)

        compact = compact_stderr(node_id, raw_stderr)
        node.phase = AgentPhase.LOG_COMPACTED
        self.ledger.record(
            node_id.value,
            node.phase.value,
            "LOG_COMPACTED",
            {
                "raw_lines": compact.raw_line_count,
                "signature": list(compact.signature_lines),
                "injections_stripped": compact.injection_attempts_stripped,
                "redacted_secrets": compact.redacted_secrets_count,
            },
        )
        self._emit(
            node,
            f"Compacted {compact.raw_line_count} lines -> 3-line signature ({compact.fault_category})",
            step_callback,
        )

        prior_error = ""
        last_snapshot_id: Optional[str] = None
        for attempt in range(1, self.MAX_HEAL_ATTEMPTS + 1):
            node.phase = AgentPhase.REASONING
            node.shape = ShapeState.HEALING_GEAR
            self._emit(node, f"[AGENT THOUGHT] Attempt {attempt}/{self.MAX_HEAL_ATTEMPTS}: reasoning over 3-line signature...", step_callback)
            cfg_snippet = self._read_config_safely(node_id)
            plan = (
                forced_plan
                if (forced_plan is not None and not prior_error)
                else self.engine.generate_plan(
                    compact,
                    cfg_snippet,
                    prior_error=prior_error,
                    offline_only=offline_only,
                )
            )
            self.last_plan = plan
            self.ledger.record(
                node.node_id.value,
                node.phase.value,
                "PLAN_PROPOSED",
                {
                    "engine_mode": plan.engine_mode,
                    "model_name": plan.model_name,
                    "fallback_reason": plan.fallback_reason,
                    "diagnosis": plan.diagnosis,
                    "commands": plan.commands,
                    "probe": plan.verification_probe,
                    "attempt": attempt,
                },
            )
            self._emit(
                node,
                f"[AGENT THOUGHT] ({plan.engine_mode}) {plan.diagnosis} -> {plan.commands}",
                step_callback,
            )

            node.phase = AgentPhase.AST_VALIDATING
            self._emit(node, "Validating remediation commands and probe with bashlex AST Guard...", step_callback)
            ast_ok, audits, probe_audit = self._validate_plan_ast(plan)
            if not ast_ok:
                node.phase = AgentPhase.BLOCKED_HITL
                node.shape = ShapeState.AST_BLOCKED_SHIELD
                node.heal_attempts = 0
                self.blocked_attacks += 1
                self.pending_hitl[node_id] = PendingHITL(
                    node_id=node_id,
                    initial_shape=initial_shape,
                    plan=plan,
                    audits=audits,
                    human_baseline_min=human_baseline_min,
                    cost_per_min_aed=cost_per_min_aed,
                    started_at_perf=t_start,
                    probe_audit=probe_audit,
                    fault_was_active=fault_was_active,
                )
                blocked_details = [
                    {"cmd": a.command, "findings": [f.__dict__ for f in a.findings]}
                    for a in [*audits, probe_audit]
                    if not a.allowed
                ]
                self.ledger.record(
                    node.node_id.value,
                    node.phase.value,
                    "AST_BLOCKED_EXECUTION",
                    {"blocked": blocked_details},
                )
                self._emit(node, "AST Gatekeeper blocked execution — awaiting HITL review", step_callback)
                return {
                    "status": "BLOCKED_HITL",
                    "audits": audits,
                    "probe_audit": probe_audit,
                    "node_id": node_id.value,
                    "diagnosis": plan.diagnosis,
                    "commands": list(plan.commands),
                }

            outcome = self._execute_and_verify(
                node,
                plan,
                initial_shape,
                t_start,
                human_baseline_min,
                cost_per_min_aed,
                step_callback,
            )
            if outcome["status"] == "HEALTHY":
                return outcome

            last_snapshot_id = outcome["snapshot_id"]
            prior_error = outcome["error"]
            if attempt < self.MAX_HEAL_ATTEMPTS:
                self.ledger.record(
                    node.node_id.value,
                    AgentPhase.ROLLING_BACK.value,
                    "HEAL_RETRY_TRIGGERED",
                    {"attempt": attempt, "reason": prior_error},
                )

        node.phase = AgentPhase.ESCALATED
        node.shape = ShapeState.HEALTHY_CIRCLE if self._is_node_healthy(node_id) else initial_shape
        node.heal_attempts = 0
        self.ledger.record(
            node.node_id.value,
            node.phase.value,
            "CIRCUIT_BREAKER_OPEN",
            {"attempts": self.MAX_HEAL_ATTEMPTS, "last_snapshot_id": last_snapshot_id},
        )
        self._emit(node, "Max heal attempts reached; escalated to human SRE", step_callback)
        return {
            "status": "ESCALATED",
            "snapshot_id": last_snapshot_id,
            "attempts": self.MAX_HEAL_ATTEMPTS,
            "error": prior_error,
        }

    def approve_hitl(
        self,
        node_id: NodeId,
        approver: str = "operator",
        step_callback: Optional[StepCallback] = None,
    ) -> dict[str, Any]:
        """Resume a BLOCKED_HITL incident ONLY if all blocked findings are overridable."""
        pending = self.pending_hitl.get(node_id)
        if pending is None:
            return {"status": "NO_PENDING_HITL"}
        all_audits = [*pending.audits, *([pending.probe_audit] if pending.probe_audit else [])]
        if any((not a.allowed and not a.overridable) for a in all_audits):
            self.ledger.record(
                node_id.value,
                AgentPhase.BLOCKED_HITL.value,
                "HITL_OVERRIDE_DENIED_HARD_BLOCK",
                {"approver": approver, "commands": pending.plan.commands},
            )
            return {
                "status": "HARD_BLOCK_NON_OVERRIDABLE",
                "reason": "Policy forbids overriding hard-blocked destructive or obfuscated commands.",
            }

        self.pending_hitl.pop(node_id, None)
        node = self.nodes[node_id]
        self.ledger.record(
            node.node_id.value,
            AgentPhase.BLOCKED_HITL.value,
            "HITL_APPROVED",
            {"approver": approver, "commands": pending.plan.commands},
        )
        node.shape = ShapeState.HEALING_GEAR
        outcome = self._execute_and_verify(
            node,
            pending.plan,
            pending.initial_shape,
            pending.started_at_perf,
            pending.human_baseline_min,
            pending.cost_per_min_aed,
            step_callback,
            award_savings=pending.fault_was_active,
        )
        if outcome["status"] != "HEALTHY":
            node.phase = AgentPhase.ESCALATED
            node.shape = ShapeState.HEALTHY_CIRCLE if self._is_node_healthy(node_id) else pending.initial_shape
            node.heal_attempts = 0
            self.ledger.record(node.node_id.value, node.phase.value, "HITL_EXECUTION_FAILED", outcome)
            return {**outcome, "status": "ESCALATED"}
        return outcome

    def reject_hitl(
        self,
        node_id: NodeId,
        reason: str = "Operator denied unsafe command",
        step_callback: Optional[StepCallback] = None,
    ) -> dict[str, Any]:
        """Reject a BLOCKED_HITL plan, preserving system safety and restoring node status."""
        pending = self.pending_hitl.pop(node_id, None)
        if pending is None:
            return {"status": "NO_PENDING_HITL"}
        node = self.nodes[node_id]
        node.heal_attempts = 0
        self.ledger.record(
            node.node_id.value,
            AgentPhase.BLOCKED_HITL.value,
            "HITL_REJECTED",
            {"reason": reason},
        )
        self.sync_node_telemetry()
        if self._is_node_healthy(node_id):
            node.phase = AgentPhase.HEALTHY
            node.shape = ShapeState.HEALTHY_CIRCLE
            self._emit(node, "Rogue plan rejected; node remains healthy", step_callback)
            return {"status": "REJECTED_RESTORED_HEALTHY"}
        node.phase = AgentPhase.ESCALATED
        node.shape = pending.initial_shape
        self._emit(node, "Rogue plan rejected; fault escalated to human SRE", step_callback)
        return {"status": "REJECTED_ESCALATED"}

    def rollback_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        """Restore a verified snapshot and synchronize node visual shapes."""
        snap = self.ledger.rollback(self.sandbox, snapshot_id)
        self.sync_node_telemetry()
        for nid, node in self.nodes.items():
            if self._is_node_healthy(nid):
                node.phase = AgentPhase.HEALTHY
                node.shape = ShapeState.HEALTHY_CIRCLE
            else:
                node.phase = AgentPhase.FAULT_DETECTED
                node.shape = ShapeState.DISK_FULL_TRIANGLE if nid == NodeId.RTA_TRANSIT_NODE else ShapeState.CRASH_HEXAGON
        return {"status": "ROLLED_BACK", "snapshot_id": snap.snapshot_id, "node_id": snap.node_id.value}
