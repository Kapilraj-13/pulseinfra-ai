"""Canonical domain models, enums, and immutable state contracts for PulseInfra AI."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Optional


class NodeId(str, Enum):
    """Supported Dubai infrastructure simulation targets."""

    DUBAINOW_GATEWAY = "DubaiNow_Gateway"
    RTA_TRANSIT_NODE = "RTA_Transit_Node"
    SALIK_PAYMENT_DB = "Salik_Payment_DB"


class AgentPhase(str, Enum):
    """Closed-loop autonomous agent FSM phases."""

    HEALTHY = "HEALTHY"
    FAULT_DETECTED = "FAULT_DETECTED"
    LOG_COMPACTED = "LOG_COMPACTED"
    REASONING = "REASONING"
    AST_VALIDATING = "AST_VALIDATING"
    BLOCKED_HITL = "BLOCKED_HITL"
    SNAPSHOTTING = "SNAPSHOTTING"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    ROLLING_BACK = "ROLLING_BACK"
    ESCALATED = "ESCALATED"


class ShapeState(str, Enum):
    """Visual topology shape identifiers rendered by topology_ui."""

    HEALTHY_CIRCLE = "GREEN_CIRCLE"
    HEALING_GEAR = "SKYBLUE_GEAR"
    CRASH_HEXAGON = "RED_FRACTURED_HEXAGON"
    DISK_FULL_TRIANGLE = "RED_EXPAND_TRIANGLE"
    AST_BLOCKED_SHIELD = "BLUE_PADLOCK_SHIELD"


class SecurityTier(str, Enum):
    """Capability-scoped AST security tiers."""

    TIER_0_READONLY = "TIER_0_READONLY"
    TIER_1_BOUNDED_HEAL = "TIER_1_BOUNDED_HEAL"
    TIER_2_BLOCKED = "TIER_2_BLOCKED"


FaultCategory = Literal["SYNTAX_CRASH", "DISK_FULL", "DEAD_PORT", "UNKNOWN"]
EngineMode = Literal["groq_live", "groq_gpt_oss_120b", "groq_llama33_70b", "rag_offline_fallback", "manual_injection"]


@dataclass(frozen=True)
class CompactLog:
    """Compacted 3-line fault signature with redaction and injection telemetry."""

    node_id: NodeId
    raw_line_count: int
    signature_lines: tuple[str, str, str]
    fingerprint: str
    fault_category: FaultCategory
    injection_attempts_stripped: int
    compacted_text: str
    redacted_secrets_count: int = 0


@dataclass(frozen=True)
class RemediationPlan:
    """Structured remediation plan returned by LLM or runbook fallback."""

    diagnosis: str
    root_cause_category: Literal["SYNTAX_CRASH", "DISK_FULL", "DEAD_PORT", "ROGUE_TEST", "UNKNOWN"]
    commands: list[str]
    verification_probe: str
    rag_citation: str
    confidence: float
    engine_mode: EngineMode
    model_name: str = ""
    fallback_reason: str = ""


@dataclass(frozen=True)
class ASTFinding:
    """Single security rule finding emitted by bashlex AST validation."""

    rule_id: str
    severity: Literal["INFO", "WARN", "BLOCK"]
    message: str
    offending_token: str


@dataclass(frozen=True)
class ASTAuditResult:
    """Result of validating a command string against the AST security policy."""

    command: str
    allowed: bool
    tier: SecurityTier
    normalized_binaries: list[str]
    findings: list[ASTFinding] = field(default_factory=list)
    requires_hitl: bool = False
    overridable: bool = True


@dataclass(frozen=True)
class CommandExecResult:
    """Execution result returned by SandboxBackend."""

    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float


@dataclass(frozen=True)
class ConfigSnapshot:
    """Point-in-time snapshot captured before mutating sandbox state."""

    snapshot_id: str
    node_id: NodeId
    created_at_utc: str
    files: dict[str, str]
    services: dict[str, bool]
    ports: dict[int, bool]
    disk_used_mb: float
    payload_sha256: str = ""


@dataclass(frozen=True)
class AuditEvent:
    """Immutable hash-chained audit record."""

    seq: int
    timestamp_utc: str
    node_id: str
    phase: str
    action: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


@dataclass
class NodeRuntimeStatus:
    """Live telemetry state for a single topology node."""

    node_id: NodeId
    shape: ShapeState
    phase: AgentPhase
    service_name: str
    port: int
    port_open: bool
    disk_used_mb: float
    disk_quota_mb: float
    last_error: str = ""
    last_snapshot_id: Optional[str] = None
    heal_attempts: int = 0


@dataclass
class PendingHITL:
    """Suspended remediation awaiting explicit human review."""

    node_id: NodeId
    initial_shape: ShapeState
    plan: RemediationPlan
    audits: list[ASTAuditResult]
    human_baseline_min: float
    cost_per_min_aed: float
    started_at_perf: float
    probe_audit: Optional[ASTAuditResult] = None
    fault_was_active: bool = False
