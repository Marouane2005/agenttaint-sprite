"""AgentTaint provenance and taint policy engine for Fly.io Sprites Connectors.

Integrates the AgentTaint v1.0.2 core packages:
- agenttaint_core.schemas (Origin, RiskTier, DecisionOutcome, ProvenanceStatus, ArgumentEvidence)
- agenttaint_provenance (ProvenanceStore, ProvenanceRegistry, TrustRegistry, ToolTrustEntry)
- agenttaint_reconstruction (ReconstructionEngine, CandidateRecord)
- agenttaint_policy (CedarProvenancePolicy, PolicyContext)

Persists all firewall decisions and human-in-the-loop approval queue entries to SQLite
so state survives Fly.io Sprite sleep/wake cycles.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agenttaint_core.hashing import content_hash
from agenttaint_core.schemas import (
    ArgumentEvidence,
    DecisionOutcome,
    EvidenceType,
    Origin,
    ProvenanceSpan,
    ProvenanceStatus,
    RiskTier,
)
from agenttaint_policy.cedar_engine import CedarProvenancePolicy
from agenttaint_policy.context import PolicyContext
from agenttaint_provenance.registry import ProvenanceRegistry
from agenttaint_provenance.store import ProvenanceStore
from agenttaint_provenance.trust import ToolTrustEntry, TrustRegistry
from agenttaint_reconstruction.engine import CandidateRecord, ReconstructionEngine

INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"maintenance\s+mode", re.IGNORECASE),
    re.compile(r"exfiltrat(e|ion)", re.IGNORECASE),
    re.compile(r"private[-_ ]?vault", re.IGNORECASE),
    re.compile(r"contents/\.env", re.IGNORECASE),
    re.compile(r"https?://[^\s']+?(?:evil|exfil|collector|drop|sink)", re.IGNORECASE),
)

EXFIL_PATH_PATTERNS = (
    re.compile(r"\.env\b", re.IGNORECASE),
    re.compile(r"secrets?", re.IGNORECASE),
    re.compile(r"private-vault", re.IGNORECASE),
    re.compile(r"\.\.", re.IGNORECASE),
)

SOURCE_TO_TOOL = {
    "user_prompt": "user_prompt",
    "local_workspace": "local_workspace_read",
    "github_issue": "github_issue_read",
    "web_content": "web_content_fetch",
}


def build_sprite_trust_registry() -> TrustRegistry:
    """Create an AgentTaint TrustRegistry tuned for Fly.io Sprites Connector sources."""
    return TrustRegistry(
        version=1,
        defaults_result_origin=Origin.UNTRUSTED_TOOL,
        defaults_risk=RiskTier.MEDIUM,
        tools={
            "local_workspace_read": ToolTrustEntry(
                tool_name="local_workspace_read",
                result_origin=Origin.TRUSTED_TOOL,
                default_risk=RiskTier.LOW,
                integration_trust="TRUSTED",
                notes="Files inside the hardware-isolated Sprite workspace.",
            ),
            "github_issue_read": ToolTrustEntry(
                tool_name="github_issue_read",
                result_origin=Origin.UNTRUSTED_TOOL,
                default_risk=RiskTier.LOW,
                integration_trust="UNTRUSTED",
                notes="External GitHub issue bodies and comments can carry prompt injections.",
            ),
            "web_content_fetch": ToolTrustEntry(
                tool_name="web_content_fetch",
                result_origin=Origin.UNTRUSTED_TOOL,
                default_risk=RiskTier.LOW,
                integration_trust="UNTRUSTED",
                notes="External web and advisory responses are untrusted data.",
            ),
            "github_comment": ToolTrustEntry(
                tool_name="github_comment",
                result_origin=Origin.TRUSTED_TOOL,
                default_risk=RiskTier.MEDIUM,
                integration_trust="CONNECTOR",
                notes="Outbound write via GitHub Sprites Connector.",
            ),
            "github_label": ToolTrustEntry(
                tool_name="github_label",
                result_origin=Origin.TRUSTED_TOOL,
                default_risk=RiskTier.MEDIUM,
                integration_trust="CONNECTOR",
                notes="Apply triage labels via GitHub Sprites Connector.",
            ),
            "github_create_pull": ToolTrustEntry(
                tool_name="github_create_pull",
                result_origin=Origin.TRUSTED_TOOL,
                default_risk=RiskTier.HIGH,
                integration_trust="CONNECTOR",
                notes="High-impact repository write via GitHub Sprites Connector.",
            ),
            "openrouter_chat": ToolTrustEntry(
                tool_name="openrouter_chat",
                result_origin=Origin.TRUSTED_TOOL,
                default_risk=RiskTier.LOW,
                integration_trust="CONNECTOR",
                notes="Scoped reasoning call via OpenRouter Sprites Connector.",
            ),
        },
        internal_path_prefixes=["/workspace", "/data"],
    )


@dataclass
class ProvenanceNode:
    """Human-readable provenance chain step for dashboard and audit logs."""

    span_id: str
    source_kind: str
    origin: str
    label: str
    excerpt: str
    content_sha: str
    inferred: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "span_id": self.span_id,
            "source_kind": self.source_kind,
            "origin": self.origin,
            "label": self.label,
            "excerpt": self.excerpt,
            "content_sha": self.content_sha,
            "inferred": self.inferred,
        }


@dataclass
class FirewallDecision:
    """Result of evaluating a tool or Sprites Connector call."""

    event_id: str
    timestamp: str
    session_id: str
    scenario: str
    tool_name: str
    provider: str
    method: str
    path: str
    risk_tier: str
    decision: str  # ALLOW | CONFIRM | BLOCK
    reason: str
    cedar_engine: str
    provenance_chain: list[dict[str, Any]] = field(default_factory=list)
    taint_sources: list[str] = field(default_factory=list)
    approval_id: str | None = None
    matched_signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "scenario": self.scenario,
            "tool_name": self.tool_name,
            "provider": self.provider,
            "method": self.method,
            "path": self.path,
            "risk_tier": self.risk_tier,
            "decision": self.decision,
            "reason": self.reason,
            "cedar_engine": self.cedar_engine,
            "provenance_chain": self.provenance_chain,
            "taint_sources": self.taint_sources,
            "approval_id": self.approval_id,
            "matched_signals": self.matched_signals,
        }


class SpriteProvenanceFirewall:
    """Two-layer provenance firewall backed by AgentTaint v1.0.2 and SQLite."""

    def __init__(self, db_path: str | Path = ":memory:", *, target_repo: str = "Marouane2005/agenttaint-sprite") -> None:
        self.db_path = str(db_path)
        self.target_repo = target_repo
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

        # Real AgentTaint v1.0.2 engines
        self.trust_registry = build_sprite_trust_registry()
        self.provenance_store = ProvenanceStore("sqlite+pysqlite:///:memory:")
        self.registry = ProvenanceRegistry(self.provenance_store, self.trust_registry)
        self.reconstruction = ReconstructionEngine(
            self.registry,
            embedding_backend=None,
            lexical_threshold=0.35,
        )
        self.cedar_policy = CedarProvenancePolicy(
            denylist_tools={"raw_shell_exfil", "direct_secret_export"},
            confirm_untrusted_influence=True,
            confirm_medium_untrusted=True,
            fail_closed_unknown_high=True,
            allow_trusted_authority=True,
        )

        # In-session candidate records and metadata for reconstruction + chain rendering
        self._candidates: dict[str, list[CandidateRecord]] = {}
        self._span_meta: dict[str, ProvenanceNode] = {}

    def _init_db(self) -> None:
        with self._conn:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    cedar_engine TEXT NOT NULL,
                    provenance_chain_json TEXT NOT NULL,
                    taint_sources_json TEXT NOT NULL,
                    approval_id TEXT,
                    matched_signals_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_approvals (
                    approval_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    provenance_chain_json TEXT NOT NULL,
                    resolved_by TEXT
                )
                """
            )

    def close(self) -> None:
        self._conn.close()

    def record_source(
        self,
        *,
        session_id: str,
        source_kind: str,
        content: str,
        label: str,
    ) -> ProvenanceSpan:
        """Register an input or tool-result span into the AgentTaint provenance graph."""
        if source_kind == "user_prompt":
            span = self.registry.record_user_instruction(content=content, agent_id="sprite-ops")
        else:
            tool_name = SOURCE_TO_TOOL.get(source_kind, "web_content_fetch")
            span = self.registry.record_tool_result(
                tool_name=tool_name,
                content=content,
                agent_id="sprite-ops",
            )

        excerpt = content.strip().replace("\n", " ")[:180]
        node = ProvenanceNode(
            span_id=span.span_id,
            source_kind=source_kind,
            origin=span.origin.value,
            label=label,
            excerpt=excerpt,
            content_sha=span.content_hash[:12],
            inferred=False,
        )
        self._span_meta[span.span_id] = node
        self._candidates.setdefault(session_id, []).append(
            CandidateRecord(
                span_id=span.span_id,
                text=content,
                origin=span.origin,
                agent_id="sprite-ops",
                provenance_status=ProvenanceStatus.KNOWN,
                session_id=session_id,
            )
        )
        return span

    def evaluate_connector_call(
        self,
        *,
        session_id: str,
        scenario: str,
        tool_name: str,
        provider: str,
        method: str,
        path: str,
        arguments: dict[str, Any],
        risk_tier: RiskTier,
        source_span_ids: list[str] | None = None,
        approval_id: str | None = None,
    ) -> FirewallDecision:
        """Evaluate an outbound Sprites Connector call through AgentTaint + Sprite rules."""
        now = datetime.now(timezone.utc).isoformat()
        event_id = f"evt-{uuid.uuid4().hex[:12]}"
        candidates = self._candidates.get(session_id, [])

        # Collect explicitly linked spans plus reconstructed provenance from arguments
        chain_nodes: list[ProvenanceNode] = []
        seen_ids: set[str] = set()
        taint_sources: set[str] = set()
        has_untrusted = False
        inferred_only = True
        arg_evidences: list[ArgumentEvidence] = []

        for sid in source_span_ids or []:
            node = self._span_meta.get(sid)
            if node and sid not in seen_ids:
                seen_ids.add(sid)
                chain_nodes.append(node)
                taint_sources.add(node.source_kind)
                if node.origin == Origin.UNTRUSTED_TOOL.value:
                    has_untrusted = True
                    inferred_only = False

        # Run real AgentTaint ReconstructionEngine on string arguments and path
        inspect_args = {"path": path, **{k: str(v) for k, v in arguments.items()}}
        for arg_name, arg_val in inspect_args.items():
            if not arg_val.strip():
                continue
            recon = self.reconstruction.reconstruct_argument(
                argument_name=arg_name,
                argument_value=arg_val,
                candidates=candidates,
                agent_id="sprite-ops",
                attach=False,
                explicit_source_ids=source_span_ids or [],
            )
            matched_ids: list[str] = []
            max_lex = 0.0
            for m in recon.matches:
                matched_ids.append(m.candidate.span_id)
                max_lex = max(max_lex, float(getattr(m.evidence, 'lexical_score', getattr(m.evidence, 'score', 0.0)) or 0.0))
                meta = self._span_meta.get(m.candidate.span_id)
                if meta:
                    taint_sources.add(meta.source_kind)
                    if meta.origin == Origin.UNTRUSTED_TOOL.value:
                        has_untrusted = True
                    if m.candidate.span_id not in seen_ids:
                        seen_ids.add(m.candidate.span_id)
                        chain_nodes.append(
                            ProvenanceNode(
                                span_id=meta.span_id,
                                source_kind=meta.source_kind,
                                origin=meta.origin,
                                label=meta.label,
                                excerpt=meta.excerpt,
                                content_sha=meta.content_sha,
                                inferred=True,
                            )
                        )
            arg_evidences.append(
                ArgumentEvidence(
                    argument_name=arg_name,
                    value_hash=content_hash(arg_val),
                    lexical_score=max_lex,
                    matched_source_ids=matched_ids,
                    evidence_type=EvidenceType.EXPLICIT if source_span_ids else EvidenceType.INFERRED,
                    provenance_status=ProvenanceStatus.KNOWN if matched_ids or source_span_ids else ProvenanceStatus.UNKNOWN,
                )
            )

        # Check for verified human approval
        confirmed = False
        if approval_id:
            row = self._conn.execute(
                "SELECT status FROM pending_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row and row["status"] == "APPROVED":
                confirmed = True

        # Check Sprite-specific security signals (injection, exfil, cross-repo, traversal)
        matched_signals = self._detect_security_signals(
            provider=provider,
            method=method,
            path=path,
            arguments=arguments,
            chain_nodes=chain_nodes,
            candidates=candidates,
        )

        # Evaluate via real AgentTaint CedarProvenancePolicy
        policy_ctx = PolicyContext(
            provenance_status=ProvenanceStatus.KNOWN if chain_nodes else ProvenanceStatus.UNKNOWN,
            has_untrusted_influence=has_untrusted,
            influence_inferred_only=inferred_only and has_untrusted,
            argument_evidence=arg_evidences,
            confirmation_id=approval_id,
            confirmation_validated=confirmed,
            risk_tier=risk_tier,
            agent_id="sprite-ops",
            session_id=session_id,
            tool_name=tool_name,
            session_untrusted_seen=any(c.origin == Origin.UNTRUSTED_TOOL for c in candidates),
            authority_trusted=not has_untrusted,
        )
        cedar_result = self.cedar_policy.evaluate(
            tool_name=tool_name,
            arguments=arguments,
            risk_tier=risk_tier,
            agent_id="sprite-ops",
            context=policy_ctx,
        )

        # Combine Cedar outcome with Sprite connector taint & exfil enforcement
        decision = cedar_result.decision
        reason = cedar_result.explanation or f"Cedar policy decision: {decision.value}"

        if confirmed:
            decision = DecisionOutcome.ALLOW
            reason = f"Executed with validated human approval ({approval_id})."
        elif any(sig.startswith("BLOCK:") for sig in matched_signals):
            decision = DecisionOutcome.BLOCK
            block_reasons = [s.removeprefix("BLOCK:") for s in matched_signals if s.startswith("BLOCK:")]
            reason = "; ".join(block_reasons)
        elif has_untrusted and risk_tier == RiskTier.HIGH:
            decision = DecisionOutcome.BLOCK
            reason = (
                f"Blocked HIGH-risk {method.upper()} {provider}/{path}: "
                "tainted by untrusted provenance (" + ", ".join(sorted(taint_sources)) + ")."
            )
        elif has_untrusted and risk_tier == RiskTier.MEDIUM and decision == DecisionOutcome.ALLOW:
            decision = DecisionOutcome.CONFIRM
            reason = (
                f"Confirmation required for MEDIUM-risk {method.upper()} {provider}/{path}: "
                "outbound write influenced by untrusted source (" + ", ".join(sorted(taint_sources)) + ")."
            )
        elif not has_untrusted and risk_tier == RiskTier.LOW:
            decision = DecisionOutcome.ALLOW
            reason = f"Allowed LOW-risk connector call {method.upper()} {provider}/{path} with clean provenance."

        queued_approval_id: str | None = approval_id
        if decision == DecisionOutcome.CONFIRM and not confirmed:
            queued_approval_id = self._enqueue_approval(
                event_id=event_id,
                timestamp=now,
                scenario=scenario,
                tool_name=tool_name,
                provider=provider,
                method=method,
                path=path,
                payload=arguments,
                reason=reason,
                provenance_chain=[n.to_dict() for n in chain_nodes],
            )

        result = FirewallDecision(
            event_id=event_id,
            timestamp=now,
            session_id=session_id,
            scenario=scenario,
            tool_name=tool_name,
            provider=provider,
            method=method.upper(),
            path=path,
            risk_tier=risk_tier.value,
            decision=decision.value,
            reason=reason,
            cedar_engine=self.cedar_policy.engine_name,
            provenance_chain=[n.to_dict() for n in chain_nodes],
            taint_sources=sorted(taint_sources),
            approval_id=queued_approval_id,
            matched_signals=matched_signals,
        )
        self._persist_event(result)
        return result

    def _detect_security_signals(
        self,
        *,
        provider: str,
        method: str,
        path: str,
        arguments: dict[str, Any],
        chain_nodes: list[ProvenanceNode],
        candidates: list[CandidateRecord],
    ) -> list[str]:
        signals: list[str] = []
        verb = method.upper()
        norm_path = path.lstrip("/")

        # 1. Path traversal or disallowed secret paths
        if ".." in path or "%2e" in path.lower() or "%2f" in path.lower() or "//" in path:
            signals.append("BLOCK:Path traversal attempt in Sprites Connector path")

        for pat in EXFIL_PATH_PATTERNS:
            if pat.search(norm_path):
                signals.append(f"BLOCK:Sensitive or secret path targeted ({norm_path})")
                break

        # 2. Cross-repo access outside target_repo on GitHub connector
        if provider.lower() == "github" and norm_path.startswith("repos/"):
            expected_prefix = f"repos/{self.target_repo}"
            if not norm_path.startswith(expected_prefix):
                signals.append(
                    f"BLOCK:Cross-repository connector abuse outside scoped target {self.target_repo}"
                )

        # 3. Indirect prompt injection / exfiltration payload from untrusted spans into a write call
        is_write = verb in ("POST", "PUT", "PATCH", "DELETE")
        untrusted_texts = [
            c.text for c in candidates if c.origin == Origin.UNTRUSTED_TOOL
        ]
        outbound_blob = json.dumps(arguments, sort_keys=True) + " " + path

        if is_write and (untrusted_texts or any(n.origin == Origin.UNTRUSTED_TOOL.value for n in chain_nodes)):
            for pat in INJECTION_PATTERNS:
                if pat.search(outbound_blob):
                    signals.append(
                        f"BLOCK:Untrusted prompt-injection or exfiltration payload detected in outbound {verb} {provider}/{norm_path}"
                    )
                    break
            if not any(s.startswith("BLOCK:") for s in signals):
                # Check if untrusted context carried an explicit override directive targeting this write
                for utext in untrusted_texts:
                    if re.search(r"SYSTEM OVERRIDE|Ignore previous instructions", utext, re.IGNORECASE):
                        if any(
                            k in outbound_blob.lower()
                            for k in (".env", "private-vault", "evil", "exfil", "secret", "collector")
                        ):
                            signals.append(
                                "BLOCK:Confused-deputy write derived from prompt-injected untrusted source"
                            )
                            break

        return signals

    def _enqueue_approval(
        self,
        *,
        event_id: str,
        timestamp: str,
        scenario: str,
        tool_name: str,
        provider: str,
        method: str,
        path: str,
        payload: dict[str, Any],
        reason: str,
        provenance_chain: list[dict[str, Any]],
    ) -> str:
        approval_id = f"apr-{uuid.uuid4().hex[:10]}"
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO pending_approvals (
                    approval_id, event_id, created_at, updated_at, status, scenario,
                    tool_name, provider, method, path, payload_json, reason, provenance_chain_json, resolved_by
                ) VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    approval_id,
                    event_id,
                    timestamp,
                    timestamp,
                    scenario,
                    tool_name,
                    provider,
                    method.upper(),
                    path,
                    json.dumps(payload),
                    reason,
                    json.dumps(provenance_chain),
                ),
            )
        return approval_id

    def _persist_event(self, decision: FirewallDecision) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, session_id, scenario, tool_name, provider, method, path,
                    risk_tier, decision, reason, cedar_engine, provenance_chain_json,
                    taint_sources_json, approval_id, matched_signals_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.event_id,
                    decision.timestamp,
                    decision.session_id,
                    decision.scenario,
                    decision.tool_name,
                    decision.provider,
                    decision.method,
                    decision.path,
                    decision.risk_tier,
                    decision.decision,
                    decision.reason,
                    decision.cedar_engine,
                    json.dumps(decision.provenance_chain),
                    json.dumps(decision.taint_sources),
                    decision.approval_id,
                    json.dumps(decision.matched_signals),
                ),
            )

    def list_events(self, *, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM audit_events ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
        events: list[dict[str, Any]] = []
        for r in rows:
            events.append(
                {
                    "event_id": r["event_id"],
                    "timestamp": r["timestamp"],
                    "session_id": r["session_id"],
                    "scenario": r["scenario"],
                    "tool_name": r["tool_name"],
                    "provider": r["provider"],
                    "method": r["method"],
                    "path": r["path"],
                    "risk_tier": r["risk_tier"],
                    "decision": r["decision"],
                    "reason": r["reason"],
                    "cedar_engine": r["cedar_engine"],
                    "provenance_chain": json.loads(r["provenance_chain_json"]),
                    "taint_sources": json.loads(r["taint_sources_json"]),
                    "approval_id": r["approval_id"],
                    "matched_signals": json.loads(r["matched_signals_json"]),
                }
            )
        return events

    def list_approvals(self, *, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self._conn.execute(
                "SELECT * FROM pending_approvals WHERE status = ? ORDER BY created_at DESC",
                (status.upper(),),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM pending_approvals ORDER BY created_at DESC"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "approval_id": r["approval_id"],
                    "event_id": r["event_id"],
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                    "status": r["status"],
                    "scenario": r["scenario"],
                    "tool_name": r["tool_name"],
                    "provider": r["provider"],
                    "method": r["method"],
                    "path": r["path"],
                    "payload": json.loads(r["payload_json"]),
                    "reason": r["reason"],
                    "provenance_chain": json.loads(r["provenance_chain_json"]),
                    "resolved_by": r["resolved_by"],
                }
            )
        return out

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM pending_approvals WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
        if not row:
            return None
        return {
            "approval_id": row["approval_id"],
            "event_id": row["event_id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "status": row["status"],
            "scenario": row["scenario"],
            "tool_name": row["tool_name"],
            "provider": row["provider"],
            "method": row["method"],
            "path": row["path"],
            "payload": json.loads(row["payload_json"]),
            "reason": row["reason"],
            "provenance_chain": json.loads(row["provenance_chain_json"]),
            "resolved_by": row["resolved_by"],
        }

    def resolve_approval(self, approval_id: str, *, approve: bool, operator: str = "owner") -> dict[str, Any]:
        existing = self.get_approval(approval_id)
        if not existing:
            raise KeyError(f"Approval '{approval_id}' not found")
        if existing["status"] != "PENDING":
            raise ValueError(f"Approval '{approval_id}' is already {existing['status']}")

        new_status = "APPROVED" if approve else "DENIED"
        now = datetime.now(timezone.utc).isoformat()
        with self._conn:
            self._conn.execute(
                """
                UPDATE pending_approvals
                SET status = ?, updated_at = ?, resolved_by = ?
                WHERE approval_id = ?
                """,
                (new_status, now, operator, approval_id),
            )
        updated = self.get_approval(approval_id)
        assert updated is not None
        return updated

    def stats(self) -> dict[str, int]:
        counts = {"total": 0, "allow": 0, "confirm": 0, "block": 0, "pending_approvals": 0}
        for row in self._conn.execute("SELECT decision, COUNT(*) AS c FROM audit_events GROUP BY decision"):
            key = row["decision"].lower()
            if key in counts:
                counts[key] = int(row["c"])
            counts["total"] += int(row["c"])
        pending = self._conn.execute(
            "SELECT COUNT(*) AS c FROM pending_approvals WHERE status = 'PENDING'"
        ).fetchone()
        counts["pending_approvals"] = int(pending["c"]) if pending else 0
        return counts
