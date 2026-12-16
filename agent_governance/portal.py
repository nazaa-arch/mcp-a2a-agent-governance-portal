"""High-level facade coordinating inventory, access policies, and security incidents."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .demo_catalog import build_demo_catalog
from .incidents import IncidentTracker
from .models import (
    AccessPolicy,
    AgentRecord,
    AgentStatus,
    IncidentCategory,
    IncidentSeverity,
    IncidentStatus,
    PolicyDecision,
    PolicyEvaluationRequest,
    SecurityIncident,
    TrustTier,
)
from .policy_engine import PolicyEngine
from .registry import InventoryRegistry
from .store import GovernanceStore


class GovernancePortal:
    """Unified portal service combining MCP + A2A inventory, policies, and incidents."""

    def __init__(
        self,
        registry: Optional[InventoryRegistry] = None,
        policy_engine: Optional[PolicyEngine] = None,
        incidents: Optional[IncidentTracker] = None,
        store: Optional[GovernanceStore] = None,
    ) -> None:
        self.registry = registry or InventoryRegistry()
        self.policy_engine = policy_engine or PolicyEngine()
        self.incidents = incidents or IncidentTracker()
        self.store = store

    @classmethod
    def from_store(cls, path: str | Path, seed_if_missing: bool = False) -> "GovernancePortal":
        store = GovernanceStore(path)
        if store.exists():
            registry, engine, tracker = store.load()
            return cls(registry=registry, policy_engine=engine, incidents=tracker, store=store)
        portal = cls(store=store)
        if seed_if_missing:
            portal.seed_demo(overwrite=True)
        return portal

    def save(self) -> None:
        if self.store is not None:
            self.store.save(self.registry, self.policy_engine, self.incidents)

    def seed_demo(self, overwrite: bool = False) -> None:
        if not overwrite and self.registry.list_agents():
            return
        agents, policies, incidents = build_demo_catalog()
        self.registry = InventoryRegistry(agents)
        self.policy_engine = PolicyEngine(policies)
        self.incidents = IncidentTracker(incidents)
        self.save()

    def register_agent(self, agent: AgentRecord) -> AgentRecord:
        created = self.registry.register(agent)
        self.save()
        return created

    def set_agent_status(self, agent_id: str, status: AgentStatus) -> AgentRecord:
        updated = self.registry.set_status(agent_id, status)
        self.save()
        return updated

    def add_policy(self, policy: AccessPolicy) -> AccessPolicy:
        created = self.policy_engine.add_policy(policy)
        self.save()
        return created

    def evaluate_access(self, request: PolicyEvaluationRequest) -> PolicyDecision:
        agent = self.registry.get(request.agent_id)
        return self.policy_engine.evaluate(request, agent)

    def report_incident(
        self,
        incident_id: str,
        title: str,
        agent_id: str,
        protocol: str,
        category: IncidentCategory,
        severity: IncidentSeverity,
        summary: str,
        detected_by: str = "policy-gateway",
        auto_quarantine_critical: bool = True,
    ) -> SecurityIncident:
        incident = self.incidents.report_incident(
            incident_id=incident_id,
            title=title,
            agent_id=agent_id,
            protocol=protocol,
            category=category,
            severity=severity,
            summary=summary,
            detected_by=detected_by,
            registry=self.registry,
            auto_quarantine_critical=auto_quarantine_critical,
        )
        self.save()
        return incident

    def transition_incident(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        actor: str,
        note: str,
        remediation: Optional[str] = None,
    ) -> SecurityIncident:
        incident = self.incidents.transition(
            incident_id=incident_id,
            new_status=new_status,
            actor=actor,
            note=note,
            remediation=remediation,
        )
        self.save()
        return incident

    def summary(self) -> Dict[str, Any]:
        agents = self.registry.list_agents()
        incidents = self.incidents.list_incidents()
        policies = self.policy_engine.policies

        by_protocol: Dict[str, int] = {"mcp": 0, "a2a": 0, "mcp+a2a": 0}
        by_status: Dict[str, int] = {s.value: 0 for s in AgentStatus}
        attested_mcp = 0
        total_mcp = 0

        risk_scores: List[Dict[str, Any]] = []
        for agent in agents:
            by_protocol[agent.protocol.value] = by_protocol.get(agent.protocol.value, 0) + 1
            by_status[agent.status.value] = by_status.get(agent.status.value, 0) + 1
            if agent.mcp is not None:
                total_mcp += 1
                if agent.mcp.attested:
                    attested_mcp += 1
            risk_scores.append(
                {
                    "agent_id": agent.agent_id,
                    "name": agent.name,
                    "namespace": agent.namespace,
                    "protocol": agent.protocol.value,
                    "status": agent.status.value,
                    "trust_tier": agent.trust_tier.value,
                    "risk_score": self.registry.compute_risk_score(agent, incidents),
                }
            )

        open_incidents = [i for i in incidents if i.status != IncidentStatus.RESOLVED]
        critical_or_high_open = [
            i
            for i in open_incidents
            if i.severity in (IncidentSeverity.CRITICAL, IncidentSeverity.HIGH)
        ]
        verified_count = sum(1 for a in agents if a.trust_tier == TrustTier.VERIFIED)
        compliance_pct = round((verified_count / len(agents)) * 100, 1) if agents else 100.0

        return {
            "total_agents": len(agents),
            "by_protocol": by_protocol,
            "by_status": by_status,
            "verified_compliance_pct": compliance_pct,
            "mcp_attestation_pct": round((attested_mcp / total_mcp) * 100, 1) if total_mcp else 100.0,
            "total_policies": len(policies),
            "enabled_policies": sum(1 for p in policies if p.enabled),
            "total_incidents": len(incidents),
            "open_incidents": len(open_incidents),
            "critical_or_high_open_incidents": len(critical_or_high_open),
            "agent_risk_posture": sorted(
                risk_scores, key=lambda item: item["risk_score"], reverse=True
            ),
        }

    def export_snapshot(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "agents": [a.to_dict() for a in self.registry.list_agents()],
            "policies": [p.to_dict() for p in self.policy_engine.policies],
            "incidents": [i.to_dict() for i in self.incidents.list_incidents()],
        }
