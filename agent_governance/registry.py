"""Agent inventory registry and posture scoring for MCP and A2A agents."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from .models import (
    AgentRecord,
    AgentStatus,
    IncidentSeverity,
    IncidentStatus,
    ProtocolType,
    SecurityIncident,
    TrustTier,
    utc_now_iso,
)


class InventoryRegistry:
    """Manages registered MCP servers, A2A agents, and dual-protocol agents."""

    def __init__(self, agents: Optional[Iterable[AgentRecord]] = None) -> None:
        self._agents: Dict[str, AgentRecord] = {}
        for agent in agents or []:
            self._agents[agent.agent_id] = agent

    def list_agents(
        self,
        protocol: Optional[str] = None,
        status: Optional[str] = None,
        namespace: Optional[str] = None,
        trust_tier: Optional[str] = None,
    ) -> List[AgentRecord]:
        results = list(self._agents.values())
        if protocol:
            results = [a for a in results if a.protocol.value == protocol]
        if status:
            results = [a for a in results if a.status.value == status]
        if namespace:
            results = [a for a in results if a.namespace.startswith(namespace)]
        if trust_tier:
            results = [a for a in results if a.trust_tier.value == trust_tier]
        return sorted(results, key=lambda a: (a.namespace, a.agent_id))

    def get(self, agent_id: str) -> Optional[AgentRecord]:
        return self._agents.get(agent_id)

    def register(self, agent: AgentRecord) -> AgentRecord:
        if agent.agent_id in self._agents:
            raise ValueError(f"Agent '{agent.agent_id}' is already registered")
        self._validate_protocol_metadata(agent)
        now = utc_now_iso()
        agent.created_at = agent.created_at or now
        agent.updated_at = now
        self._agents[agent.agent_id] = agent
        return agent

    def upsert(self, agent: AgentRecord) -> AgentRecord:
        self._validate_protocol_metadata(agent)
        agent.updated_at = utc_now_iso()
        self._agents[agent.agent_id] = agent
        return agent

    def set_status(self, agent_id: str, status: AgentStatus) -> AgentRecord:
        agent = self._agents.get(agent_id)
        if agent is None:
            raise KeyError(f"Agent '{agent_id}' not found")
        agent.status = status
        agent.updated_at = utc_now_iso()
        return agent

    def record_heartbeat(self, agent_id: str) -> AgentRecord:
        agent = self._agents.get(agent_id)
        if agent is None:
            raise KeyError(f"Agent '{agent_id}' not found")
        now = utc_now_iso()
        agent.last_heartbeat_at = now
        agent.updated_at = now
        return agent

    @staticmethod
    def _validate_protocol_metadata(agent: AgentRecord) -> None:
        if agent.protocol in (ProtocolType.MCP, ProtocolType.DUAL) and agent.mcp is None:
            raise ValueError(
                f"Agent '{agent.agent_id}' uses '{agent.protocol.value}' and requires MCP metadata"
            )
        if agent.protocol in (ProtocolType.A2A, ProtocolType.DUAL) and agent.a2a is None:
            raise ValueError(
                f"Agent '{agent.agent_id}' uses '{agent.protocol.value}' and requires A2A metadata"
            )

    @staticmethod
    def compute_risk_score(
        agent: AgentRecord,
        incidents: Optional[Iterable[SecurityIncident]] = None,
    ) -> int:
        """Return a 0-100 risk score where higher indicates higher operational risk."""
        score = 0

        if agent.trust_tier == TrustTier.UNTRUSTED:
            score += 35
        elif agent.trust_tier == TrustTier.COMMUNITY:
            score += 15

        if agent.status == AgentStatus.QUARANTINED:
            score += 25
        elif agent.status == AgentStatus.SUSPENDED:
            score += 15

        if agent.mcp is not None:
            if not agent.mcp.attested:
                score += 15
            if any("*" in scope or "exec:" in scope or "admin:" in scope for scope in agent.mcp.tool_scopes):
                score += 15

        if agent.a2a is not None:
            if agent.a2a.auth_scheme in ("none", "api-key"):
                score += 15
            if agent.a2a.max_delegation_depth > 2:
                score += 10

        for inc in incidents or []:
            if inc.agent_id != agent.agent_id or inc.status == IncidentStatus.RESOLVED:
                continue
            if inc.severity == IncidentSeverity.CRITICAL:
                score += 30
            elif inc.severity == IncidentSeverity.HIGH:
                score += 20
            elif inc.severity == IncidentSeverity.MEDIUM:
                score += 10
            else:
                score += 5

        return min(score, 100)
