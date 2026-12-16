"""Core domain models for the MCP + A2A Unified Agent Governance Portal."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with Z suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ProtocolType(str, Enum):
    MCP = "mcp"
    A2A = "a2a"
    DUAL = "mcp+a2a"


class AgentStatus(str, Enum):
    ACTIVE = "active"
    QUARANTINED = "quarantined"
    SUSPENDED = "suspended"
    DEPRECATED = "deprecated"


class TrustTier(str, Enum):
    VERIFIED = "verified"
    COMMUNITY = "community"
    UNTRUSTED = "untrusted"


class PolicyEffect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class IncidentSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    MITIGATED = "mitigated"
    RESOLVED = "resolved"


class IncidentCategory(str, Enum):
    TOOL_POISONING = "tool_poisoning"
    PROMPT_INJECTION = "prompt_injection"
    UNAUTHORIZED_A2A_DELEGATION = "unauthorized_a2a_delegation"
    SECRET_EXFILTRATION = "secret_exfiltration"
    POLICY_VIOLATION = "policy_violation"
    UNATTESTED_SERVER = "unattested_server"


@dataclass
class MCPMetadata:
    """Model Context Protocol server descriptor aligned with AAIF/LF standards."""

    transport: str = "streamable-http"  # stdio | streamable-http | sse
    endpoint: str = ""
    server_version: str = "1.0.0"
    tool_scopes: List[str] = field(default_factory=list)
    attested: bool = False

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["MCPMetadata"]:
        if not data:
            return None
        return cls(
            transport=str(data.get("transport", "streamable-http")),
            endpoint=str(data.get("endpoint", "")),
            server_version=str(data.get("server_version", "1.0.0")),
            tool_scopes=list(data.get("tool_scopes", [])),
            attested=bool(data.get("attested", False)),
        )


@dataclass
class A2AMetadata:
    """Agent-to-Agent (A2A) Agent Card descriptor aligned with LF A2A spec."""

    agent_card_url: str = ""
    skills: List[str] = field(default_factory=list)
    auth_scheme: str = "oidc-workload"  # oidc-workload | oauth2 | mtls | api-key | none
    max_delegation_depth: int = 1
    supports_streaming: bool = True

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["A2AMetadata"]:
        if not data:
            return None
        return cls(
            agent_card_url=str(data.get("agent_card_url", "")),
            skills=list(data.get("skills", [])),
            auth_scheme=str(data.get("auth_scheme", "oidc-workload")),
            max_delegation_depth=int(data.get("max_delegation_depth", 1)),
            supports_streaming=bool(data.get("supports_streaming", True)),
        )


@dataclass
class AgentRecord:
    """Unified governance inventory record for an MCP server, A2A agent, or dual agent."""

    agent_id: str
    name: str
    namespace: str
    owner_team: str
    protocol: ProtocolType
    trust_tier: TrustTier = TrustTier.COMMUNITY
    status: AgentStatus = AgentStatus.ACTIVE
    environment: str = "production"
    description: str = ""
    mcp: Optional[MCPMetadata] = None
    a2a: Optional[A2AMetadata] = None
    tags: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    last_heartbeat_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["protocol"] = self.protocol.value
        payload["trust_tier"] = self.trust_tier.value
        payload["status"] = self.status.value
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentRecord":
        return cls(
            agent_id=str(data["agent_id"]),
            name=str(data["name"]),
            namespace=str(data["namespace"]),
            owner_team=str(data["owner_team"]),
            protocol=ProtocolType(data["protocol"]),
            trust_tier=TrustTier(data.get("trust_tier", TrustTier.COMMUNITY.value)),
            status=AgentStatus(data.get("status", AgentStatus.ACTIVE.value)),
            environment=str(data.get("environment", "production")),
            description=str(data.get("description", "")),
            mcp=MCPMetadata.from_dict(data.get("mcp")),
            a2a=A2AMetadata.from_dict(data.get("a2a")),
            tags=list(data.get("tags", [])),
            created_at=str(data.get("created_at", utc_now_iso())),
            updated_at=str(data.get("updated_at", utc_now_iso())),
            last_heartbeat_at=str(data.get("last_heartbeat_at", utc_now_iso())),
        )


@dataclass
class AccessPolicy:
    """GitLab-style namespace/group-scoped access policy for MCP tools and A2A delegations."""

    policy_id: str
    name: str
    namespace_pattern: str  # e.g., "gitlab/*" or "platform/security" or "*"
    agent_pattern: str  # e.g., "agent-code-review" or "mcp-*" or "*"
    protocol: str  # "mcp" | "a2a" | "*"
    action_pattern: str  # tool scope or A2A skill, e.g. "write:*" or "read:repo"
    resource_pattern: str  # e.g., "repo:prod/*" or "*"
    environment: str  # "production" | "staging" | "development" | "*"
    effect: PolicyEffect
    priority: int = 100  # Lower number = evaluated earlier; explicit DENY always overrides ALLOW
    max_delegation_depth: Optional[int] = None
    enabled: bool = True
    description: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["effect"] = self.effect.value
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AccessPolicy":
        return cls(
            policy_id=str(data["policy_id"]),
            name=str(data["name"]),
            namespace_pattern=str(data.get("namespace_pattern", "*")),
            agent_pattern=str(data.get("agent_pattern", "*")),
            protocol=str(data.get("protocol", "*")),
            action_pattern=str(data.get("action_pattern", "*")),
            resource_pattern=str(data.get("resource_pattern", "*")),
            environment=str(data.get("environment", "*")),
            effect=PolicyEffect(data["effect"]),
            priority=int(data.get("priority", 100)),
            max_delegation_depth=(
                int(data["max_delegation_depth"])
                if data.get("max_delegation_depth") is not None
                else None
            ),
            enabled=bool(data.get("enabled", True)),
            description=str(data.get("description", "")),
            created_at=str(data.get("created_at", utc_now_iso())),
        )


@dataclass
class PolicyEvaluationRequest:
    """Runtime access check request emitted by an MCP gateway or A2A coordinator."""

    agent_id: str
    protocol: str  # "mcp" | "a2a"
    action: str  # tool name/scope or A2A skill
    resource: str
    environment: str = "production"
    delegation_depth: int = 0


@dataclass
class PolicyDecision:
    """Deterministic outcome of evaluating an AccessPolicy set against a request."""

    allowed: bool
    effect: PolicyEffect
    requires_human_approval: bool
    reason: str
    matched_policy_id: Optional[str] = None
    matched_policy_name: Optional[str] = None
    evaluated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["effect"] = self.effect.value
        return payload


@dataclass
class IncidentTimelineEntry:
    """Immutable audit log item attached to a security incident."""

    timestamp: str
    actor: str
    action: str
    note: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IncidentTimelineEntry":
        return cls(
            timestamp=str(data["timestamp"]),
            actor=str(data["actor"]),
            action=str(data["action"]),
            note=str(data["note"]),
        )


@dataclass
class SecurityIncident:
    """Security incident linked to an MCP server, A2A agent, or policy breach."""

    incident_id: str
    title: str
    agent_id: str
    protocol: str  # "mcp" | "a2a" | "mcp+a2a"
    category: IncidentCategory
    severity: IncidentSeverity
    status: IncidentStatus = IncidentStatus.OPEN
    summary: str = ""
    detected_by: str = "policy-gateway"
    remediation: str = ""
    auto_quarantined: bool = False
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    timeline: List[IncidentTimelineEntry] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["category"] = self.category.value
        payload["severity"] = self.severity.value
        payload["status"] = self.status.value
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecurityIncident":
        return cls(
            incident_id=str(data["incident_id"]),
            title=str(data["title"]),
            agent_id=str(data["agent_id"]),
            protocol=str(data.get("protocol", "mcp")),
            category=IncidentCategory(data["category"]),
            severity=IncidentSeverity(data["severity"]),
            status=IncidentStatus(data.get("status", IncidentStatus.OPEN.value)),
            summary=str(data.get("summary", "")),
            detected_by=str(data.get("detected_by", "policy-gateway")),
            remediation=str(data.get("remediation", "")),
            auto_quarantined=bool(data.get("auto_quarantined", False)),
            created_at=str(data.get("created_at", utc_now_iso())),
            updated_at=str(data.get("updated_at", utc_now_iso())),
            timeline=[
                IncidentTimelineEntry.from_dict(item)
                for item in data.get("timeline", [])
            ],
        )
