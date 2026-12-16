"""GitLab-style RBAC/ABAC access policy engine for MCP tools and A2A delegations."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Iterable, List, Optional

from .models import (
    AccessPolicy,
    AgentRecord,
    AgentStatus,
    PolicyDecision,
    PolicyEffect,
    PolicyEvaluationRequest,
    ProtocolType,
    TrustTier,
)


class PolicyEngine:
    """Evaluates runtime MCP/A2A access requests against governance policies.

    Evaluation semantics:
    1. Suspended, quarantined, or deprecated agents are denied immediately.
    2. Untrusted agents are denied in production unless explicitly overridden? No —
       zero-trust default: untrusted agents are blocked in production before allow rules.
    3. Policies are matched via case-insensitive glob patterns over namespace, agent_id,
       protocol, action, resource, and environment.
    4. Precedence follows explicit-deny-wins, then require_approval, then allow,
       with ties broken by lower priority number.
    5. Default posture is fail-closed (DENY) when no policy matches.
    """

    def __init__(self, policies: Optional[Iterable[AccessPolicy]] = None) -> None:
        self._policies: List[AccessPolicy] = list(policies or [])

    @property
    def policies(self) -> List[AccessPolicy]:
        return sorted(self._policies, key=lambda p: (p.priority, p.policy_id))

    def add_policy(self, policy: AccessPolicy) -> AccessPolicy:
        if any(p.policy_id == policy.policy_id for p in self._policies):
            raise ValueError(f"Policy '{policy.policy_id}' already exists")
        self._policies.append(policy)
        return policy

    def upsert_policy(self, policy: AccessPolicy) -> AccessPolicy:
        self._policies = [p for p in self._policies if p.policy_id != policy.policy_id]
        self._policies.append(policy)
        return policy

    def remove_policy(self, policy_id: str) -> bool:
        before = len(self._policies)
        self._policies = [p for p in self._policies if p.policy_id != policy_id]
        return len(self._policies) < before

    def set_policy_enabled(self, policy_id: str, enabled: bool) -> AccessPolicy:
        for policy in self._policies:
            if policy.policy_id == policy_id:
                policy.enabled = enabled
                return policy
        raise KeyError(f"Policy '{policy_id}' not found")

    def evaluate(
        self,
        request: PolicyEvaluationRequest,
        agent: Optional[AgentRecord],
    ) -> PolicyDecision:
        if agent is None:
            return PolicyDecision(
                allowed=False,
                effect=PolicyEffect.DENY,
                requires_human_approval=False,
                reason=f"Agent '{request.agent_id}' is not registered in the inventory",
            )

        if agent.status != AgentStatus.ACTIVE:
            return PolicyDecision(
                allowed=False,
                effect=PolicyEffect.DENY,
                requires_human_approval=False,
                reason=f"Agent '{agent.agent_id}' is {agent.status.value} and cannot execute {request.protocol.upper()} calls",
            )

        if not self._agent_supports_protocol(agent, request.protocol):
            return PolicyDecision(
                allowed=False,
                effect=PolicyEffect.DENY,
                requires_human_approval=False,
                reason=(
                    f"Agent '{agent.agent_id}' is registered for '{agent.protocol.value}', "
                    f"not '{request.protocol}'"
                ),
            )

        if (
            agent.trust_tier == TrustTier.UNTRUSTED
            and request.environment.lower() == "production"
        ):
            return PolicyDecision(
                allowed=False,
                effect=PolicyEffect.DENY,
                requires_human_approval=False,
                reason=f"Untrusted agent '{agent.agent_id}' is blocked in production by zero-trust baseline",
            )

        if (
            request.protocol.lower() == "a2a"
            and agent.a2a is not None
            and request.delegation_depth > agent.a2a.max_delegation_depth
        ):
            return PolicyDecision(
                allowed=False,
                effect=PolicyEffect.DENY,
                requires_human_approval=False,
                reason=(
                    f"A2A delegation depth {request.delegation_depth} exceeds agent limit "
                    f"{agent.a2a.max_delegation_depth}"
                ),
            )

        matching: List[AccessPolicy] = [
            policy
            for policy in self.policies
            if policy.enabled and self._matches(policy, request, agent)
        ]

        if not matching:
            return PolicyDecision(
                allowed=False,
                effect=PolicyEffect.DENY,
                requires_human_approval=False,
                reason=(
                    f"Zero-trust default deny: no enabled policy grants '{request.action}' "
                    f"on '{request.resource}' in '{request.environment}'"
                ),
            )

        # Enforce explicit DENY first, then REQUIRE_APPROVAL, then ALLOW.
        for effect in (PolicyEffect.DENY, PolicyEffect.REQUIRE_APPROVAL, PolicyEffect.ALLOW):
            candidates = [p for p in matching if p.effect == effect]
            if candidates:
                winner = candidates[0]
                if (
                    winner.max_delegation_depth is not None
                    and request.delegation_depth > winner.max_delegation_depth
                ):
                    return PolicyDecision(
                        allowed=False,
                        effect=PolicyEffect.DENY,
                        requires_human_approval=False,
                        matched_policy_id=winner.policy_id,
                        matched_policy_name=winner.name,
                        reason=(
                            f"Policy '{winner.name}' caps delegation depth at "
                            f"{winner.max_delegation_depth} (got {request.delegation_depth})"
                        ),
                    )
                if effect == PolicyEffect.DENY:
                    return PolicyDecision(
                        allowed=False,
                        effect=PolicyEffect.DENY,
                        requires_human_approval=False,
                        matched_policy_id=winner.policy_id,
                        matched_policy_name=winner.name,
                        reason=f"Explicitly denied by policy '{winner.name}' ({winner.policy_id})",
                    )
                if effect == PolicyEffect.REQUIRE_APPROVAL:
                    return PolicyDecision(
                        allowed=False,
                        effect=PolicyEffect.REQUIRE_APPROVAL,
                        requires_human_approval=True,
                        matched_policy_id=winner.policy_id,
                        matched_policy_name=winner.name,
                        reason=f"Human approval required by policy '{winner.name}' ({winner.policy_id})",
                    )
                return PolicyDecision(
                    allowed=True,
                    effect=PolicyEffect.ALLOW,
                    requires_human_approval=False,
                    matched_policy_id=winner.policy_id,
                    matched_policy_name=winner.name,
                    reason=f"Allowed by policy '{winner.name}' ({winner.policy_id})",
                )

        return PolicyDecision(
            allowed=False,
            effect=PolicyEffect.DENY,
            requires_human_approval=False,
            reason="No decisive policy found",
        )

    @staticmethod
    def _agent_supports_protocol(agent: AgentRecord, protocol: str) -> bool:
        proto = protocol.lower()
        if agent.protocol == ProtocolType.DUAL:
            return proto in ("mcp", "a2a")
        return agent.protocol.value == proto

    @staticmethod
    def _matches(
        policy: AccessPolicy,
        request: PolicyEvaluationRequest,
        agent: AgentRecord,
    ) -> bool:
        checks = (
            (agent.namespace, policy.namespace_pattern),
            (agent.agent_id, policy.agent_pattern),
            (request.protocol, policy.protocol),
            (request.action, policy.action_pattern),
            (request.resource, policy.resource_pattern),
            (request.environment, policy.environment),
        )
        return all(
            fnmatchcase(value.lower(), pattern.lower())
            for value, pattern in checks
        )
