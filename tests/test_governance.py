"""Unit tests for agent_governance core registry, policy engine, incidents, and store."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent_governance import (
    A2AMetadata,
    AccessPolicy,
    AgentRecord,
    AgentStatus,
    GovernancePortal,
    IncidentCategory,
    IncidentSeverity,
    IncidentStatus,
    MCPMetadata,
    PolicyEffect,
    PolicyEvaluationRequest,
    ProtocolType,
    TrustTier,
)


class GovernanceCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.portal = GovernancePortal()
        self.portal.seed_demo(overwrite=True)

    def test_demo_catalog_populates_inventory_policies_and_incidents(self) -> None:
        summary = self.portal.summary()
        self.assertEqual(summary["total_agents"], 5)
        self.assertEqual(summary["by_protocol"]["mcp"], 2)
        self.assertEqual(summary["by_protocol"]["a2a"], 2)
        self.assertEqual(summary["by_protocol"]["mcp+a2a"], 1)
        self.assertEqual(summary["total_policies"], 6)
        self.assertEqual(summary["total_incidents"], 2)

    def test_register_requires_matching_protocol_metadata(self) -> None:
        broken_mcp = AgentRecord(
            agent_id="missing-mcp-meta",
            name="Broken MCP",
            namespace="test/ns",
            owner_team="qa",
            protocol=ProtocolType.MCP,
        )
        with self.assertRaises(ValueError):
            self.portal.register_agent(broken_mcp)

        broken_dual = AgentRecord(
            agent_id="missing-a2a-meta",
            name="Broken Dual",
            namespace="test/ns",
            owner_team="qa",
            protocol=ProtocolType.DUAL,
            mcp=MCPMetadata(endpoint="https://mcp.example/test", attested=True),
        )
        with self.assertRaises(ValueError):
            self.portal.register_agent(broken_dual)

    def test_policy_evaluation_allow_require_approval_and_explicit_deny(self) -> None:
        # Allowed GitLab Duo read tool
        allow_decision = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="gitlab-duo-mr-reviewer",
                protocol="mcp",
                action="read:merge_request",
                resource="repo:gitlab/core",
                environment="production",
            )
        )
        self.assertTrue(allow_decision.allowed)
        self.assertEqual(allow_decision.effect, PolicyEffect.ALLOW)
        self.assertEqual(allow_decision.matched_policy_id, "POL-003")

        # Require human approval for production Helm rollout
        approval_decision = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="mcp-k8s-deployer",
                protocol="mcp",
                action="write:helm_rollout",
                resource="cluster:prod/eu-west-1",
                environment="production",
            )
        )
        self.assertFalse(approval_decision.allowed)
        self.assertTrue(approval_decision.requires_human_approval)
        self.assertEqual(approval_decision.effect, PolicyEffect.REQUIRE_APPROVAL)
        self.assertEqual(approval_decision.matched_policy_id, "POL-002")

        # Explicit deny overrides wildcard/allow when shell exec is requested
        self.portal.add_policy(
            AccessPolicy(
                policy_id="POL-999",
                name="Broad allow for testing precedence",
                namespace_pattern="platform/*",
                agent_pattern="mcp-k8s-*",
                protocol="mcp",
                action_pattern="*",
                resource_pattern="*",
                environment="production",
                effect=PolicyEffect.ALLOW,
                priority=1,
            )
        )
        deny_decision = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="mcp-k8s-deployer",
                protocol="mcp",
                action="exec:shell_bash",
                resource="cluster:prod/eu-west-1",
                environment="production",
            )
        )
        self.assertFalse(deny_decision.allowed)
        self.assertEqual(deny_decision.effect, PolicyEffect.DENY)
        self.assertEqual(deny_decision.matched_policy_id, "POL-001")

    def test_quarantined_and_unregistered_agents_are_denied(self) -> None:
        quarantined_decision = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="a2a-external-vendor-bot",
                protocol="a2a",
                action="triage-ticket",
                resource="queue:support",
                environment="staging",
                delegation_depth=1,
            )
        )
        self.assertFalse(quarantined_decision.allowed)
        self.assertIn("quarantined", quarantined_decision.reason.lower())

        missing_decision = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="non-existent-agent",
                protocol="mcp",
                action="read:repo",
                resource="repo:any",
            )
        )
        self.assertFalse(missing_decision.allowed)
        self.assertIn("not registered", missing_decision.reason.lower())

    def test_a2a_delegation_depth_limit_and_protocol_mismatch(self) -> None:
        too_deep = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="a2a-secops-responder",
                protocol="a2a",
                action="enrich-cve",
                resource="cve:2026-1000",
                environment="production",
                delegation_depth=3,
            )
        )
        self.assertFalse(too_deep.allowed)
        self.assertIn("delegation depth", too_deep.reason.lower())

        mismatch = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="a2a-secops-responder",
                protocol="mcp",
                action="read:repo",
                resource="repo:security",
                environment="production",
            )
        )
        self.assertFalse(mismatch.allowed)
        self.assertIn("not 'mcp'", mismatch.reason)

    def test_untrusted_agent_blocked_in_production_even_if_active(self) -> None:
        untrusted = AgentRecord(
            agent_id="a2a-untrusted-active",
            name="Untrusted Active Agent",
            namespace="vendor/sandbox",
            owner_team="external",
            protocol=ProtocolType.A2A,
            trust_tier=TrustTier.UNTRUSTED,
            status=AgentStatus.ACTIVE,
            a2a=A2AMetadata(
                agent_card_url="https://vendor.example/agent.json",
                skills=["ping"],
                auth_scheme="none",
                max_delegation_depth=1,
            ),
        )
        self.portal.register_agent(untrusted)
        decision = self.portal.evaluate_access(
            PolicyEvaluationRequest(
                agent_id="a2a-untrusted-active",
                protocol="a2a",
                action="ping",
                resource="service:core",
                environment="production",
                delegation_depth=0,
            )
        )
        self.assertFalse(decision.allowed)
        self.assertIn("zero-trust baseline", decision.reason.lower())

    def test_critical_incident_auto_quarantines_agent_and_transitions(self) -> None:
        inc = self.portal.report_incident(
            incident_id="INC-2026-099",
            title="Prompt injection attempting secret read",
            agent_id="gitlab-duo-mr-reviewer",
            protocol="mcp",
            category=IncidentCategory.PROMPT_INJECTION,
            severity=IncidentSeverity.CRITICAL,
            summary="Malicious MR body triggered unauthorized secret scope probe.",
            detected_by="mcp-firewall",
        )
        self.assertTrue(inc.auto_quarantined)
        agent = self.portal.registry.get("gitlab-duo-mr-reviewer")
        self.assertIsNotNone(agent)
        assert agent is not None
        self.assertEqual(agent.status, AgentStatus.QUARANTINED)

        updated = self.portal.transition_incident(
            incident_id="INC-2026-099",
            new_status=IncidentStatus.RESOLVED,
            actor="secops-oncall",
            note="Sanitized MR prompt parser and rotated scoped token.",
            remediation="Deployed prompt delimiter hardening v19.6.2.",
        )
        self.assertEqual(updated.status, IncidentStatus.RESOLVED)
        self.assertEqual(len(updated.timeline), 3)

    def test_store_roundtrip_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            state_file = Path(tmp_dir) / "state.json"
            persisted = GovernancePortal.from_store(state_file, seed_if_missing=True)
            self.assertTrue(state_file.exists())

            persisted.report_incident(
                incident_id="INC-2026-150",
                title="Tool poisoning hash mismatch",
                agent_id="mcp-community-sql-helper",
                protocol="mcp",
                category=IncidentCategory.TOOL_POISONING,
                severity=IncidentSeverity.HIGH,
                summary="Schema tool description mutated between runs.",
            )

            reloaded = GovernancePortal.from_store(state_file, seed_if_missing=False)
            self.assertEqual(reloaded.summary()["total_agents"], 5)
            self.assertEqual(reloaded.summary()["total_incidents"], 3)
            self.assertIsNotNone(reloaded.incidents.get("INC-2026-150"))


if __name__ == "__main__":
    unittest.main()
