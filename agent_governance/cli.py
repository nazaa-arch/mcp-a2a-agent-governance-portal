"""Command-line interface for the MCP + A2A Unified Agent Governance Portal."""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, List, Optional

from .models import (
    A2AMetadata,
    AccessPolicy,
    AgentRecord,
    AgentStatus,
    IncidentCategory,
    IncidentSeverity,
    IncidentStatus,
    MCPMetadata,
    PolicyEffect,
    PolicyEvaluationRequest,
    ProtocolType,
    TrustTier,
)
from .portal import GovernancePortal

DEFAULT_STATE_FILE = ".governance-state.json"


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2))


def _make_handler(portal: GovernancePortal):
    class GovernanceHandler(BaseHTTPRequestHandler):
        def _send_json(self, status_code: int, payload: Any) -> None:
            body = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"status": "ok"})
            elif self.path == "/api/summary":
                self._send_json(200, portal.summary())
            elif self.path == "/api/agents":
                self._send_json(200, [a.to_dict() for a in portal.registry.list_agents()])
            elif self.path == "/api/policies":
                self._send_json(200, [p.to_dict() for p in portal.policy_engine.policies])
            elif self.path == "/api/incidents":
                self._send_json(200, [i.to_dict() for i in portal.incidents.list_incidents()])
            elif self.path == "/api/snapshot":
                self._send_json(200, portal.export_snapshot())
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/policies/evaluate":
                self._send_json(404, {"error": "Not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            try:
                body = json.loads(raw)
                req = PolicyEvaluationRequest(
                    agent_id=str(body["agent_id"]),
                    protocol=str(body["protocol"]),
                    action=str(body["action"]),
                    resource=str(body["resource"]),
                    environment=str(body.get("environment", "production")),
                    delegation_depth=int(body.get("delegation_depth", 0)),
                )
            except (KeyError, TypeError, ValueError) as exc:
                self._send_json(400, {"error": f"Invalid request payload: {exc}"})
                return
            decision = portal.evaluate_access(req)
            self._send_json(200, decision.to_dict())

        def log_message(self, format: str, *args: Any) -> None:
            return

    return GovernanceHandler


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-governance",
        description="MCP + A2A Unified Agent Governance Portal CLI",
    )
    parser.add_argument(
        "--state-file",
        default=DEFAULT_STATE_FILE,
        help=f"Path to JSON state store (default: {DEFAULT_STATE_FILE})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    init_cmd = sub.add_parser("init-demo", help="Seed state file with demo MCP + A2A catalog")
    init_cmd.add_argument("--overwrite", action="store_true", help="Overwrite existing state")

    sub.add_parser("summary", help="Show governance KPI summary and risk posture")

    export_cmd = sub.add_parser("export", help="Export full portal snapshot JSON")
    export_cmd.add_argument("--out", help="Optional file path to write exported JSON")

    serve_cmd = sub.add_parser("serve", help="Run local governance REST API server")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8787)

    # Agents subcommands
    agents_parser = sub.add_parser("agents", help="Manage MCP & A2A agent inventory")
    agents_sub = agents_parser.add_subparsers(dest="agents_cmd", required=True)

    agents_list = agents_sub.add_parser("list", help="List registered agents")
    agents_list.add_argument("--protocol", choices=[p.value for p in ProtocolType])
    agents_list.add_argument("--status", choices=[s.value for s in AgentStatus])
    agents_list.add_argument("--namespace")

    agents_reg = agents_sub.add_parser("register", help="Register a new MCP/A2A agent")
    agents_reg.add_argument("--id", required=True, dest="agent_id")
    agents_reg.add_argument("--name", required=True)
    agents_reg.add_argument("--namespace", required=True)
    agents_reg.add_argument("--owner", required=True, dest="owner_team")
    agents_reg.add_argument("--protocol", required=True, choices=[p.value for p in ProtocolType])
    agents_reg.add_argument("--trust-tier", default=TrustTier.COMMUNITY.value, choices=[t.value for t in TrustTier])
    agents_reg.add_argument("--environment", default="production")
    agents_reg.add_argument("--mcp-endpoint", default="")
    agents_reg.add_argument("--mcp-scopes", default="")
    agents_reg.add_argument("--mcp-attested", action="store_true")
    agents_reg.add_argument("--a2a-card-url", default="")
    agents_reg.add_argument("--a2a-skills", default="")
    agents_reg.add_argument("--a2a-auth", default="oidc-workload")
    agents_reg.add_argument("--a2a-max-depth", type=int, default=1)

    agents_status = agents_sub.add_parser("set-status", help="Update agent lifecycle status")
    agents_status.add_argument("--id", required=True, dest="agent_id")
    agents_status.add_argument("--status", required=True, choices=[s.value for s in AgentStatus])

    # Policies subcommands
    pol_parser = sub.add_parser("policies", help="Manage and evaluate GitLab-style access policies")
    pol_sub = pol_parser.add_subparsers(dest="policies_cmd", required=True)

    pol_sub.add_parser("list", help="List configured access policies")

    pol_add = pol_sub.add_parser("add", help="Add an access policy rule")
    pol_add.add_argument("--id", required=True, dest="policy_id")
    pol_add.add_argument("--name", required=True)
    pol_add.add_argument("--namespace", default="*")
    pol_add.add_argument("--agent", default="*")
    pol_add.add_argument("--protocol", default="*", choices=["mcp", "a2a", "*"])
    pol_add.add_argument("--action", required=True)
    pol_add.add_argument("--resource", default="*")
    pol_add.add_argument("--environment", default="*")
    pol_add.add_argument("--effect", required=True, choices=[e.value for e in PolicyEffect])
    pol_add.add_argument("--priority", type=int, default=100)
    pol_add.add_argument("--max-delegation-depth", type=int, default=None)

    pol_eval = pol_sub.add_parser("evaluate", help="Evaluate an agent access request")
    pol_eval.add_argument("--agent", required=True, dest="agent_id")
    pol_eval.add_argument("--protocol", required=True, choices=["mcp", "a2a"])
    pol_eval.add_argument("--action", required=True)
    pol_eval.add_argument("--resource", required=True)
    pol_eval.add_argument("--environment", default="production")
    pol_eval.add_argument("--delegation-depth", type=int, default=0)

    # Incidents subcommands
    inc_parser = sub.add_parser("incidents", help="Track and triage agent security incidents")
    inc_sub = inc_parser.add_subparsers(dest="incidents_cmd", required=True)

    inc_list = inc_sub.add_parser("list", help="List security incidents")
    inc_list.add_argument("--status", choices=[s.value for s in IncidentStatus])
    inc_list.add_argument("--severity", choices=[s.value for s in IncidentSeverity])
    inc_list.add_argument("--agent-id")

    inc_report = inc_sub.add_parser("report", help="Report a new security incident")
    inc_report.add_argument("--id", required=True, dest="incident_id")
    inc_report.add_argument("--title", required=True)
    inc_report.add_argument("--agent", required=True, dest="agent_id")
    inc_report.add_argument("--protocol", required=True, choices=["mcp", "a2a", "mcp+a2a"])
    inc_report.add_argument("--category", required=True, choices=[c.value for c in IncidentCategory])
    inc_report.add_argument("--severity", required=True, choices=[s.value for s in IncidentSeverity])
    inc_report.add_argument("--summary", default="")
    inc_report.add_argument("--detected-by", default="cli-operator")
    inc_report.add_argument("--no-auto-quarantine", action="store_true")

    inc_trans = inc_sub.add_parser("transition", help="Transition an incident status")
    inc_trans.add_argument("--id", required=True, dest="incident_id")
    inc_trans.add_argument("--status", required=True, choices=[s.value for s in IncidentStatus])
    inc_trans.add_argument("--actor", required=True)
    inc_trans.add_argument("--note", required=True)
    inc_trans.add_argument("--remediation")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    state_path = Path(args.state_file)
    portal = GovernancePortal.from_store(state_path, seed_if_missing=False)

    if args.command == "init-demo":
        portal.seed_demo(overwrite=args.overwrite or not state_path.exists())
        if args.json:
            _print_json(portal.summary())
        else:
            print(f"Initialized demo governance state at {state_path}")
        return 0

    if args.command == "summary":
        summary = portal.summary()
        if args.json:
            _print_json(summary)
        else:
            print(
                f"Agents: {summary['total_agents']} | "
                f"Compliance: {summary['verified_compliance_pct']}% | "
                f"Policies: {summary['enabled_policies']}/{summary['total_policies']} | "
                f"Open Incidents: {summary['open_incidents']} "
                f"(Critical/High: {summary['critical_or_high_open_incidents']})"
            )
            for item in summary["agent_risk_posture"]:
                print(
                    f"  - {item['agent_id']} [{item['protocol']}] "
                    f"status={item['status']} trust={item['trust_tier']} risk={item['risk_score']}"
                )
        return 0

    if args.command == "export":
        snapshot = portal.export_snapshot()
        if args.out:
            Path(args.out).write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
            print(f"Exported governance snapshot to {args.out}")
        else:
            _print_json(snapshot)
        return 0

    if args.command == "serve":
        if not state_path.exists():
            portal.seed_demo(overwrite=True)
        server = ThreadingHTTPServer((args.host, args.port), _make_handler(portal))
        print(f"Serving MCP + A2A Governance API at http://{args.host}:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.server_close()
        return 0

    if args.command == "agents":
        if args.agents_cmd == "list":
            agents = portal.registry.list_agents(
                protocol=args.protocol,
                status=args.status,
                namespace=args.namespace,
            )
            if args.json:
                _print_json([a.to_dict() for a in agents])
            else:
                for agent in agents:
                    print(
                        f"{agent.agent_id}\t{agent.protocol.value}\t{agent.status.value}\t"
                        f"{agent.trust_tier.value}\t{agent.namespace}"
                    )
            return 0

        if args.agents_cmd == "register":
            proto = ProtocolType(args.protocol)
            mcp_meta = (
                MCPMetadata(
                    endpoint=args.mcp_endpoint or f"https://mcp.internal.example/{args.agent_id}",
                    tool_scopes=[s.strip() for s in args.mcp_scopes.split(",") if s.strip()],
                    attested=args.mcp_attested,
                )
                if proto in (ProtocolType.MCP, ProtocolType.DUAL)
                else None
            )
            a2a_meta = (
                A2AMetadata(
                    agent_card_url=args.a2a_card_url
                    or f"https://agents.internal.example/{args.agent_id}/.well-known/agent.json",
                    skills=[s.strip() for s in args.a2a_skills.split(",") if s.strip()],
                    auth_scheme=args.a2a_auth,
                    max_delegation_depth=args.a2a_max_depth,
                )
                if proto in (ProtocolType.A2A, ProtocolType.DUAL)
                else None
            )
            record = AgentRecord(
                agent_id=args.agent_id,
                name=args.name,
                namespace=args.namespace,
                owner_team=args.owner_team,
                protocol=proto,
                trust_tier=TrustTier(args.trust_tier),
                environment=args.environment,
                mcp=mcp_meta,
                a2a=a2a_meta,
            )
            created = portal.register_agent(record)
            if args.json:
                _print_json(created.to_dict())
            else:
                print(f"Registered {created.agent_id} ({created.protocol.value})")
            return 0

        if args.agents_cmd == "set-status":
            updated = portal.set_agent_status(args.agent_id, AgentStatus(args.status))
            if args.json:
                _print_json(updated.to_dict())
            else:
                print(f"Updated {updated.agent_id} status -> {updated.status.value}")
            return 0

    if args.command == "policies":
        if args.policies_cmd == "list":
            policies = portal.policy_engine.policies
            if args.json:
                _print_json([p.to_dict() for p in policies])
            else:
                for p in policies:
                    print(
                        f"{p.policy_id}\t{p.effect.value}\tprio={p.priority}\t"
                        f"{p.protocol}:{p.action_pattern}\t{p.namespace_pattern}"
                    )
            return 0

        if args.policies_cmd == "add":
            policy = AccessPolicy(
                policy_id=args.policy_id,
                name=args.name,
                namespace_pattern=args.namespace,
                agent_pattern=args.agent,
                protocol=args.protocol,
                action_pattern=args.action,
                resource_pattern=args.resource,
                environment=args.environment,
                effect=PolicyEffect(args.effect),
                priority=args.priority,
                max_delegation_depth=args.max_delegation_depth,
            )
            created = portal.add_policy(policy)
            if args.json:
                _print_json(created.to_dict())
            else:
                print(f"Added policy {created.policy_id} ({created.effect.value})")
            return 0

        if args.policies_cmd == "evaluate":
            req = PolicyEvaluationRequest(
                agent_id=args.agent_id,
                protocol=args.protocol,
                action=args.action,
                resource=args.resource,
                environment=args.environment,
                delegation_depth=args.delegation_depth,
            )
            decision = portal.evaluate_access(req)
            if args.json:
                _print_json(decision.to_dict())
            else:
                print(
                    f"decision={decision.effect.value} allowed={decision.allowed} "
                    f"approval={decision.requires_human_approval} reason=\"{decision.reason}\""
                )
            return 0

    if args.command == "incidents":
        if args.incidents_cmd == "list":
            incidents = portal.incidents.list_incidents(
                status=args.status,
                severity=args.severity,
                agent_id=args.agent_id,
            )
            if args.json:
                _print_json([i.to_dict() for i in incidents])
            else:
                for inc in incidents:
                    print(
                        f"{inc.incident_id}\t{inc.severity.value}\t{inc.status.value}\t"
                        f"{inc.agent_id}\t{inc.title}"
                    )
            return 0

        if args.incidents_cmd == "report":
            inc = portal.report_incident(
                incident_id=args.incident_id,
                title=args.title,
                agent_id=args.agent_id,
                protocol=args.protocol,
                category=IncidentCategory(args.category),
                severity=IncidentSeverity(args.severity),
                summary=args.summary,
                detected_by=args.detected_by,
                auto_quarantine_critical=not args.no_auto_quarantine,
            )
            if args.json:
                _print_json(inc.to_dict())
            else:
                print(
                    f"Opened {inc.incident_id} ({inc.severity.value}) "
                    f"auto_quarantined={inc.auto_quarantined}"
                )
            return 0

        if args.incidents_cmd == "transition":
            inc = portal.transition_incident(
                incident_id=args.incident_id,
                new_status=IncidentStatus(args.status),
                actor=args.actor,
                note=args.note,
                remediation=args.remediation,
            )
            if args.json:
                _print_json(inc.to_dict())
            else:
                print(f"Transitioned {inc.incident_id} -> {inc.status.value}")
            return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
