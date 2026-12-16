"use client";

import { useMemo, useState } from "react";
import {
  type AgentRecord,
  type IncidentStatus,
  type ProtocolType,
  type SecurityIncident,
  computeAgentRiskScore,
  evaluateAccessPolicy,
} from "@/lib/governance";
import {
  INITIAL_AGENTS,
  INITIAL_INCIDENTS,
  INITIAL_POLICIES,
} from "@/lib/sample-data";

export function GovernancePortalView() {
  const [agents, setAgents] = useState<AgentRecord[]>(INITIAL_AGENTS);
  const [policies] = useState(INITIAL_POLICIES);
  const [incidents, setIncidents] = useState<SecurityIncident[]>(INITIAL_INCIDENTS);
  const [protocolFilter, setProtocolFilter] = useState<"all" | ProtocolType>("all");

  // Live Policy Simulator state
  const [simAgentId, setSimAgentId] = useState<string>(INITIAL_AGENTS[0].agentId);
  const [simProtocol, setSimProtocol] = useState<"mcp" | "a2a">("mcp");
  const [simAction, setSimAction] = useState<string>("write:mr_comment");
  const [simResource, setSimResource] = useState<string>("repo:gitlab/core");
  const [simEnv, setSimEnv] = useState<string>("production");
  const [simDepth, setSimDepth] = useState<number>(1);

  const filteredAgents = useMemo(() => {
    if (protocolFilter === "all") return agents;
    return agents.filter((agent) => agent.protocol === protocolFilter);
  }, [agents, protocolFilter]);

  const simAgent = useMemo(
    () => agents.find((a) => a.agentId === simAgentId),
    [agents, simAgentId],
  );

  const decision = useMemo(
    () =>
      evaluateAccessPolicy(
        {
          agentId: simAgentId,
          protocol: simProtocol,
          action: simAction,
          resource: simResource,
          environment: simEnv,
          delegationDepth: simDepth,
        },
        simAgent,
        policies,
      ),
    [simAgentId, simProtocol, simAction, simResource, simEnv, simDepth, simAgent, policies],
  );

  const stats = useMemo(() => {
    const verified = agents.filter((a) => a.trustTier === "verified").length;
    const quarantined = agents.filter((a) => a.status === "quarantined").length;
    const openIncidents = incidents.filter((i) => i.status !== "resolved").length;
    const criticalOrHigh = incidents.filter(
      (i) => i.status !== "resolved" && (i.severity === "critical" || i.severity === "high"),
    ).length;

    return {
      totalAgents: agents.length,
      verifiedPct: agents.length ? Math.round((verified / agents.length) * 100) : 100,
      quarantined,
      enabledPolicies: policies.filter((p) => p.enabled).length,
      openIncidents,
      criticalOrHigh,
    };
  }, [agents, incidents, policies]);

  function toggleQuarantine(agentId: string) {
    setAgents((prev) =>
      prev.map((agent) => {
        if (agent.agentId !== agentId) return agent;
        return {
          ...agent,
          status: agent.status === "quarantined" ? "active" : "quarantined",
        };
      }),
    );
  }

  function advanceIncidentStatus(incidentId: string, nextStatus: IncidentStatus) {
    setIncidents((prev) =>
      prev.map((inc) =>
        inc.incidentId === incidentId
          ? {
              ...inc,
              status: nextStatus,
            }
          : inc,
      ),
    );
  }

  return (
    <main className="portal-shell">
      <header className="portal-header">
        <div>
          <div className="eyebrow">Linux Foundation AAIF • MCP + A2A Control Plane</div>
          <h1>Unified Agent Governance Portal</h1>
          <p>
            Centralized inventory, GitLab 19.6-style namespace access policies, and security incident
            containment across Model Context Protocol servers and A2A agent cards.
          </p>
        </div>
        <div className="mono">Zero-Trust Baseline: Fail-Closed</div>
      </header>

      <section className="kpi-grid" aria-label="Governance KPIs">
        <div className="kpi-card">
          <div className="kpi-label">Registered Agents</div>
          <div className="kpi-value">{stats.totalAgents}</div>
          <div className="kpi-sub">MCP servers, A2A cards & dual agents</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Verified Posture</div>
          <div className="kpi-value">{stats.verifiedPct}%</div>
          <div className="kpi-sub">{stats.quarantined} currently quarantined</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Access Policies</div>
          <div className="kpi-value">{stats.enabledPolicies}</div>
          <div className="kpi-sub">Explicit deny + human approval gates</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Open Incidents</div>
          <div className="kpi-value">{stats.openIncidents}</div>
          <div className="kpi-sub">{stats.criticalOrHigh} critical or high severity</div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2>Agent Inventory & Protocol Capabilities</h2>
          <div className="tabs" role="tablist" aria-label="Filter agents by protocol">
            {(
              [
                ["all", "All Protocols"],
                ["mcp", "MCP"],
                ["a2a", "A2A"],
                ["mcp+a2a", "Dual (MCP+A2A)"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={`tab-btn ${protocolFilter === key ? "active" : ""}`}
                onClick={() => setProtocolFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Agent / Namespace</th>
                <th>Protocol</th>
                <th>Trust & Status</th>
                <th>MCP Scopes / A2A Skills</th>
                <th>Risk</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredAgents.map((agent) => {
                const risk = computeAgentRiskScore(agent, incidents);
                const scopes = [
                  ...(agent.mcp?.toolScopes ?? []),
                  ...(agent.a2a?.skills.map((s) => `a2a:${s}`) ?? []),
                ];
                return (
                  <tr key={agent.agentId}>
                    <td>
                      <strong>{agent.name}</strong>
                      <div className="mono">{agent.agentId}</div>
                      <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                        {agent.namespace} • {agent.ownerTeam} ({agent.environment})
                      </div>
                    </td>
                    <td>
                      <span className="badge badge-neutral">{agent.protocol}</span>
                      {agent.mcp && (
                        <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
                          {agent.mcp.attested ? "Attested MCP" : "Unattested MCP"}
                        </div>
                      )}
                      {agent.a2a && (
                        <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
                          Auth: {agent.a2a.authScheme} (max depth {agent.a2a.maxDelegationDepth})
                        </div>
                      )}
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <span className={`badge badge-${agent.trustTier}`}>{agent.trustTier}</span>
                        <span className={`badge badge-${agent.status}`}>{agent.status}</span>
                      </div>
                    </td>
                    <td>
                      <div className="scope-list">
                        {scopes.map((scope) => (
                          <span key={scope} className="scope-chip">
                            {scope}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <strong>{risk}/100</strong>
                    </td>
                    <td>
                      <button
                        type="button"
                        className={`btn ${
                          agent.status === "quarantined" ? "btn-success" : "btn-danger"
                        }`}
                        onClick={() => toggleQuarantine(agent.agentId)}
                      >
                        {agent.status === "quarantined" ? "Restore" : "Quarantine"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid-two">
        <section className="panel">
          <div className="panel-header">
            <h2>GitLab-Style Policy Simulator</h2>
          </div>

          <div className="form-grid">
            <label className="field">
              Agent
              <select value={simAgentId} onChange={(e) => setSimAgentId(e.target.value)}>
                {agents.map((a) => (
                  <option key={a.agentId} value={a.agentId}>
                    {a.agentId}
                  </option>
                ))}
              </select>
            </label>

            <label className="field">
              Protocol
              <select
                value={simProtocol}
                onChange={(e) => setSimProtocol(e.target.value as "mcp" | "a2a")}
              >
                <option value="mcp">MCP Tool Call</option>
                <option value="a2a">A2A Skill Delegation</option>
              </select>
            </label>

            <label className="field">
              Action / Skill
              <input value={simAction} onChange={(e) => setSimAction(e.target.value)} />
            </label>

            <label className="field">
              Target Resource
              <input value={simResource} onChange={(e) => setSimResource(e.target.value)} />
            </label>

            <label className="field">
              Environment
              <select value={simEnv} onChange={(e) => setSimEnv(e.target.value)}>
                <option value="production">production</option>
                <option value="staging">staging</option>
                <option value="development">development</option>
              </select>
            </label>

            <label className="field">
              A2A Delegation Depth
              <input
                type="number"
                min={0}
                max={10}
                value={simDepth}
                onChange={(e) => setSimDepth(Number(e.target.value) || 0)}
              />
            </label>
          </div>

          <div className="decision-box">
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
              <span className={`badge badge-${decision.effect}`}>{decision.effect}</span>
              <strong>{decision.allowed ? "Execution Permitted" : "Execution Blocked / Gated"}</strong>
            </div>
            <div style={{ fontSize: 13 }}>{decision.reason}</div>
            {decision.matchedPolicyId && (
              <div className="mono" style={{ marginTop: 6, color: "var(--text-muted)" }}>
                Matched: {decision.matchedPolicyId} — {decision.matchedPolicyName}
              </div>
            )}
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2>Active Policy Guardrails ({policies.length})</h2>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID / Effect</th>
                  <th>Scope</th>
                  <th>Rule</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((pol) => (
                  <tr key={pol.policyId}>
                    <td>
                      <div className="mono">{pol.policyId}</div>
                      <span className={`badge badge-${pol.effect}`}>{pol.effect}</span>
                    </td>
                    <td className="mono">
                      {pol.protocol}:{pol.actionPattern}
                      <div style={{ color: "var(--text-muted)" }}>
                        ns={pol.namespacePattern} | env={pol.environment}
                      </div>
                    </td>
                    <td>
                      <strong>{pol.name}</strong>
                      <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                        {pol.description}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-header">
          <h2>Security Incident Tracking & Containment</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Incident</th>
                <th>Agent / Protocol</th>
                <th>Severity & Status</th>
                <th>Summary & Remediation</th>
                <th>Workflow</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => (
                <tr key={inc.incidentId}>
                  <td>
                    <strong>{inc.title}</strong>
                    <div className="mono">{inc.incidentId}</div>
                    <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      Detected by: {inc.detectedBy}
                    </div>
                  </td>
                  <td>
                    <div className="mono">{inc.agentId}</div>
                    <span className="badge badge-neutral">{inc.protocol}</span>
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <span className={`badge badge-${inc.severity}`}>{inc.severity}</span>
                      <span className={`badge badge-${inc.status}`}>{inc.status}</span>
                    </div>
                  </td>
                  <td>
                    <div>{inc.summary}</div>
                    {inc.remediation && (
                      <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
                        Remediation: {inc.remediation}
                      </div>
                    )}
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      {inc.status !== "mitigated" && inc.status !== "resolved" && (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => advanceIncidentStatus(inc.incidentId, "mitigated")}
                        >
                          Mitigate
                        </button>
                      )}
                      {inc.status !== "resolved" && (
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() => advanceIncidentStatus(inc.incidentId, "resolved")}
                        >
                          Resolve
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}
