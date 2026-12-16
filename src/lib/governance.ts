export type ProtocolType = "mcp" | "a2a" | "mcp+a2a";
export type AgentStatus = "active" | "quarantined" | "suspended" | "deprecated";
export type TrustTier = "verified" | "community" | "untrusted";
export type PolicyEffect = "allow" | "deny" | "require_approval";
export type IncidentSeverity = "critical" | "high" | "medium" | "low";
export type IncidentStatus = "open" | "investigating" | "mitigated" | "resolved";

export interface MCPMetadata {
  transport: "stdio" | "streamable-http" | "sse";
  endpoint: string;
  serverVersion: string;
  toolScopes: string[];
  attested: boolean;
}

export interface A2AMetadata {
  agentCardUrl: string;
  skills: string[];
  authScheme: "oidc-workload" | "oauth2" | "mtls" | "api-key" | "none";
  maxDelegationDepth: number;
  supportsStreaming: boolean;
}

export interface AgentRecord {
  agentId: string;
  name: string;
  namespace: string;
  ownerTeam: string;
  protocol: ProtocolType;
  trustTier: TrustTier;
  status: AgentStatus;
  environment: string;
  description: string;
  mcp?: MCPMetadata;
  a2a?: A2AMetadata;
  tags: string[];
}

export interface AccessPolicy {
  policyId: string;
  name: string;
  namespacePattern: string;
  agentPattern: string;
  protocol: "mcp" | "a2a" | "*";
  actionPattern: string;
  resourcePattern: string;
  environment: string;
  effect: PolicyEffect;
  priority: number;
  maxDelegationDepth?: number;
  enabled: boolean;
  description: string;
}

export interface PolicyEvaluationRequest {
  agentId: string;
  protocol: "mcp" | "a2a";
  action: string;
  resource: string;
  environment: string;
  delegationDepth: number;
}

export interface PolicyDecision {
  allowed: boolean;
  effect: PolicyEffect;
  requiresHumanApproval: boolean;
  reason: string;
  matchedPolicyId?: string;
  matchedPolicyName?: string;
}

export interface IncidentTimelineEntry {
  timestamp: string;
  actor: string;
  action: string;
  note: string;
}

export interface SecurityIncident {
  incidentId: string;
  title: string;
  agentId: string;
  protocol: ProtocolType;
  category: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  summary: string;
  detectedBy: string;
  remediation: string;
  autoQuarantined: boolean;
  timeline: IncidentTimelineEntry[];
}

function globMatch(value: string, pattern: string): boolean {
  const escaped = pattern
    .toLowerCase()
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`).test(value.toLowerCase());
}

function supportsProtocol(agent: AgentRecord, protocol: "mcp" | "a2a"): boolean {
  if (agent.protocol === "mcp+a2a") return true;
  return agent.protocol === protocol;
}

/**
 * Mirrors Python `PolicyEngine.evaluate` with explicit-deny-wins and zero-trust defaults.
 */
export function evaluateAccessPolicy(
  request: PolicyEvaluationRequest,
  agent: AgentRecord | undefined,
  policies: AccessPolicy[],
): PolicyDecision {
  if (!agent) {
    return {
      allowed: false,
      effect: "deny",
      requiresHumanApproval: false,
      reason: `Agent '${request.agentId}' is not registered in the inventory`,
    };
  }

  if (agent.status !== "active") {
    return {
      allowed: false,
      effect: "deny",
      requiresHumanApproval: false,
      reason: `Agent '${agent.agentId}' is ${agent.status} and cannot execute ${request.protocol.toUpperCase()} calls`,
    };
  }

  if (!supportsProtocol(agent, request.protocol)) {
    return {
      allowed: false,
      effect: "deny",
      requiresHumanApproval: false,
      reason: `Agent '${agent.agentId}' is registered for '${agent.protocol}', not '${request.protocol}'`,
    };
  }

  if (agent.trustTier === "untrusted" && request.environment.toLowerCase() === "production") {
    return {
      allowed: false,
      effect: "deny",
      requiresHumanApproval: false,
      reason: `Untrusted agent '${agent.agentId}' is blocked in production by zero-trust baseline`,
    };
  }

  if (
    request.protocol === "a2a" &&
    agent.a2a &&
    request.delegationDepth > agent.a2a.maxDelegationDepth
  ) {
    return {
      allowed: false,
      effect: "deny",
      requiresHumanApproval: false,
      reason: `A2A delegation depth ${request.delegationDepth} exceeds agent limit ${agent.a2a.maxDelegationDepth}`,
    };
  }

  const ordered = [...policies]
    .filter((p) => p.enabled)
    .sort((a, b) => a.priority - b.priority || a.policyId.localeCompare(b.policyId));

  const matching = ordered.filter(
    (p) =>
      globMatch(agent.namespace, p.namespacePattern) &&
      globMatch(agent.agentId, p.agentPattern) &&
      globMatch(request.protocol, p.protocol) &&
      globMatch(request.action, p.actionPattern) &&
      globMatch(request.resource, p.resourcePattern) &&
      globMatch(request.environment, p.environment),
  );

  if (matching.length === 0) {
    return {
      allowed: false,
      effect: "deny",
      requiresHumanApproval: false,
      reason: `Zero-trust default deny: no enabled policy grants '${request.action}' on '${request.resource}' in '${request.environment}'`,
    };
  }

  for (const effect of ["deny", "require_approval", "allow"] as const) {
    const winner = matching.find((p) => p.effect === effect);
    if (!winner) continue;

    if (
      winner.maxDelegationDepth !== undefined &&
      request.delegationDepth > winner.maxDelegationDepth
    ) {
      return {
        allowed: false,
        effect: "deny",
        requiresHumanApproval: false,
        matchedPolicyId: winner.policyId,
        matchedPolicyName: winner.name,
        reason: `Policy '${winner.name}' caps delegation depth at ${winner.maxDelegationDepth} (got ${request.delegationDepth})`,
      };
    }

    if (effect === "deny") {
      return {
        allowed: false,
        effect: "deny",
        requiresHumanApproval: false,
        matchedPolicyId: winner.policyId,
        matchedPolicyName: winner.name,
        reason: `Explicitly denied by policy '${winner.name}' (${winner.policyId})`,
      };
    }

    if (effect === "require_approval") {
      return {
        allowed: false,
        effect: "require_approval",
        requiresHumanApproval: true,
        matchedPolicyId: winner.policyId,
        matchedPolicyName: winner.name,
        reason: `Human approval required by policy '${winner.name}' (${winner.policyId})`,
      };
    }

    return {
      allowed: true,
      effect: "allow",
      requiresHumanApproval: false,
      matchedPolicyId: winner.policyId,
      matchedPolicyName: winner.name,
      reason: `Allowed by policy '${winner.name}' (${winner.policyId})`,
    };
  }

  return {
    allowed: false,
    effect: "deny",
    requiresHumanApproval: false,
    reason: "No decisive policy found",
  };
}

export function computeAgentRiskScore(
  agent: AgentRecord,
  incidents: SecurityIncident[],
): number {
  let score = 0;

  if (agent.trustTier === "untrusted") score += 35;
  else if (agent.trustTier === "community") score += 15;

  if (agent.status === "quarantined") score += 25;
  else if (agent.status === "suspended") score += 15;

  if (agent.mcp) {
    if (!agent.mcp.attested) score += 15;
    if (
      agent.mcp.toolScopes.some(
        (scope) => scope.includes("*") || scope.includes("exec:") || scope.includes("admin:"),
      )
    ) {
      score += 15;
    }
  }

  if (agent.a2a) {
    if (agent.a2a.authScheme === "none" || agent.a2a.authScheme === "api-key") score += 15;
    if (agent.a2a.maxDelegationDepth > 2) score += 10;
  }

  for (const inc of incidents) {
    if (inc.agentId !== agent.agentId || inc.status === "resolved") continue;
    if (inc.severity === "critical") score += 30;
    else if (inc.severity === "high") score += 20;
    else if (inc.severity === "medium") score += 10;
    else score += 5;
  }

  return Math.min(score, 100);
}
