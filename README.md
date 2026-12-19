# MCP + A2A Unified Agent Governance Portal

[![CI](https://github.com/nazaa-arch/mcp-a2a-agent-governance-portal/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/mcp-a2a-agent-governance-portal/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A ready-to-use MVP control plane for governing **Model Context Protocol (MCP)** tool servers and **Agent-to-Agent (A2A)** agents under Linux Foundation Agentic AI Foundation (AAIF) standards, combining unified agent inventory, GitLab 19.6-style namespace access policies, and security incident containment.

## Key Features

- **Unified MCP + A2A Agent Inventory**: Register and track `mcp`, `a2a`, and dual (`mcp+a2a`) agents with protocol metadata (MCP transport, attested provenance, tool scopes; A2A Agent Card URL, auth scheme, skills, max delegation depth) and automated 0–100 risk posture scoring.
- **GitLab-Style Zero-Trust Access Policy Engine**: Namespace/group-scoped RBAC + ABAC rules (`allow`, `require_approval`, `deny`) with explicit-deny-wins precedence, fail-closed defaults, production untrusted-agent guardrails, and A2A delegation depth enforcement.
- **Security Incident Tracker & Auto-Quarantine**: Track incidents (`tool_poisoning`, `prompt_injection`, `unauthorized_a2a_delegation`, `secret_exfiltration`, `unattested_server`, `policy_violation`) with immutable timelines and automatic agent quarantine on `critical` incidents.
- **Zero-Dependency Python Core & CLI**: Pure Python standard-library package (`agent_governance`) with atomic JSON state persistence, CLI (`python -m agent_governance`), and built-in local REST API (`serve`).
- **Next.js + TypeScript Governance Dashboard**: Interactive web portal (`src/app/page.tsx`, `src/lib/governance.ts`) mirroring the Python policy evaluation and risk-scoring engine with a live policy simulator, protocol filters, quarantine toggles, and incident triage actions.

## Architecture

```text
mcp-a2a-agent-governance-portal/
├── agent_governance/          # Zero-dependency Python governance engine & CLI
│   ├── models.py              # Domain models (MCP, A2A, Policy, Incident)
│   ├── registry.py            # Agent inventory & risk posture scoring
│   ├── policy_engine.py       # GitLab-style explicit-deny-wins policy engine
│   ├── incidents.py           # Incident workflow & auto-quarantine automation
│   ├── portal.py              # Unified portal facade & KPI summary
│   ├── store.py               # Atomic JSON file persistence
│   ├── demo_catalog.py        # Seed MCP + A2A enterprise catalog
│   └── cli.py                 # CLI + lightweight HTTP JSON API server
├── src/                       # Next.js + TypeScript dashboard
│   ├── lib/governance.ts      # TypeScript policy evaluator & risk scorer
│   ├── lib/sample-data.ts     # Initial portal seed data
│   ├── components/governance-portal.tsx
│   └── app/                   # Next.js App Router pages & styles
├── tests/                     # Python unittest suite
│   ├── test_governance.py
│   └── test_cli.py
├── package.json
├── tsconfig.json
└── pyproject.toml
```

## Quick Start (Python Core & CLI)

Requires **Python 3.10+** with zero external pip dependencies.

```bash
# 1. Seed a local demo governance state (.governance-state.json)
python -m agent_governance init-demo

# 2. View KPI summary and per-agent risk posture
python -m agent_governance summary

# 3. List registered MCP & A2A agents
python -m agent_governance agents list

# 4. Evaluate an access policy request
python -m agent_governance policies evaluate \
  --agent mcp-k8s-deployer \
  --protocol mcp \
  --action write:helm_rollout \
  --resource cluster:prod/eu-west-1 \
  --environment production

# 5. Report a critical incident (automatically quarantines the agent)
python -m agent_governance incidents report \
  --id INC-2026-077 \
  --title "Anomalous MCP tool schema mutation" \
  --agent mcp-community-sql-helper \
  --protocol mcp \
  --category tool_poisoning \
  --severity critical \
  --summary "Tool manifest checksum changed unexpectedly."

# 6. Start the local JSON governance API on http://127.0.0.1:8787
python -m agent_governance serve --port 8787
```

## Quick Start (Next.js + TypeScript UI)

```bash
npm install
npm run dev
```

Open `http://localhost:3000` to inspect the unified inventory, simulate MCP/A2A policy evaluations, toggle agent quarantine, and triage open incidents.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
