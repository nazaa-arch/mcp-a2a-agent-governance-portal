"""JSON persistence store and snapshot serialization for the governance portal."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Tuple

from .incidents import IncidentTracker
from .models import AccessPolicy, AgentRecord, SecurityIncident, utc_now_iso
from .policy_engine import PolicyEngine
from .registry import InventoryRegistry

SCHEMA_VERSION = "1.0.0"


class GovernanceStore:
    """Atomic JSON file persistence for inventory, policies, and incidents."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def exists(self) -> bool:
        return self.path.exists()

    def load(self) -> Tuple[InventoryRegistry, PolicyEngine, IncidentTracker]:
        if not self.path.exists():
            return InventoryRegistry(), PolicyEngine(), IncidentTracker()

        raw = json.loads(self.path.read_text(encoding="utf-8"))
        agents = [AgentRecord.from_dict(item) for item in raw.get("agents", [])]
        policies = [AccessPolicy.from_dict(item) for item in raw.get("policies", [])]
        incidents = [SecurityIncident.from_dict(item) for item in raw.get("incidents", [])]
        return InventoryRegistry(agents), PolicyEngine(policies), IncidentTracker(incidents)

    def save(
        self,
        registry: InventoryRegistry,
        policy_engine: PolicyEngine,
        incidents: IncidentTracker,
    ) -> None:
        payload: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "updated_at": utc_now_iso(),
            "agents": [a.to_dict() for a in registry.list_agents()],
            "policies": [p.to_dict() for p in policy_engine.policies],
            "incidents": [i.to_dict() for i in incidents.list_incidents()],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(payload, indent=2) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent),
            prefix=".governance-",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
