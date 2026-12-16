"""Security incident tracking and automated quarantine workflows."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from .models import (
    AgentStatus,
    IncidentCategory,
    IncidentSeverity,
    IncidentStatus,
    IncidentTimelineEntry,
    SecurityIncident,
    utc_now_iso,
)
from .registry import InventoryRegistry

_VALID_TRANSITIONS = {
    IncidentStatus.OPEN: {IncidentStatus.INVESTIGATING, IncidentStatus.MITIGATED, IncidentStatus.RESOLVED},
    IncidentStatus.INVESTIGATING: {IncidentStatus.MITIGATED, IncidentStatus.RESOLVED, IncidentStatus.OPEN},
    IncidentStatus.MITIGATED: {IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING},
    IncidentStatus.RESOLVED: {IncidentStatus.INVESTIGATING},
}


class IncidentTracker:
    """Tracks MCP and A2A security incidents with audit timelines."""

    def __init__(self, incidents: Optional[Iterable[SecurityIncident]] = None) -> None:
        self._incidents: Dict[str, SecurityIncident] = {}
        for incident in incidents or []:
            self._incidents[incident.incident_id] = incident

    def list_incidents(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> List[SecurityIncident]:
        results = list(self._incidents.values())
        if status:
            results = [i for i in results if i.status.value == status]
        if severity:
            results = [i for i in results if i.severity.value == severity]
        if agent_id:
            results = [i for i in results if i.agent_id == agent_id]
        severity_order = {
            IncidentSeverity.CRITICAL: 0,
            IncidentSeverity.HIGH: 1,
            IncidentSeverity.MEDIUM: 2,
            IncidentSeverity.LOW: 3,
        }
        return sorted(
            results,
            key=lambda i: (
                i.status == IncidentStatus.RESOLVED,
                severity_order[i.severity],
                i.created_at,
            ),
        )

    def get(self, incident_id: str) -> Optional[SecurityIncident]:
        return self._incidents.get(incident_id)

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
        registry: Optional[InventoryRegistry] = None,
        auto_quarantine_critical: bool = True,
    ) -> SecurityIncident:
        if incident_id in self._incidents:
            raise ValueError(f"Incident '{incident_id}' already exists")

        now = utc_now_iso()
        auto_quarantined = False
        timeline = [
            IncidentTimelineEntry(
                timestamp=now,
                actor=detected_by,
                action="incident_opened",
                note=summary or title,
            )
        ]

        if (
            auto_quarantine_critical
            and severity == IncidentSeverity.CRITICAL
            and registry is not None
            and registry.get(agent_id) is not None
        ):
            registry.set_status(agent_id, AgentStatus.QUARANTINED)
            auto_quarantined = True
            timeline.append(
                IncidentTimelineEntry(
                    timestamp=now,
                    actor="governance-automation",
                    action="agent_quarantined",
                    note=f"Auto-quarantined '{agent_id}' due to CRITICAL severity incident",
                )
            )

        incident = SecurityIncident(
            incident_id=incident_id,
            title=title,
            agent_id=agent_id,
            protocol=protocol,
            category=category,
            severity=severity,
            status=IncidentStatus.OPEN,
            summary=summary,
            detected_by=detected_by,
            auto_quarantined=auto_quarantined,
            created_at=now,
            updated_at=now,
            timeline=timeline,
        )
        self._incidents[incident.incident_id] = incident
        return incident

    def transition(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        actor: str,
        note: str,
        remediation: Optional[str] = None,
    ) -> SecurityIncident:
        incident = self._incidents.get(incident_id)
        if incident is None:
            raise KeyError(f"Incident '{incident_id}' not found")

        if new_status != incident.status and new_status not in _VALID_TRANSITIONS[incident.status]:
            raise ValueError(
                f"Invalid incident transition: {incident.status.value} -> {new_status.value}"
            )

        now = utc_now_iso()
        incident.status = new_status
        incident.updated_at = now
        if remediation:
            incident.remediation = remediation
        incident.timeline.append(
            IncidentTimelineEntry(
                timestamp=now,
                actor=actor,
                action=f"status_{new_status.value}",
                note=note,
            )
        )
        return incident
