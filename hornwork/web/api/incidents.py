"""安全事件聚合接口，沿用统一访问授权与审计。"""

from __future__ import annotations

from ...incident.service import IncidentService
from ...incident.write import IncidentWriter
from ..errors import HttpError
from .records import choice, identifier, page, record_endpoint, timestamp


class IncidentsMixin:
    """仅校验参数与封装业务响应。"""

    @record_endpoint
    def _h_incidents(self, query: dict) -> None:
        since, until = timestamp(query, "since"), timestamp(query, "until")
        if since and until and since > until:
            raise HttpError(400, "起始时间晚于结束时间")
        data = IncidentService(self.app.store).list(
            status=choice(query, "status", ("open", "investigating", "contained", "closed")),
            severity=choice(query, "severity", ("P1", "P2", "P3")),
            pending=choice(query, "pending", ("yes", "no")),
            q=query.get("q", "").strip(),
            since=since,
            until=until,
            limit=page(query, "limit"),
            offset=page(query),
        )
        self._send_json(200, data)

    @record_endpoint
    def _h_incident_detail(self, query: dict) -> None:
        data = IncidentService(self.app.store).detail(
            identifier(query, "case_id"),
            limit=page(query, "limit"),
            offset=page(query),
            timeline_offset=page(query, "timeline_offset"),
            evidence_offset=page(query, "evidence_offset"),
            rejected_offset=page(query, "rejected_offset"),
            review_offset=page(query, "review_offset"),
            order=choice(query, "order", ("asc", "desc")),
        )
        if data is None:
            raise HttpError(404, "未找到该工单")
        self._send_json(200, data)

    @record_endpoint
    def _save_incident(self, action: str) -> None:
        writer = IncidentWriter(self.app.store, self._record_actor)
        self._send_json(200, {"ok": True, **writer.apply(action, self._read_json())})

    def _h_incident_confirm(self) -> None:
        self._save_incident("confirm")

    def _h_incident_reject(self) -> None:
        self._save_incident("reject")

    def _h_incident_revoke(self) -> None:
        self._save_incident("revoke")

    def _h_incident_notes(self) -> None:
        self._save_incident("notes")

    def _h_incident_status(self) -> None:
        self._save_incident("status")

    def _h_incident_reviews(self) -> None:
        self._save_incident("reviews")
