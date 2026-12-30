"""资产态势接口，使用既有授权和错误约定。"""

from __future__ import annotations

from ...posture.common import LEVELS
from ...posture.service import PostureService
from ..errors import HttpError
from ...posture.store import apply, records
from .records import choice, identifier, page, record_endpoint


class PostureMixin:
    """真实 ID 通过查询参数传入，人工写入复用统一授权。"""

    @record_endpoint
    def _h_governance(self, query: dict) -> None:
        from ...posture.workbench import queue

        kind = (
            choice(query, "kind", ("overdue", "scheduled", "cases", "assets"))
            or "overdue"
        )
        self._send_json(
            200,
            queue(
                self.app.store, self.app.cfg, kind, page(query, "limit"), page(query)
            ),
        )

    def _h_capabilities(self, query: dict) -> None:
        from ...profile import capabilities

        self._send_json(200, capabilities(self.app.cfg))

    @record_endpoint
    def _h_posture(self, query: dict) -> None:
        data = PostureService(self.app.store, self.app.cfg).list(
            limit=page(query, "limit"),
            offset=page(query),
            q=query.get("q", "").strip(),
            enabled=choice(query, "enabled", ("0", "1")),
            criticality=choice(query, "criticality", ("1", "2", "3", "4", "5")),
            status=choice(query, "status", LEVELS),
            severity=choice(query, "severity", LEVELS),
            coverage=choice(
                query,
                "coverage",
                (
                    "covered",
                    "partial",
                    "failed",
                    "stale",
                    "unknown",
                    "disabled",
                    "not_covered",
                    "source_error",
                ),
            ),
            pending=choice(query, "pending", ("yes", "no")),
        )
        self._send_json(200, data)

    @record_endpoint
    def _posture_by_asset(self, query: dict, *, history: bool) -> None:
        key = identifier(query, "asset_id")
        service = PostureService(self.app.store, self.app.cfg)
        if service.errors:
            raise HttpError(503, "资产台账暂不可用", retryable=True)
        operation = service.history if history else service.detail
        data = operation(key, limit=page(query, "limit"), offset=page(query))
        if data is None:
            raise HttpError(404, "未在资产台账中找到该资产")
        self._send_json(200, data)

    def _h_posture_detail(self, query: dict) -> None:
        self._posture_by_asset(query, history=False)

    def _h_posture_history(self, query: dict) -> None:
        self._posture_by_asset(query, history=True)

    @record_endpoint
    def _h_posture_records(self, query):
        svc = PostureService(self.app.store, self.app.cfg)
        self._send_json(
            200,
            records(
                svc,
                identifier(query, "asset_id"),
                page(query, "limit"),
                page(query),
                page(query, "review_offset"),
            ),
        )

    @record_endpoint
    def _save_posture(self, action):
        result = apply(
            self.app.store, self.app.cfg, self._record_actor, action, self._read_json()
        )
        self._send_json(200, {"ok": True, **result})

    def _h_posture_refresh(self):
        self._save_posture("refresh")

    def _h_posture_aliases(self):
        self._save_posture("aliases")

    def _h_posture_reviews(self):
        self._save_posture("reviews")
