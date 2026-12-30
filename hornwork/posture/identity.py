"""只根据台账和明确的本机配置解析资产。"""

from __future__ import annotations

from collections import defaultdict
from ipaddress import ip_address

from ..config import cfg_get
from .common import text


def normalize(namespace: str, value: str) -> str:
    """地址与主机名使用规范形式，显式主机 ID 保留大小写。"""
    if not isinstance(value, str) or len(value) > 256:
        return ""
    value = text(value)
    if not value or value.lower() in ("unknown", "localhost", "-"):
        return ""
    if namespace == "hostname":
        return value.rstrip(".").casefold()
    if namespace == "ip":
        try:
            return str(ip_address(value))
        except ValueError:
            return ""
    return value


class IdentityIndex:
    """每个标识保留全部归属。停用资产也参与冲突检测，避免同一地址被误分配。"""

    def __init__(self, assets: list[dict], cfg: dict):
        self.owners: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.by_asset: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self.local = {a["asset_id"] for a in assets if a["is_self"] == 1}
        for asset in assets:
            key = asset["asset_id"]
            for namespace in ("ip", "hostname"):
                self._add(key, namespace, asset[namespace])
            if key in self.local:
                self._add(key, "host_id", cfg_get(cfg, "general.host_id", ""))
                self._add(key, "hostname", cfg_get(cfg, "general.hostname", ""))

    def _add(self, key: str, namespace: str, raw: str) -> None:
        value = normalize(namespace, raw)
        if value:
            pair = (namespace, value)
            self.owners[pair].add(key)
            self.by_asset[key].add(pair)

    def describe(self, key: str) -> dict:
        """只报告冲突类型，避免给同一主机的多个角色任选一个。"""
        pairs = self.by_asset.get(key, set())
        conflicts = {ns for ns, name in pairs if len(self.owners[ns, name]) > 1}
        if key in self.local and len(self.local) > 1:
            conflicts.add("is_self")
        if not pairs:
            conflicts.add("missing")
        return {
            "state": "identity_unresolved" if conflicts else "resolved",
            "conflicts": sorted(conflicts),
        }

    def resolve(self, host_id: str) -> str | None:
        """只接受来源明确的 host_id。永不以告警流量方向 IP 猜测资产。"""
        keys: set[str] = set()
        for ns in ("host_id", "hostname", "ip"):
            keys.update(self.owners.get((ns, normalize(ns, host_id)), set()))
        if len(keys) != 1:
            return None
        key = next(iter(keys))
        return key if self.describe(key)["state"] == "resolved" else None
