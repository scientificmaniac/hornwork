"""根据台账、本机配置与有效人工绑定解析资产，保留所有冲突。"""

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
        host = value.rstrip(".").casefold()
        return "" if host in ("unknown", "localhost", "-") else host
    if namespace == "ip":
        try:
            return str(ip_address(value))
        except ValueError:
            return ""
    return value


class IdentityIndex:
    """每个标识保留全部归属。停用资产也参与冲突检测，避免同一地址被误分配。"""

    def __init__(self, assets: list[dict], cfg: dict, aliases=()):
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
        self.hardening = defaultdict(set)
        for row in aliases:
            key = row["asset_id"]
            if row["namespace"] == "harden_asset":
                self.hardening[key].add(row["alias"])
            else:
                self._add(key, row["namespace"], row["alias"])
        self._cross: dict[str, set[str]] = defaultdict(set)
        for _namespace, value in list(self.owners):
            hits = self._match(value)
            if len(hits) > 1:
                for key, namespaces in hits.items():
                    self._cross[key].update(namespaces)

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
        # 同一个查询串可能经不同命名空间命中多个资产（如 host_id 与 hostname、
        # 主机名与 IP 字面值重合）；与 resolve 共用同一匹配规则，全部标为冲突。
        conflicts.update(self._cross.get(key, set()))
        if key in self.local and len(self.local) > 1:
            conflicts.add("is_self")
        if not pairs:
            conflicts.add("missing")
        return {
            "state": "identity_unresolved" if conflicts else "resolved",
            "conflicts": sorted(conflicts),
        }

    def _match(self, raw: str) -> dict[str, set[str]]:
        """按 resolve 的三命名空间规则，返回原始查询串命中的资产及对应命名空间。"""
        hits: dict[str, set[str]] = defaultdict(set)
        for namespace in ("host_id", "hostname", "ip"):
            value = normalize(namespace, raw)
            if not value:
                continue
            for key in self.owners.get((namespace, value), ()):
                hits[key].add(namespace)
        return hits

    def resolve(self, host_id: str) -> str | None:
        """只接受来源明确的 host_id。永不以告警流量方向 IP 猜测资产。"""
        hits = self._match(host_id)
        if len(hits) != 1:
            return None
        key = next(iter(hits))
        return key if self.describe(key)["state"] == "resolved" else None
