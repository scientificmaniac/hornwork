"""启动配置允许的能力。full 只表示可按配置装配，不能证明引擎运行正常。"""

from .config import cfg_get


def is_lite(cfg: dict) -> bool:
    return cfg_get(cfg, "general.profile", "full") == "lite"


def capabilities(cfg: dict) -> dict:
    lite = is_lite(cfg)
    modules = dict.fromkeys(
        (
            "events",
            "alerts",
            "cases",
            "incidents",
            "posture",
            "auth",
            "audit",
            "storage",
        ),
        "core",
    )
    for name, key in {
        "yara": "",
        "clamav": "",
        "network": "collect.net.enabled",
        "scan": "scan.enabled",
        "scan_window": "scan.enabled",
        "memory": "",
        "forensics": "",
        "hardening": "",
        "lab": "",
        "response": "",
        "verify": "",
    }.items():
        modules[name] = (
            "not_loaded"
            if lite
            else ("disabled" if key and not cfg_get(cfg, key, True) else "configured")
        )
    return {
        "profile": "lite" if lite else "full",
        "modules": modules,
        "history": "read_only",
    }
