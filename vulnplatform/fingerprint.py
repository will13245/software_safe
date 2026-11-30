"""稳定指纹：用于跨批次去重。

组成：规则 ID + HTTP 方法 + 规范化 origin + 路径 + 参数名。
刻意**不包含**查询参数值、批次 ID 与描述文本，避免随机值导致重复创建。
"""

from __future__ import annotations

import hashlib
import urllib.parse
from dataclasses import dataclass


@dataclass(frozen=True)
class NormalizedTarget:
    origin: str
    path: str
    param: str


def normalize_url(url: str) -> NormalizedTarget:
    """丢弃查询值与片段，保留 origin 与路径。"""
    parsed = urllib.parse.urlsplit((url or "").strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if (port is None or port == default_port) else f"{host}:{port}"

    path = parsed.path or "/"
    while "//" in path:
        path = path.replace("//", "/")
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/") or "/"

    # 参数名取排序后的查询键，保证同资源不同取值指纹一致
    keys = sorted({key for key, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)})
    return NormalizedTarget(origin=f"{scheme}://{netloc}", path=path, param=",".join(keys))


def stable_fingerprint(plugin_id: str, method: str, url: str, param: str | None = None) -> str:
    target = normalize_url(url)
    param_name = (param or "").strip().lower() or target.param
    raw = "|".join(
        [
            str(plugin_id).strip(),
            (method or "GET").upper(),
            target.origin,
            target.path,
            param_name,
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def fingerprint_from_instance(plugin_id: str, instance: dict) -> str:
    return stable_fingerprint(
        plugin_id=plugin_id,
        method=instance.get("method") or "GET",
        url=instance.get("uri") or instance.get("url") or "",
        param=instance.get("param"),
    )
