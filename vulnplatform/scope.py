"""授权范围校验：扫描前强制过白名单，任何越界目标直接拒绝。

设计原则：
- 白名单是**显式枚举**，不把 RFC1918 私网自动视为已授权；
- 归一化 URL 后再比对主机与端口；
- 重定向到非白名单主机必须停止。
"""

from __future__ import annotations

import ipaddress
import urllib.parse
from dataclasses import dataclass


class ScopeError(Exception):
    """目标不在授权范围内。"""


DEFAULT_SCHEMES = ("http", "https")
DEFAULT_PORTS = {80, 443}


@dataclass(frozen=True)
class Scope:
    allowed_hosts: frozenset[str]
    allowed_ports: frozenset[int]
    allowed_schemes: frozenset[str] = frozenset(DEFAULT_SCHEMES)

    @classmethod
    def from_config(
        cls,
        hosts: list[str],
        ports: list[int],
        schemes: list[str] | None = None,
    ) -> "Scope":
        if not hosts:
            raise ScopeError("白名单不能为空")
        normalized = frozenset(host.strip().lower() for host in hosts if host.strip())
        return cls(
            allowed_hosts=normalized,
            allowed_ports=frozenset(int(port) for port in ports),
            allowed_schemes=frozenset(schemes or DEFAULT_SCHEMES),
        )

    @classmethod
    def course_default(cls) -> "Scope":
        """本实验的默认白名单：本机被测应用。"""
        return cls.from_config(
            hosts=["127.0.0.1", "localhost"], ports=[8002]
        )

    def validate(self, url: str) -> str:
        """校验并返回归一化 URL；不通过则抛 ScopeError。"""
        if not url or not isinstance(url, str):
            raise ScopeError("目标 URL 为空")

        parsed = urllib.parse.urlsplit(url.strip())
        scheme = (parsed.scheme or "").lower()
        if scheme not in self.allowed_schemes:
            raise ScopeError(f"不支持的协议：{scheme or '(空)'}")
        if parsed.username or parsed.password:
            raise ScopeError("目标 URL 不允许携带账号或口令")
        if not parsed.hostname:
            raise ScopeError("目标 URL 缺少主机名")

        host = parsed.hostname.lower()
        if host not in self.allowed_hosts:
            raise ScopeError(f"主机不在白名单：{host}")
        if self.is_public_address(host):
            raise ScopeError(f"公网地址一律拒绝：{host}")

        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in self.allowed_ports:
            raise ScopeError(f"端口不在白名单：{port}")

        path = parsed.path or "/"
        return f"{scheme}://{host}:{port}{path}"

    @staticmethod
    def is_public_address(host: str) -> bool:
        """能解析为 IP 时判断是否公网地址；域名一律交给白名单判断。"""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return not (
            address.is_private or address.is_loopback or address.is_link_local
        )

    def ensure_same_host(self, original_url: str, redirect_url: str) -> None:
        """重定向后必须仍落在白名单内。"""
        self.validate(redirect_url)
        original = urllib.parse.urlsplit(original_url)
        redirected = urllib.parse.urlsplit(redirect_url)
        if (original.hostname or "").lower() != (redirected.hostname or "").lower():
            raise ScopeError(
                f"重定向跨越主机：{(original.hostname or '')} -> {(redirected.hostname or '')}"
            )
