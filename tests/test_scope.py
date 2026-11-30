"""范围安全测试（对应 PDF：≥6 项；白名单、重定向、非法/公网目标）。"""

from __future__ import annotations

import pytest

from vulnplatform.scope import Scope, ScopeError


@pytest.fixture()
def scope() -> Scope:
    return Scope.course_default()


def test_allows_whitelisted_local_target(scope):
    assert scope.validate("http://127.0.0.1:8002/") == "http://127.0.0.1:8002/"
    assert scope.validate("http://localhost:8002/api/items") == "http://localhost:8002/api/items"


def test_rejects_public_domain(scope):
    with pytest.raises(ScopeError, match="主机不在白名单"):
        scope.validate("https://example.com/")


def test_rejects_private_host_not_explicitly_allowed(scope):
    """RFC1918 不等于已授权：未列白名单的私网地址必须拒绝。"""
    with pytest.raises(ScopeError, match="主机不在白名单"):
        scope.validate("http://192.168.1.10:8002/")


def test_rejects_wrong_port(scope):
    with pytest.raises(ScopeError, match="端口不在白名单"):
        scope.validate("http://127.0.0.1:9999/")


def test_rejects_non_http_scheme(scope):
    with pytest.raises(ScopeError, match="不支持的协议"):
        scope.validate("file:///etc/passwd")
    with pytest.raises(ScopeError, match="不支持的协议"):
        scope.validate("ftp://127.0.0.1:8002/")


def test_rejects_url_with_credentials(scope):
    with pytest.raises(ScopeError, match="账号或口令"):
        scope.validate("http://user:pass@127.0.0.1:8002/")


def test_rejects_redirect_to_other_host(scope):
    with pytest.raises(ScopeError):
        scope.ensure_same_host("http://127.0.0.1:8002/", "https://evil.example.com/")


def test_allows_redirect_within_whitelist(scope):
    scope.ensure_same_host("http://127.0.0.1:8002/", "http://127.0.0.1:8002/login")


def test_public_address_detection(scope):
    assert scope.is_public_address("8.8.8.8") is True
    assert scope.is_public_address("127.0.0.1") is False
    assert scope.is_public_address("192.168.0.5") is False
    assert scope.is_public_address("example.com") is False  # 域名交给白名单判断


def test_empty_whitelist_is_rejected():
    with pytest.raises(ScopeError):
        Scope.from_config(hosts=[], ports=[8002])
