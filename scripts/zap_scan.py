"""驱动 ZAP 被动扫描并导出 JSON/HTML 报告。

安全约束：
- 目标必须通过 scope 白名单校验，否则直接退出（码 2）；
- 只调用 core/action/accessUrl 与 pscan 轮询，**不调用 ascan**；
- ZAP API Key 从环境变量读取，不写入代码与浏览器。

用法：
    python -m scripts.zap_scan --target http://127.0.0.1:8002 --label before
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vulnplatform.scope import Scope, ScopeError

SEED_PATHS = ["/", "/search?q=notebook", "/api/items", "/login"]

ZAP_BASE = os.getenv("ZAP_BASE", "http://127.0.0.1:8081")
ZAP_KEY = os.getenv("ZAP_API_KEY", "")

SESSION = requests.Session()
SESSION.trust_env = False  # 忽略系统代理，避免本地回环请求被代理劫持


def zap_get(path: str, **params) -> dict:
    params["apikey"] = ZAP_KEY
    response = SESSION.get(f"{ZAP_BASE}{path}", params=params, timeout=60)
    response.raise_for_status()
    return response.json()


def zap_text(path: str, **params) -> str:
    params["apikey"] = ZAP_KEY
    response = SESSION.get(f"{ZAP_BASE}{path}", params=params, timeout=120)
    response.raise_for_status()
    return response.text


def wait_passive(timeout: float = 180.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        records = int(zap_get("/JSON/pscan/view/recordsToScan/")["recordsToScan"])
        if records == 0:
            return 0
        time.sleep(1.5)
    raise TimeoutError("被动扫描在超时时间内未完成")


def generate_report(template: str, title: str) -> Path:
    """调用 reports 插件生成报告；ZAP 2.17 不接受 theme 参数。"""
    payload = zap_get(
        "/JSON/reports/action/generate/", template=template, title=title
    )
    generated = payload.get("generate")
    if not generated:
        raise RuntimeError(f"报告生成失败：{payload}")
    return Path(generated)


def main() -> int:
    parser = argparse.ArgumentParser(description="ZAP 被动扫描驱动")
    parser.add_argument("--target", required=True, help="被测目标基址")
    parser.add_argument("--label", required=True, help="报告标签，如 before / after")
    parser.add_argument("--reports", default=str(ROOT / "reports"))
    args = parser.parse_args()

    scope = Scope.course_default()
    try:
        normalized = scope.validate(args.target)
    except ScopeError as exc:
        print(f"[REJECTED] 目标未授权：{exc}")
        return 2

    if not ZAP_KEY:
        print("[ERROR] 缺少 ZAP_API_KEY 环境变量")
        return 3

    version = zap_get("/JSON/core/view/version/")["version"]
    print(f"[OK] ZAP {version}，目标 {normalized}")

    for path in SEED_PATHS:
        url = normalized.rstrip("/") + path
        scope.validate(url)
        zap_get("/JSON/core/action/accessUrl/", url=url, followRedirects="false")
        print(f"[ACCESS] {url}")

    remaining = wait_passive()
    print(f"[PScan] 剩余记录 {remaining}")

    reports_dir = Path(args.reports) / "raw"
    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path = reports_dir / f"zap-{args.label}.json"
    html_path = reports_dir / f"zap-{args.label}.html"

    session_title = f"lab-{args.label}"
    json_source = generate_report("traditional-json", session_title)
    html_source = generate_report("traditional-html", session_title)
    json_path.write_bytes(json_source.read_bytes())
    html_path.write_bytes(html_source.read_bytes())

    digest = hashlib.sha256(json_path.read_bytes()).hexdigest()
    print(f"[SAVED] {json_path}（来源 {json_source}）")
    print(f"[SAVED] {html_path}（来源 {html_source}）")
    print(f"[SHA256] {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
