"""pytest 共享 fixture。"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vulnplatform.repository import FindingRepository  # noqa: E402


@pytest.fixture()
def repo(tmp_path):
    repository = FindingRepository(tmp_path / "findings.db")
    yield repository
    repository.close()


@pytest.fixture()
def sample_report() -> dict:
    """最小 ZAP Traditional JSON 样例（结构对齐 2.17.0）。"""
    return {
        "@version": "2.17.0",
        "site": [
            {
                "@name": "http://127.0.0.1:8002",
                "alerts": [
                    {
                        "pluginid": "10020",
                        "name": "Missing Anti-clickjacking Header",
                        "riskcode": "2",
                        "confidence": "2",
                        "cweid": "1021",
                        "desc": "<p>缺少 <b>X-Frame-Options</b></p>",
                        "solution": "<p>添加 X-Frame-Options</p>",
                        "reference": "<p>https://example.test</p>",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:8002/",
                                "method": "GET",
                                "param": "",
                                "evidence": "<p>evidence</p>",
                            },
                            {
                                "uri": "http://127.0.0.1:8002/search?q=abc",
                                "method": "GET",
                                "param": "q",
                            },
                        ],
                    },
                    {
                        "pluginid": "10021",
                        "name": "X-Content-Type-Options Header Missing",
                        "riskcode": "1",
                        "confidence": "2",
                        "instances": [
                            {"uri": "http://127.0.0.1:8002/", "method": "GET"}
                        ],
                    },
                ],
            }
        ],
    }
