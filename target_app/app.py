"""本地授权测试目标应用（实验7 被测系统）。

安全声明
--------
- 仅绑定 127.0.0.1，仅用于本课程实验的被动安全检测；
- 页面中的业务数据全部为虚构演示数据，不含真实个人信息；
- 基线缺陷已按复扫证据修复（安全响应头、Cookie 加固、输出转义）；
  请勿部署到公网或生产环境。
"""

from __future__ import annotations

import datetime
from html import escape

from flask import Flask, jsonify, make_response, request

app = Flask(__name__)
BUILD_TIME = datetime.datetime(2026, 11, 30, 9, 15, 30)

ITEMS = [
    {"id": 1, "name": "A4 笔记本", "stock": 50},
    {"id": 2, "name": "无线鼠标", "stock": 30},
    {"id": 3, "name": "USB 分线器", "stock": 0},
]

# 修复项：补齐安全响应头（对应 ZAP 规则 10038 / 10020 / 10021）
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
}


@app.after_request
def apply_security_headers(response):
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    response.headers["X-Lab-Target"] = "software_safe"
    return response


@app.get("/")
def index():
    page = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>物资领用演示</title></head>
<body>
  <h1>物资领用演示系统</h1>
  <p>本页面为实验7 的本地授权测试目标，数据均为虚构。</p>
  <ul>
    <li><a href="/search?q=笔记本">搜索：笔记本</a></li>
    <li><a href="/api/items">商品接口</a></li>
    <li><a href="/login">模拟登录（下发会话 Cookie）</a></li>
  </ul>
  <p>生成时间：{BUILD_TIME.strftime("%Y-%m-%d %H:%M:%S")}</p>
</body></html>"""
    return page


@app.get("/search")
def search():
    keyword = request.args.get("q", "")
    # 修复项：输出编码，用户输入不再作为 HTML 直接拼接
    return (
        f"<h1>搜索结果</h1><p>关键词：{escape(keyword)}</p>"
        "<p><a href='/'>返回首页</a></p>"
    )


@app.get("/login")
def login():
    response = make_response("<p>已下发演示会话，<a href='/'>返回首页</a></p>")
    # 修复项：Cookie 加固（HttpOnly + SameSite；本实验走 HTTP，故未开启 Secure）
    response.set_cookie(
        "sid",
        "demo-session-0001",
        httponly=True,
        samesite="Lax",
        secure=False,
        max_age=3600,
    )
    return response


@app.get("/api/items")
def items():
    return jsonify({"items": ITEMS})


@app.errorhandler(404)
def not_found(_):
    return make_response("<p>页面不存在</p>", 404)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8002, debug=False)
