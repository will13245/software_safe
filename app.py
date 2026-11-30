"""漏洞管理平台（Streamlit + SQLite）。

运行：
    streamlit run app.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vulnplatform.diff import compare_batches
from vulnplatform.parser import ReportFormatError, load_report
from vulnplatform.repository import FindingRepository, file_sha256
from vulnplatform.scope import Scope
from vulnplatform.workflow import STATUSES, WorkflowError, apply_transition, closure_ready

st.set_page_config(page_title="漏洞管理平台", page_icon="🛡️", layout="wide")


@st.cache_resource(show_spinner=False)
def get_repository() -> FindingRepository:
    return FindingRepository()


repo = get_repository()
scope = Scope.course_default()

# ------------------------------------------------------------------ 法律与范围警告（首页第一屏）
st.error(
    "**仅限授权范围**：本平台只用于本人自建、仅绑定 127.0.0.1 的课程实验目标。"
    "禁止对任何公网系统或未授权资产发起扫描；禁止主动攻击、暴力破解与数据抓取。"
)
st.caption(
    f"授权白名单：{sorted(scope.allowed_hosts)}｜端口：{sorted(scope.allowed_ports)}｜"
    "扫描强度：仅 ZAP 被动规则｜详见 scope.md"
)

st.title("🛡️ 软件安全检测与漏洞管理平台")

tab_dash, tab_list, tab_import, tab_compare, tab_doc = st.tabs(
    ["风险总览", "漏洞处置", "导入报告", "复扫对比", "流程说明"]
)

# ------------------------------------------------------------------ 总览
with tab_dash:
    stats = repo.stats()
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("漏洞总数", stats["total"])
    col2.metric("高危/中危", stats["by_risk"].get("High", 0) + stats["by_risk"].get("Medium", 0))
    col3.metric("已 Verified", stats["by_status"].get("Verified", 0))
    col4.metric("人工复核记录", stats["reviews"])

    left, right = st.columns(2)
    with left:
        st.subheader("风险分布")
        if stats["by_risk"]:
            st.bar_chart(stats["by_risk"])
        else:
            st.info("暂无数据，请先导入扫描报告。")
    with right:
        st.subheader("状态分布")
        if stats["by_status"]:
            st.bar_chart(stats["by_status"])
        else:
            st.info("暂无数据。")

    batches = repo.list_batches()
    if batches:
        st.subheader("扫描批次")
        st.dataframe(
            [
                {
                    "id": b["id"],
                    "批次": b["name"],
                    "类型": b["role"],
                    "目标": b["target"],
                    "告警": b["alert_count"],
                    "实例": b["instance_count"],
                    "报告哈希": (b["report_sha256"] or "")[:16],
                    "时间": b["created_at"][:19],
                }
                for b in batches
            ],
            use_container_width=True,
        )

# ------------------------------------------------------------------ 漏洞处置
with tab_list:
    colf1, colf2, colf3 = st.columns(3)
    status_filter = colf1.selectbox("状态", ["全部", *STATUSES])
    risk_filter = colf2.selectbox("风险", ["全部", "High", "Medium", "Low", "Informational"])
    keyword = colf3.text_input("关键字（名称/路径）")

    findings = repo.list_findings(
        status=None if status_filter == "全部" else status_filter,
        risk=None if risk_filter == "全部" else risk_filter,
        keyword=keyword or None,
    )
    st.caption(f"共 {len(findings)} 条")

    if not findings:
        st.info("没有符合条件的漏洞。")
    else:
        st.dataframe(
            [
                {
                    "风险": f["risk"],
                    "规则": f["plugin_id"],
                    "名称": f["name"],
                    "位置": f"{f['method']} {f['origin']}{f['path']}",
                    "参数": f["param"] or "-",
                    "状态": f["status"],
                    "负责人": f["owner"] or "-",
                    "修复 Commit": (f["fix_commit"] or "-")[:10],
                }
                for f in findings
            ],
            use_container_width=True,
        )

        options = {f"{f['risk']}｜{f['plugin_id']}｜{f['path']}｜{f['fingerprint'][:8]}": f for f in findings}
        choice = st.selectbox("选择一条漏洞进行处置", list(options))
        target = options[choice]

        st.markdown(f"**描述**：{target['description'][:300] or '（报告未提供）'}")
        st.markdown(f"**建议**：{target['solution'][:300] or '（报告未提供）'}")
        st.caption(
            f"指纹 {target['fingerprint']}｜首见批次 {target['first_batch_id']}｜"
            f"最近批次 {target['last_batch_id']}｜CWE {target['cwe_id'] or '-'}"
        )

        with st.form("dispose"):
            c1, c2 = st.columns(2)
            owner = c1.text_input("负责人", value=target["owner"] or "")
            new_status = c2.selectbox("目标状态", STATUSES, index=STATUSES.index(target["status"]))
            c3, c4 = st.columns(2)
            commit = c3.text_input("修复 Commit", value=target["fix_commit"] or "")
            branch = c4.text_input("修复分支", value=target["fix_branch"] or "")
            reason = st.text_area("处置理由 / 复核结论", value=target["disposition"] or "")
            after_batch = st.number_input(
                "复扫批次 ID（标记 Verified 时必填）",
                min_value=0,
                value=int(target["verified_batch_id"] or 0),
            )
            submitted = st.form_submit_button("保存处置", type="primary")

        if submitted:
            try:
                repo.update_finding(
                    target["fingerprint"],
                    owner=owner,
                    fix_commit=commit,
                    fix_branch=branch,
                    disposition=reason,
                )
                if new_status != target["status"]:
                    apply_transition(
                        repo,
                        target["fingerprint"],
                        new_status,
                        operator=owner or "self",
                        reason=reason or "界面更新",
                        after_batch_id=int(after_batch) or None,
                    )
                st.success("已保存。")
                st.rerun()
            except (WorkflowError, ValueError) as exc:
                st.error(f"保存失败：{exc}")

        reviews = repo.list_reviews(target["fingerprint"])
        if reviews:
            st.subheader("复核记录")
            st.dataframe(
                [
                    {
                        "结论": r["verdict"],
                        "复核人": r["reviewer"] or "-",
                        "理由": r["reason"],
                        "时间": r["created_at"][:19],
                    }
                    for r in reviews
                ],
                use_container_width=True,
            )

        if st.button("检查是否满足 Verified 证据"):
            ready, detail = closure_ready(repo, target["fingerprint"], int(after_batch) or None)
            (st.success if ready else st.warning)(detail)

# ------------------------------------------------------------------ 导入
with tab_import:
    st.subheader("导入 ZAP Traditional JSON")
    st.caption("重复导入按稳定指纹去重：同一规则+方法+路径+参数只保留一条漏洞，并记录出现历史。")

    uploaded = st.file_uploader("选择 JSON 报告", type=["json"])
    c1, c2, c3 = st.columns(3)
    batch_name = c1.text_input("批次名", value="")
    role = c2.selectbox("批次类型", ["before", "after", "adhoc"])
    target_hint = c3.text_input("目标（可留空）", value="")

    if uploaded and st.button("开始导入", type="primary"):
        try:
            payload = json.loads(uploaded.getvalue().decode("utf-8"))
            from vulnplatform.parser import parse_report

            report = parse_report(payload)
            result = repo.import_report(
                report,
                batch_name=batch_name or f"upload-{uploaded.name}",
                role=role,
                target=target_hint,
                report_sha256=file_sha256(Path(uploaded.name)) if Path(uploaded.name).exists() else "",
            )
            st.success(
                f"导入完成：新建 {result['created']}，再次出现 {result['already_present']}，"
                f"批次 ID {result['batch_id']}"
            )
        except (ReportFormatError, ValueError, json.JSONDecodeError) as exc:
            st.error(f"导入失败：{exc}")

# ------------------------------------------------------------------ 对比
with tab_compare:
    st.subheader("before / after 对比")
    batches = repo.list_batches()
    if len(batches) < 2:
        st.info("至少需要两个批次才能对比。")
    else:
        labels = {f"{b['id']}｜{b['name']}（{b['role']}）": b["id"] for b in batches}
        c1, c2 = st.columns(2)
        before_id = c1.selectbox("基准批次", list(labels), index=0)
        after_id = c2.selectbox("复扫批次", list(labels), index=len(labels) - 1)

        if st.button("生成对比", type="primary"):
            result = compare_batches(repo, labels[before_id], labels[after_id])
            summary = result["summary"]
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("新增", summary["new"])
            m2.metric("已关闭", summary["closed"])
            m3.metric("未变", summary["unchanged"])
            m4.metric("风险变化", summary["risk_changed"])

            if result["closed"]:
                st.write("**已关闭**")
                st.dataframe(result["closed"], use_container_width=True)
            if result["new"]:
                st.write("**新增**")
                st.dataframe(result["new"], use_container_width=True)
            if result["risk_changed"]:
                st.write("**风险变化**")
                st.dataframe(result["risk_changed"], use_container_width=True)

# ------------------------------------------------------------------ 说明
with tab_doc:
    st.subheader("状态定义")
    st.markdown(
        "- **New**：刚导入，未复核\n"
        "- **Confirmed**：人工确认为真阳性\n"
        "- **False Positive**：误报\n"
        "- **Accepted Risk**：接受风险（需写理由）\n"
        "- **In Progress**：修复中\n"
        "- **Resolved**：已修复但未复扫验证\n"
        "- **Verified**：复扫不再出现且有修复 Commit（唯一可信关闭状态）"
    )
    st.subheader("关闭规则")
    st.markdown(
        "只有同时满足以下条件才允许标记 **Verified**：\n\n"
        "1. 已填写修复 Commit；\n"
        "2. 指定了复扫批次；\n"
        "3. 该指纹在复扫批次中**不再出现**；\n"
        "4. 该漏洞确实在修复前批次中出现过。"
    )
    st.subheader("稳定性与误报")
    st.markdown(
        "指纹由「规则 ID + 方法 + 规范化 origin + 路径 + 参数名」组成，不含查询参数值和批次号，"
        "因此同一资源的随机参数不会重复创建漏洞；但若两个不同资源路径相同、只靠查询参数区分，"
        "可能被错误合并，需人工核对（见 `docs/指纹设计与反例.md`）。"
    )
