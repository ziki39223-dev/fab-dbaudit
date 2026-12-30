"""数据库合规审计文本渲染与等保 2.0 检查报告导出（Markdown / HTML）。"""

from __future__ import annotations

import html
import json
from typing import Any

from ..models import Finding
from .engine import DbAuditResult
from .models import DbSnapshot

SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 5, "low": 2, "info": 0}

CONTROLS: tuple[dict[str, Any], ...] = (
    {
        "item": "8.1.4.1",
        "title": "身份鉴别",
        "requirement": "对登录数据库的用户进行身份标识和鉴别，启用强口令与加密认证。",
    },
    {
        "item": "8.1.4.2",
        "title": "访问控制",
        "requirement": "按最小权限原则分配账号权限，限制远程访问、匿名账号与通配主机授权。",
    },
    {
        "item": "8.1.4.3",
        "title": "安全审计与运维巡检",
        "requirement": "对慢查询、连接数、锁等待与长事务进行巡检和审计，保障业务稳定。",
    },
    {
        "item": "8.1.4.4",
        "title": "数据备份恢复",
        "requirement": "定期备份数据库，并在演练环境验证备份可恢复性（恢复演练）。",
    },
)

STATEMENT = (
    "本报告基于数据库审计快照生成；样例快照为模拟数据，仅用于演示与自测，"
    "不代表真实生产数据库审计结果。"
)


def _control_for(finding_id: str) -> str:
    if finding_id in {
        "DB-MYSQL-EMPTY-PASSWORD",
        "DB-MYSQL-ANON-ACCOUNT",
        "DB-PG-NO-PASSWORD",
        "DB-PG-TRUST-HBA",
        "DB-PG-SSL-OFF",
    }:
        return "8.1.4.1"
    if finding_id.startswith("DB-HEALTH-"):
        return "8.1.4.3"
    if finding_id.startswith("DB-BACKUP-"):
        return "8.1.4.4"
    return "8.1.4.2"


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity.value,
        "category": finding.category,
        "control": _control_for(finding.id),
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "references": list(finding.references),
    }


def build_dengbao_report(result: DbAuditResult, snapshot: DbSnapshot) -> dict[str, Any]:
    controls: list[dict[str, Any]] = []
    for control in CONTROLS:
        matched = [f for f in result.findings if _control_for(f.id) == control["item"]]
        controls.append(
            {
                "item": control["item"],
                "title": control["title"],
                "requirement": control["requirement"],
                "status": "不符合" if matched else "符合",
                "findings_count": len(matched),
                "findings": [_finding_dict(f) for f in matched],
            }
        )

    deduction = sum(SEVERITY_WEIGHT.get(f.severity.value, 0) for f in result.findings)
    score = max(0, 100 - deduction)
    grade = "符合" if score >= 90 else "基本符合" if score >= 70 else "不符合"

    return {
        "standard": "GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求（等保 2.0）",
        "report_title": "Fab 主机与数据库合规检查报告",
        "generated_at": result.generated_at,
        "host": {
            "hostname": result.hostname,
            "dialect": result.dialect,
            "simulated": result.simulated,
        },
        "overall": {
            "score": score,
            "grade": grade,
            "findings_total": len(result.findings),
            "accounts_checked": result.accounts_checked,
            "by_severity": result.by_severity,
        },
        "controls": controls,
        "findings": [_finding_dict(f) for f in result.findings],
        "statement": STATEMENT,
    }


def render_audit_text(result: DbAuditResult) -> str:
    lines = [
        f"UbuntuGuard database audit - {result.hostname} ({result.dialect})",
        f"generated_at: {result.generated_at}",
        f"accounts checked: {result.accounts_checked}   findings: {len(result.findings)}",
    ]
    if result.simulated:
        lines.append("note: 离线模拟快照（simulated snapshot），非真实生产库")
    lines.append("")
    if result.findings:
        for finding in result.findings:
            lines.append(f"[{finding.severity.value.upper()}] {finding.id} {finding.title}")
            lines.append(
                "  evidence: "
                + json.dumps(finding.evidence, ensure_ascii=False, sort_keys=True)
            )
            lines.append(f"  remediation: {finding.remediation}")
            if finding.references:
                lines.append(f"  references: {', '.join(finding.references)}")
    else:
        lines.append("no findings")
    return "\n".join(lines)


def render_dengbao_markdown(report: dict[str, Any]) -> str:
    overall = report["overall"]
    host = report["host"]
    lines = [
        f"# {report['report_title']}",
        "",
        f"- 依据标准：{report['standard']}",
        f"- 审计对象：{host['hostname']}（{host['dialect']}）",
        f"- 生成时间：{report['generated_at']}",
        f"- 快照类型：{'离线模拟快照' if host.get('simulated') else '采集快照'}",
        "",
        "## 一、总体结论",
        "",
        f"- 综合得分：**{overall['score']}/100**（{overall['grade']}）",
        f"- 账号审计数量：{overall['accounts_checked']}",
        f"- 发现问题总数：{overall['findings_total']}",
        "",
        "| 严重级别 | 数量 |",
        "|---|---|",
    ]
    for severity, count in overall["by_severity"].items():
        lines.append(f"| {severity} | {count} |")

    lines.extend(
        [
            "",
            "## 二、等保控制项检查结果",
            "",
            "| 控制项 | 要求 | 结论 | 问题数 |",
            "|---|---|---|---|",
        ]
    )
    for control in report["controls"]:
        lines.append(
            f"| {control['item']} {control['title']} | {control['requirement']} | "
            f"{control['status']} | {control['findings_count']} |"
        )

    lines.extend(["", "## 三、问题明细与整改建议", ""])
    if report["findings"]:
        for idx, item in enumerate(report["findings"], start=1):
            lines.append(f"### {idx}. [{item['severity'].upper()}] {item['title']}")
            lines.append("")
            lines.append(f"- 规则编号：{item['id']}（等保控制项 {item['control']}）")
            lines.append(
                "- 证据：" + json.dumps(item["evidence"], ensure_ascii=False, sort_keys=True)
            )
            lines.append(f"- 整改建议：{item['remediation']}")
            if item["references"]:
                lines.append(f"- 参考：{', '.join(item['references'])}")
            lines.append("")
    else:
        lines.extend(["未发现问题。", ""])

    lines.extend(["## 四、说明", "", f"> {report['statement']}", ""])
    return "\n".join(lines)


def render_dengbao_html(report: dict[str, Any]) -> str:
    overall = report["overall"]
    host = report["host"]
    sev_class = {
        "critical": "sev-critical",
        "high": "sev-high",
        "medium": "sev-medium",
        "low": "sev-low",
        "info": "sev-info",
    }

    def esc(value: Any) -> str:
        return html.escape(str(value))

    sev_rows = "".join(
        f"<tr><td>{esc(severity)}</td><td>{esc(count)}</td></tr>"
        for severity, count in overall["by_severity"].items()
    )
    control_rows = "".join(
        "<tr>"
        f"<td>{esc(c['item'])} {esc(c['title'])}</td>"
        f"<td>{esc(c['requirement'])}</td>"
        f"<td class=\"{'ok' if c['status'] == '符合' else 'ng'}\">{esc(c['status'])}</td>"
        f"<td>{esc(c['findings_count'])}</td>"
        "</tr>"
        for c in report["controls"]
    )
    if report["findings"]:
        finding_blocks = []
        for item in report["findings"]:
            evidence = json.dumps(item["evidence"], ensure_ascii=False, sort_keys=True)
            finding_blocks.append(
                "<div class=\"finding\">"
                f"<div class=\"finding-head\"><span class=\"badge {sev_class.get(item['severity'], '')}\">"
                f"{esc(item['severity'].upper())}</span> "
                f"<strong>{esc(item['title'])}</strong>"
                f"<span class=\"rule-id\">{esc(item['id'])} · 等保 {esc(item['control'])}</span></div>"
                f"<div class=\"evidence\">证据：<code>{esc(evidence)}</code></div>"
                f"<div class=\"remediation\">整改建议：{esc(item['remediation'])}</div>"
                "</div>"
            )
        findings_html = "\n".join(finding_blocks)
    else:
        findings_html = "<p class=\"ok\">未发现问题。</p>"

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>{esc(report['report_title'])}</title>
<style>
  body {{ font-family: "Segoe UI", "Microsoft YaHei", system-ui, sans-serif; margin: 32px; color: #1f2937; background: #f8fafc; }}
  .sheet {{ max-width: 1080px; margin: 0 auto; background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 28px 32px; }}
  h1 {{ font-size: 22px; margin: 0 0 8px; }}
  h2 {{ font-size: 16px; margin: 26px 0 10px; padding-bottom: 6px; border-bottom: 2px solid #e5e7eb; }}
  .meta {{ color: #6b7280; font-size: 13px; line-height: 1.8; }}
  .score {{ font-size: 28px; font-weight: 700; color: #1d4ed8; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  .ok {{ color: #15803d; font-weight: 600; }}
  .ng {{ color: #b91c1c; font-weight: 600; }}
  .finding {{ border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px 14px; margin-bottom: 10px; }}
  .finding-head {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .rule-id {{ color: #6b7280; font-size: 12px; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; }}
  .sev-medium {{ background: #fef3c7; color: #92400e; }}
  .sev-low {{ background: #e0f2fe; color: #075985; }}
  .sev-info {{ background: #e5e7eb; color: #374151; }}
  .evidence {{ font-size: 12px; color: #4b5563; margin-top: 6px; word-break: break-all; }}
  .evidence code {{ background: #f1f5f9; padding: 2px 4px; border-radius: 4px; }}
  .remediation {{ font-size: 13px; margin-top: 6px; }}
  .statement {{ margin-top: 24px; padding: 12px 14px; background: #f1f5f9; border-radius: 8px; font-size: 12px; color: #475569; }}
</style>
</head>
<body>
<div class="sheet">
  <h1>{esc(report['report_title'])}</h1>
  <div class="meta">
    依据标准：{esc(report['standard'])}<br />
    审计对象：{esc(host['hostname'])}（{esc(host['dialect'])}） · 生成时间：{esc(report['generated_at'])} ·
    快照类型：{'离线模拟快照' if host.get('simulated') else '采集快照'}
  </div>

  <h2>一、总体结论</h2>
  <p>综合得分：<span class="score">{esc(overall['score'])}/100</span>（{esc(overall['grade'])}）</p>
  <p class="meta">账号审计数量：{esc(overall['accounts_checked'])} · 发现问题总数：{esc(overall['findings_total'])}</p>
  <table><thead><tr><th>严重级别</th><th>数量</th></tr></thead><tbody>{sev_rows}</tbody></table>

  <h2>二、等保控制项检查结果</h2>
  <table>
    <thead><tr><th>控制项</th><th>要求</th><th>结论</th><th>问题数</th></tr></thead>
    <tbody>{control_rows}</tbody>
  </table>

  <h2>三、问题明细与整改建议</h2>
  {findings_html}

  <div class="statement">{esc(report['statement'])}</div>
</div>
</body>
</html>
"""
