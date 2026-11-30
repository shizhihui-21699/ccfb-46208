"""报告渲染：终端彩色文本、JSON、Markdown 三种输出。"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, is_dataclass

from . import catalog as C

# 终端颜色（不依赖 colorama，ANSI 在现代终端与 Windows Terminal 均可）
_COLORS = {
    C.SEVERITY_HIGH: "\033[31m",     # red
    C.SEVERITY_MEDIUM: "\033[33m",   # yellow
    C.SEVERITY_LOW: "\033[36m",      # cyan
    C.SEVERITY_INFO: "\033[90m",     # gray
}
_RESET = "\033[0m"
_BOLD = "\033[1m"

SEVERITY_ORDER = {C.SEVERITY_HIGH: 0, C.SEVERITY_MEDIUM: 1,
                  C.SEVERITY_LOW: 2, C.SEVERITY_INFO: 3}

RULE_TITLES = {
    "ST001": "requests/httpx verify 假值",
    "ST002": "cert_reqs=CERT_NONE / verify_mode",
    "ST003": "check_hostname 关闭",
    "ST004": "aiohttp 校验关闭",
    "ST005": "pycurl 校验选项关闭",
    "ST006": "pycurl 空 CAINFO",
    "ST010": "unverified SSL 上下文",
    "ST020": "InsecureRequestWarning 被压制",
    "ST021": "全局 warnings 压制",
    "ST030": "子进程 curl --insecure",
    "ST031": "curl 空 cacert",
    "ST090": "合法内部 CA（已放行）",
    "ST099": "文件解析失败",
    "ENV01": "危险空环境变量（可致校验关闭）",
    "ENV02": "空环境变量（异常配置）",
    "ENV03": "PYTHONHTTPSVERIFY=0",
    "ENV04": "CA 路径不存在",
    "ENV90": "环境文件读取失败",
    "RT001": "运行时确认证书校验被绕过",
    "RT002": "运行时环境变量改变了校验行为",
}


def _color(text: str, severity: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{_COLORS.get(severity, '')}{text}{_RESET}"


def _to_plain(obj):
    if is_dataclass(obj):
        return {k: _to_plain(v) for k, v in asdict(obj).items()}
    if isinstance(obj, (list, tuple)):
        return [_to_plain(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _to_plain(v) for k, v in obj.items()}
    return obj


def render_text(static_findings, env_findings, runtime_report,
                show_info=False, color=True) -> str:
    out: list[str] = []
    static_findings = sorted(
        [f for f in static_findings if show_info or f.severity != C.SEVERITY_INFO],
        key=lambda f: (SEVERITY_ORDER[f.severity], f.path, f.lineno))
    env_findings = sorted(env_findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.source))

    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in static_findings + env_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    out.append(_bold + "=" * 78 + _RESET if color else "=" * 78)
    out.append("TLS 证书校验审计报告")
    out.append("=" * 78)

    # ---------------- 静态
    out.append("")
    out.append(_color(f"[1] 静态扫描发现 {len(static_findings)} 项",
                      C.SEVERITY_HIGH if counts[C.SEVERITY_HIGH] else C.SEVERITY_LOW, color))
    if not static_findings:
        out.append("    未发现关闭证书校验的写法")
    cur_file = None
    for f in static_findings:
        if f.path != cur_file:
            cur_file = f.path
            out.append(f"  {os.path.relpath(f.path)}")
        tag = _color(f"{f.severity.upper():6}", f.severity, color)
        conf = "" if f.confidence == "high" else f" [{f.confidence} confidence]"
        out.append(f"    {tag} {f.rule_id} {f.lineno}:{f.col}  "
                   f"{RULE_TITLES.get(f.rule_id, '')}{conf}")
        out.append(f"           {f.message}")
        if f.snippet:
            out.append(f"           > {f.snippet[:110]}")
        if f.suggestion:
            out.append(f"           修复: {f.suggestion}")

    # ---------------- 环境
    out.append("")
    out.append(_color(f"[2] 环境配置发现 {len(env_findings)} 项",
                      C.SEVERITY_HIGH if any(f.severity == C.SEVERITY_HIGH for f in env_findings)
                      else C.SEVERITY_LOW, color))
    if not env_findings:
        out.append("    未发现危险的证书相关环境变量")
    for f in env_findings:
        tag = _color(f"{f.severity.upper():6}", f.severity, color)
        loc = f.source if f.source == "process-env" else f"{f.source}:{f.lineno}"
        out.append(f"    {tag} {f.rule_id} [{loc}] {f.var}={f.raw!r}")
        out.append(f"           {f.message}")
        if f.suggestion:
            out.append(f"           修复: {f.suggestion}")

    # ---------------- 运行时
    out.append("")
    out.append("[3] 运行时自检（真实 TLS 握手）")
    if runtime_report.fatal:
        out.append(f"    跳过: {runtime_report.fatal}")
    else:
        for sc in runtime_report.scenarios:
            if sc.bypassed:
                header = _color(f"  场景 [{sc.scenario}] 发现 {len(sc.bypassed)} 个绕过！",
                                C.SEVERITY_HIGH, color)
            else:
                header = _color(f"  场景 [{sc.scenario}] 全部正确拒绝", C.SEVERITY_LOW, color)
            out.append(header)
            if getattr(sc, "note", ""):
                out.append(f"    说明: {sc.note}")
            for c in sc.connects:
                if "基线" in c["probe"]:
                    continue
                if "阳性对照" in c["probe"]:
                    mark = _color("SANITY", C.SEVERITY_MEDIUM, color)
                    out.append(f"    {mark} {c['probe']:<34} {c['detail'][:80]}")
                    continue
                mark = _color("BYPASS", C.SEVERITY_HIGH, color) if c["connected"] \
                    else _color("OK    ", C.SEVERITY_LOW, color)
                out.append(f"    {mark} {c['probe']:<38} {c['detail'][:80]}")
            if getattr(sc, "skipped", None):
                out.append(_color(f"    跳过(未安装): {', '.join(sc.skipped)}",
                                  C.SEVERITY_INFO, color))
            for e in sc.errors:
                out.append(f"    {_color('ERR', C.SEVERITY_MEDIUM, color)} {e[:120]}")

    # ---------------- 汇总
    out.append("")
    out.append("-" * 78)
    rt_bypass = sum(len(s.bypassed) for s in runtime_report.scenarios) if not runtime_report.fatal else 0
    summary = (f"汇总: HIGH {counts[C.SEVERITY_HIGH]}  "
               f"MEDIUM {counts[C.SEVERITY_MEDIUM]}  "
               f"LOW {counts[C.SEVERITY_LOW]}  "
               f"运行时绕过 {rt_bypass}")
    out.append(_color(summary, C.SEVERITY_HIGH if (counts[C.SEVERITY_HIGH] or rt_bypass)
                      else C.SEVERITY_LOW, color))
    return "\n".join(out)


def render_json(static_findings, env_findings, runtime_report) -> str:
    payload = {
        "static": [_to_plain(f) for f in static_findings],
        "environment": [_to_plain(f) for f in env_findings],
        "runtime": _to_plain(runtime_report),
        "summary": {
            "static_total": len(static_findings),
            "env_total": len(env_findings),
            "runtime_bypasses": sum(len(s.bypassed) for s in runtime_report.scenarios)
            if not runtime_report.fatal else 0,
        },
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_markdown(static_findings, env_findings, runtime_report) -> str:
    out = ["# TLS 证书校验审计报告", ""]
    if static_findings:
        out += ["## 静态扫描", "", "| 级别 | 规则 | 位置 | 说明 |", "|---|---|---|---|"]
        for f in sorted(static_findings, key=lambda x: SEVERITY_ORDER[x.severity]):
            loc = f"`{os.path.relpath(f.path)}:{f.lineno}`"
            msg = f.message.replace("|", "\\|")
            out.append(f"| {f.severity} | {f.rule_id} | {loc} | {msg} |")
    if env_findings:
        out += ["", "## 环境配置", "", "| 级别 | 规则 | 来源 | 变量 | 说明 |", "|---|---|---|---|---|"]
        for f in env_findings:
            out.append(f"| {f.severity} | {f.rule_id} | {f.source}:{f.lineno} | "
                       f"`{f.var}={f.raw}` | {f.message.replace('|', '\\|')} |")
    out += ["", "## 运行时自检", ""]
    if runtime_report.fatal:
        out.append(f"跳过: {runtime_report.fatal}")
    else:
        for sc in runtime_report.scenarios:
            out.append(f"### 场景: {sc.scenario}")
            out.append("")
            if getattr(sc, "note", ""):
                out.append(f"> {sc.note}")
                out.append("")
            out.append("| 探针 | 结果 | 细节 |")
            out.append("|---|---|---|")
            for c in sc.connects:
                status = "**BYPASS**" if c["connected"] else "拒绝"
                out.append(f"| {c['probe']} | {status} | {c['detail']} |")
            if getattr(sc, "skipped", None):
                out.append(f"\n未安装而跳过: {', '.join(sc.skipped)}\n")
            out.append("")
    return "\n".join(out)
