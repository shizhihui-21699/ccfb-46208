"""环境配置审计：当前进程环境变量 + .env / shell 配置文件。

覆盖题目里"部署环境里某个证书路径变量被设成空字符串，就悄悄关掉校验"的场景。
所有判定依据 catalog.py 里核对过的库语义，区分：
  - 空字符串（高危/异常）
  - 指向不存在路径（配置事故）
  - PYTHONHTTPSVERIFY=0 这类显式关闭
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from . import catalog as C


@dataclass
class EnvFinding:
    rule_id: str
    severity: str
    source: str          # "process-env" 或文件路径
    lineno: int
    var: str
    raw: str
    message: str
    suggestion: str = ""


# .env / shell export 行：KEY=VALUE，可选 export 前缀，容忍引号与空格
_ENV_LINE = re.compile(
    r"""^\s*(?:export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<val>.*?)\s*$"""
)


def _strip_quotes(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val


def _judge(var: str, value: str, source: str, lineno: int) -> EnvFinding | None:
    """对单个变量赋值做判定。"""
    catalog_entries = [e for e in C.ENV_CATALOG if e["name"] == var]
    if not catalog_entries:
        return None
    affects = "; ".join(sorted({e["affects"] for e in catalog_entries}))
    note = " ".join(sorted({e["note"] for e in catalog_entries}))

    # 1) 空字符串
    if value == "":
        if var in C.EMPTY_IS_DANGEROUS or any(e["kind"] == "empty_disables" for e in catalog_entries):
            return EnvFinding(
                "ENV01", C.SEVERITY_HIGH, source, lineno, var, value,
                f"{var} 被设为空字符串。{note} 受影响组件: {affects}",
                suggestion="删除该变量赋值让组件使用默认信任库；如确需自定义，填入真实 CA 路径",
            )
        return EnvFinding(
            "ENV02", C.SEVERITY_MEDIUM, source, lineno, var, value,
            f"{var} 被设为空字符串（异常配置）。{note} 受影响组件: {affects}",
            suggestion="删除空赋值或填入真实 CA 路径",
        )

    # 2) PYTHONHTTPSVERIFY=0
    if var == "PYTHONHTTPSVERIFY" and value.strip() in ("0", "false", "False"):
        return EnvFinding(
            "ENV03", C.SEVERITY_HIGH, source, lineno, var, value,
            "PYTHONHTTPSVERIFY 被置为 0，stdlib http.client/urllib 的默认 HTTPS 上下文将不校验证书"
            "（Python < 3.13 生效）",
            suggestion="删除该变量（PEP 476 默认即开启校验）",
        )

    # 3) 路径类：检查文件/目录是否真实存在
    if any(e["kind"] == "path" or e["kind"] == "empty_breaks" for e in catalog_entries):
        # 路径里可能有变量引用（$OTHER/ca.pem），无法判定时跳过存在性检查
        if "$" not in value and "%" not in value:
            expanded = os.path.expanduser(value)
            if var.endswith("DIR"):
                ok = os.path.isdir(expanded)
                kind = "目录"
            else:
                ok = os.path.isfile(expanded)
                kind = "文件"
            if not ok:
                return EnvFinding(
                    "ENV04", C.SEVERITY_MEDIUM, source, lineno, var, value,
                    f"{var} 指向的{kind}不存在: {value!r}。{note}",
                    suggestion="修正路径或删除该变量；坏路径会导致请求失败或信任库为空",
                )
    return None


def audit_process_env(environ: dict | None = None) -> list[EnvFinding]:
    """审计当前（或给定）进程环境。"""
    environ = os.environ if environ is None else environ
    out = []
    for var in C.ENV_NAMES:
        if var in environ:
            finding = _judge(var, environ[var], "process-env", 0)
            if finding:
                out.append(finding)
    return out


def audit_env_file(path: str) -> list[EnvFinding]:
    """审计 .env / shell 配置文件。无法读取时返回单条 INFO。"""
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, 1):
                line = raw_line.rstrip("\n")
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                m = _ENV_LINE.match(line)
                if not m:
                    continue
                var = m.group("key")
                if var not in C.ENV_NAMES:
                    continue
                value = _strip_quotes(m.group("val").strip())
                # 行内注释截断（仅双引号外的 #）
                if " #" in value and not (value.startswith("'") or value.startswith('"')):
                    value = value.split(" #", 1)[0].rstrip()
                finding = _judge(var, value, path, lineno)
                if finding:
                    findings.append(finding)
    except OSError as exc:
        findings.append(EnvFinding(
            "ENV90", C.SEVERITY_LOW, path, 0, "", "",
            f"无法读取环境配置文件: {exc}",
        ))
    return findings


def discover_env_files(root: str) -> list[str]:
    """在目录树里找常见环境配置文件名（受 .gitignore 约束的目录由调用方排除）。"""
    names = {".env", ".env.local", ".env.production", ".env.staging",
             ".env.development", "environment.sh", "env.sh"}
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        # 跳过虚拟环境/隐藏目录
        dirnames[:] = [d for d in dirnames if d not in
                       {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox"}]
        for f in filenames:
            if f in names or (f.startswith(".env") and "=" not in f):
                found.append(os.path.join(dirpath, f))
    return sorted(set(found))
