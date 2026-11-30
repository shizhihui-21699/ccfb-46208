"""命令行入口：python -m tls_audit <paths...> [options]

子命令模式（可选，省略时等价于 all）：
  all       静态 + 环境 + 运行时（默认）
  scan      只做静态扫描 + 环境文件审计
  runtime   只做运行时自检
  env       只审计环境变量/环境文件
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__, catalog as C
from .env_audit import audit_env_file, audit_process_env, discover_env_files
from .report import render_json, render_markdown, render_text
from .runtime_probe import run_runtime_check
from .scanner import scan_file

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__",
              ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
              "dist", "build", "eggs", ".eggs"}
_PY_EXTS = (".py", ".pyw")


def _iter_python_files(paths, exclude_patterns=None):
    import fnmatch
    exclude_patterns = exclude_patterns or []
    seen = set()

    def _excluded(full):
        norm = os.path.normpath(full)
        return any(fnmatch.fnmatch(norm, pat) or
                   fnmatch.fnmatch(os.path.basename(norm), pat)
                   for pat in exclude_patterns)

    for p in paths:
        if os.path.isfile(p):
            if p.endswith(_PY_EXTS) and p not in seen and not _excluded(p):
                seen.add(p)
                yield p
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
            for f in filenames:
                if f.endswith(_PY_EXTS):
                    full = os.path.join(dirpath, f)
                    if full not in seen and not _excluded(full):
                        seen.add(full)
                        yield full


def _collect_env_files(paths, explicit_env_files):
    files = list(explicit_env_files or [])
    for p in paths:
        if os.path.isdir(p):
            files.extend(discover_env_files(p))
        elif os.path.isfile(p) and os.path.basename(p).startswith(".env"):
            files.append(p)
    return sorted(set(files))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tls_audit",
        description="扫描 Python 脚本中关闭 TLS 证书校验的写法，并做运行时自检",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
示例:
  python -m tls_audit ./scripts
  python -m tls_audit scan ./scripts --format json -o report.json
  python -m tls_audit runtime
  python -m tls_audit all . --env-file .env.prod --no-runtime-matrix
退出码: 0=无高危  1=发现 HIGH  2=工具自身错误
""",
    )
    parser.add_argument("subcommand", nargs="?", default="all",
                        choices=["all", "scan", "runtime", "env"])
    parser.add_argument("paths", nargs="*", help="要扫描的文件或目录")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("-o", "--output", help="输出文件（默认 stdout）")
    parser.add_argument("--env-file", action="append", default=[],
                        help="额外审计的环境配置文件，可重复传入")
    parser.add_argument("--exclude", action="append", default=[],
                        help="排除路径的 glob 模式，可重复传入（如 --exclude '*/vendor/*'）")
    parser.add_argument("--no-env", action="store_true", help="跳过环境变量审计")
    parser.add_argument("--no-runtime", action="store_true", help="跳过运行时自检")
    parser.add_argument("--no-runtime-matrix", action="store_true",
                        help="运行时只测当前/干净基线，不测环境变量矩阵")
    parser.add_argument("--no-color", action="store_true", help="关闭终端颜色")
    parser.add_argument("--show-info", action="store_true",
                        help="同时显示 ST090 合法内部 CA 放行记录")
    parser.add_argument("--min-severity", choices=["high", "medium", "low", "info"],
                        default="info", help="最低展示级别")
    parser.add_argument("--version", action="version", version=f"tls_audit {__version__}")
    return parser


_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _filter_severity(findings, min_sev):
    floor = _SEV_RANK[min_sev]
    return [f for f in findings if _SEV_RANK[f.severity] <= floor]


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    sub = args.subcommand

    do_static = sub in ("all", "scan")
    do_env = sub in ("all", "scan", "env") and not args.no_env
    do_runtime = sub in ("all", "runtime") and not args.no_runtime

    if do_static and not args.paths:
        parser.error("静态扫描需要至少一个文件/目录路径")
    if sub == "env" and not args.paths and not args.env_file:
        # 允许只审当前进程环境
        pass

    static_findings = []
    env_findings = []
    runtime_report = None

    # 1) 静态
    if do_static:
        for path in _iter_python_files(args.paths, args.exclude):
            try:
                static_findings.extend(scan_file(path))
            except OSError as exc:
                print(f"警告: 无法读取 {path}: {exc}", file=sys.stderr)

    # 2) 环境
    if do_env:
        env_findings.extend(audit_process_env())
        env_files = _collect_env_files(args.paths if do_static else [], args.env_file)
        for ef in env_files:
            env_findings.extend(audit_env_file(ef))

    # 3) 运行时
    if do_runtime:
        try:
            runtime_report = run_runtime_check(extra_scenarios=not args.no_runtime_matrix)
        except Exception as exc:  # noqa: BLE001 — 探测失败不应拖垮整个报告
            from .runtime_probe import RuntimeReport
            runtime_report = RuntimeReport(
                openssl_available=False, cert_dir="",
                fatal=f"运行时探测异常: {type(exc).__name__}: {exc}")

    static_findings = _filter_severity(static_findings, args.min_severity)
    env_findings = _filter_severity(env_findings, args.min_severity)

    if args.format == "json":
        from .runtime_probe import RuntimeReport
        runtime_report = runtime_report or RuntimeReport(False, "", fatal="未执行运行时探测")
        text = render_json(static_findings, env_findings, runtime_report)
    elif args.format == "markdown":
        from .runtime_probe import RuntimeReport
        runtime_report = runtime_report or RuntimeReport(False, "", fatal="未执行运行时探测")
        text = render_markdown(static_findings, env_findings, runtime_report)
    else:
        from .runtime_probe import RuntimeReport
        runtime_report = runtime_report or RuntimeReport(False, "", fatal="未执行运行时探测")
        color = (not args.no_color) and sys.stdout.isatty()
        text = render_text(static_findings, env_findings, runtime_report,
                           show_info=args.show_info, color=color)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)

    has_high = any(f.severity == C.SEVERITY_HIGH for f in static_findings + env_findings)
    if runtime_report and not runtime_report.fatal:
        has_high = has_high or any(s.bypassed for s in runtime_report.scenarios)
    return 1 if has_high else 0


if __name__ == "__main__":
    raise SystemExit(main())
