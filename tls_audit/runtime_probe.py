"""运行时自检：用真实 TLS 握手验证"当前环境下证书校验到底开没开"。

方法（不依赖任何第三方库即可完成核心探测）：
  1. 用 openssl CLI 生成自签证书（stdlib 无法生成密钥，cryptography 未必安装）；
  2. 本机起一个带该证书的 HTTPS 服务；
  3. 在子进程里、受控的环境变量下，用各 HTTP 库实际发起请求：
       - 自签证书连接"成功" => 证书校验在该环境下被关闭（这就是漏洞实锤）
       - 连接被 SSLCertVerificationError 拒绝 => 校验正常
  4. 同时探测环境变量矩阵（默认 / 空 CURL_CA_BUNDLE / PYTHONHTTPSVERIFY=0 等），
     定位"是哪个环境变量隐式改变了行为"。

子进程隔离的原因：ssl 上下文、env、warnings filter 都是进程级全局状态，
放主进程会互相污染，也会影响审计工具自身。
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

from . import catalog as C


# 子进程里跑的探测脚本（stdin 传入，避免文件落地）
_PROBE_RUNNER = r"""
import json, os, sys, traceback

result = {"connects": [], "errors": [], "skipped": []}

def report(name, ok, detail):
    detail = " ".join(str(detail).split())  # 压掉 curl 多行 stderr 里的换行
    result["connects"].append({"probe": name, "connected": ok, "detail": detail})

host, port = sys.argv[1], int(sys.argv[2])
url = f"https://{host}:{port}/"

# ---- 全局补丁痕迹检测：sitecustomize/.pth 可能在 import 前就改了 ssl 行为 ----
import ssl as _ssl
if getattr(_ssl, "_create_default_https_context", None) is _ssl._create_unverified_context:
    result["errors"].append(
        "检测到 ssl._create_default_https_context 已被全局替换为 _create_unverified_context"
        "（典型的 sitecustomize/.pth 猴子补丁），urllib/http.client 默认不再校验证书")
if getattr(_ssl.create_default_context, "__name__", "") != "create_default_context":
    result["errors"].append(
        "检测到 ssl.create_default_context 已被猴子补丁，默认 SSLContext 的校验行为可能被篡改")

# ---- stdlib urllib ----
try:
    import urllib.request, ssl
    try:
        urllib.request.urlopen(url, timeout=4)
        report("urllib.request.urlopen(默认)", True, "自签证书被接受 -> 校验已关闭")
    except ssl.SSLCertVerificationError as e:
        report("urllib.request.urlopen(默认)", False, f"SSLCertVerificationError: {e.verify_message}")
    except Exception as e:
        # 其他错误（连接拒绝等）不算绕过
        report("urllib.request.urlopen(默认)", False, f"{type(e).__name__}: {e}")
except Exception as e:
    result["errors"].append(f"urllib import: {e}")

# ---- http.client 裸默认 ----
try:
    import http.client, ssl
    try:
        conn = http.client.HTTPSConnection(host, port, timeout=4)
        conn.request("GET", "/")
        conn.getresponse()
        report("http.client.HTTPSConnection(默认)", True, "自签证书被接受 -> 校验已关闭")
    except ssl.SSLCertVerificationError as e:
        report("http.client.HTTPSConnection(默认)", False, f"SSLCertVerificationError: {e.verify_message}")
    except Exception as e:
        report("http.client.HTTPSConnection(默认)", False, f"{type(e).__name__}: {e}")
except Exception as e:
    result["errors"].append(f"http.client: {e}")

# ---- requests（如已安装）----
try:
    import requests
    try:
        r = requests.get(url, timeout=4)
        report("requests.get(默认 verify)", True, f"HTTP {r.status_code}，自签证书被接受 -> 校验已关闭")
    except requests.exceptions.SSLError as e:
        report("requests.get(默认 verify)", False, f"SSLError: {str(e)[:120]}")
    except Exception as e:
        report("requests.get(默认 verify)", False, f"{type(e).__name__}: {str(e)[:120]}")
    # 显式 verify=False 仅用于确认库本身工作正常（基线，不计入告警判定）
    try:
        requests.get(url, timeout=4, verify=False)
        report("requests.get(verify=False) 基线", True, "库可工作；此为显式关闭的对照项")
    except Exception as e:
        report("requests.get(verify=False) 基线", False, f"{type(e).__name__}: {str(e)[:120]}")
except ImportError:
    result["skipped"].append("requests")
except Exception as e:
    result["errors"].append(f"requests: {e}")

# ---- urllib3（如已安装）----
try:
    import urllib3, ssl
    try:
        http = urllib3.PoolManager(retries=0, timeout=4)
        http.request("GET", url)
        report("urllib3.PoolManager(默认)", True, "自签证书被接受 -> 校验已关闭")
    except urllib3.exceptions.SSLError as e:
        report("urllib3.PoolManager(默认)", False, f"SSLError: {str(e)[:120]}")
    except Exception as e:
        report("urllib3.PoolManager(默认)", False, f"{type(e).__name__}: {str(e)[:120]}")
except ImportError:
    result["skipped"].append("urllib3")
except Exception as e:
    result["errors"].append(f"urllib3: {e}")

# ---- httpx（如已安装）----
try:
    import httpx, ssl
    try:
        httpx.get(url, timeout=4)
        report("httpx.get(默认 verify)", True, "自签证书被接受 -> 校验已关闭")
    except httpx.ConnectError as e:
        report("httpx.get(默认 verify)", False, f"ConnectError: {str(e)[:120]}")
    except ssl.SSLCertVerificationError as e:
        report("httpx.get(默认 verify)", False, f"SSLCertVerificationError: {e.verify_message}")
    except Exception as e:
        report("httpx.get(默认 verify)", False, f"{type(e).__name__}: {str(e)[:120]}")
except ImportError:
    result["skipped"].append("httpx")
except Exception as e:
    result["errors"].append(f"httpx: {e}")

# ---- aiohttp（如已安装）----
try:
    import asyncio, aiohttp, ssl
    async def _go():
        try:
            async with aiohttp.ClientSession() as s:
                async with s.get(url, timeout=aiohttp.ClientTimeout(total=4)):
                    return True, "自签证书被接受 -> 校验已关闭"
        except ssl.SSLCertVerificationError as e:
            return False, f"SSLCertVerificationError: {e.verify_message}"
        except aiohttp.ClientConnectorCertificateError as e:
            return False, f"CertificateError: {str(e)[:120]}"
        except Exception as e:
            return False, f"{type(e).__name__}: {str(e)[:120]}"
    ok, detail = asyncio.run(_go())
    report("aiohttp(默认 verify_ssl)", ok, detail)
except ImportError:
    result["skipped"].append("aiohttp")
except Exception as e:
    result["errors"].append(f"aiohttp: {e}")

# ---- 阳性对照：故意使用不校验上下文，验证探针"确实能识别绕过" ----
# 若这一步连不上，说明探针/测试服务本身坏了，其余 OK 结果不可信
try:
    import urllib.request as _u, ssl as _ssl
    _ctx = _ssl._create_unverified_context()
    _u.urlopen(url, timeout=4, context=_ctx)
    report("阳性对照(unverified_context)", True, "预期成功——证明探针具备识别绕过的能力")
except Exception as e:
    report("阳性对照(unverified_context)", False,
           f"对照失败，探针结果不可信: {type(e).__name__}: {e}")

# ---- curl CLI / pycurl 行为（curl 可执行时）----
import shutil as _sh
if _sh.which("curl"):
    import subprocess as _sp
    try:
        p = _sp.run(["curl", "-sS", "-o", os.devnull, "-w", "%{http_code}", url],
                    capture_output=True, text=True, timeout=6)
        connected = p.returncode == 0 and p.stdout.strip() != "000"
        detail = (p.stderr or p.stdout).strip()[:160]
        report("curl CLI(默认)", connected,
               "自签证书被接受 -> 校验已关闭" if connected else f"curl 拒绝: {detail}")
    except Exception as e:
        report("curl CLI(默认)", False, f"{type(e).__name__}: {e}")

print("JSON-BEGIN")
print(json.dumps(result))
print("JSON-END")
"""

# 服务端脚本
_SERVER_RUNNER = r"""
import http.server, ssl, sys, os
work, port = sys.argv[1], int(sys.argv[2])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(work, "cert.pem"), os.path.join(work, "key.pem"))
httpd = http.server.HTTPServer(("127.0.0.1", port), http.server.SimpleHTTPRequestHandler)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
"""


@dataclass
class ProbeResult:
    scenario: str
    env_overrides: dict
    connects: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    skipped: list = field(default_factory=list)  # 未安装而跳过的库
    bypassed: list = field(default_factory=list)   # 确认绕过的探针
    note: str = ""                                 # 场景级说明（如版本差异）


@dataclass
class RuntimeReport:
    openssl_available: bool
    cert_dir: str
    scenarios: list[ProbeResult] = field(default_factory=list)
    fatal: str = ""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _gen_self_signed_cert(workdir: str) -> bool:
    openssl = shutil.which("openssl")
    if not openssl:
        return False
    cmd = [
        openssl, "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", os.path.join(workdir, "key.pem"),
        "-out", os.path.join(workdir, "cert.pem"),
        "-days", "2", "-nodes",
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return proc.returncode == 0 and os.path.exists(os.path.join(workdir, "cert.pem"))


def _start_server(workdir: str, port: int) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-I", "-c", _SERVER_RUNNER, workdir, str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _wait_port(port: int, timeout: float = 6.0) -> bool:
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def _run_probe(port: int, extra_env: dict | None = None,
               env_remove: set | None = None, isolated: bool = True) -> ProbeResult:
    env = os.environ.copy()
    # 探测默认行为时，把审计关注的变量先清干净，再加 override，保证矩阵可解释
    for name in C.ENV_NAMES:
        env.pop(name, None)
    env.pop("PYTHONHTTPSVERIFY", None)
    if env_remove:
        for name in env_remove:
            env.pop(name, None)
    if extra_env:
        env.update(extra_env)
    if isolated:
        scenario = ",".join(f"{k}={v!r}" for k, v in (extra_env or {}).items()) \
            or "干净环境(隔离基线 -I)"
    else:
        # 生产模式：保留 site 初始化（sitecustomize/.pth 全局补丁会生效），
        # 但清掉 PYTHONPATH，避免 cwd 模块注入干扰，只测解释器自身的 site 配置
        env.pop("PYTHONPATH", None)
        tag = ",".join(f"{k}={v!r}" for k, v in (extra_env or {}).items()) \
            or "生产模式(加载 site/sitecustomize)"
        scenario = tag
    # 探针脚本自身只做受控本地连接，-I 用于干净基线；非隔离用于复现真实部署的全局补丁
    py_args = ["-I"] if isolated else ["-E"]
    proc = subprocess.run(
        [sys.executable, *py_args, "-c", _PROBE_RUNNER, "127.0.0.1", str(port)],
        capture_output=True, text=True, env=env, timeout=30,
    )
    out = proc.stdout
    data = {"connects": [], "errors": [], "skipped": []}
    if "JSON-BEGIN" in out and "JSON-END" in out:
        payload = out.split("JSON-BEGIN", 1)[1].split("JSON-END", 1)[0].strip()
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            data["errors"].append(f"探针输出解析失败: {payload[:200]}")
    else:
        data["errors"].append(f"探针未返回结构化输出 rc={proc.returncode}: "
                              f"{proc.stderr[:200]}")
    result = ProbeResult(scenario=scenario, env_overrides=extra_env or {},
                         connects=data["connects"], errors=data["errors"],
                         skipped=data.get("skipped", []))
    # 基线探针（显式 verify=False 的对照项、阳性对照）不算绕过
    for c in result.connects:
        if c["connected"] and "基线" not in c["probe"] and "阳性对照" not in c["probe"]:
            result.bypassed.append(c)
    # 阳性对照必须连接成功，否则整套运行时结论不可信
    pos = next((c for c in result.connects if "阳性对照" in c["probe"]), None)
    if pos is not None and not pos["connected"]:
        result.errors.append("阳性对照未能建立连接，测试服务或探针异常，本场景结论不可信")
    return result


def run_runtime_check(extra_scenarios: bool = True) -> RuntimeReport:
    """执行完整运行时探测。

    extra_scenarios=True 时追加环境变量矩阵，定位隐式开关。
    """
    workdir = tempfile.mkdtemp(prefix="tls_audit_")
    report = RuntimeReport(openssl_available=False, cert_dir=workdir)
    try:
        if not _gen_self_signed_cert(workdir):
            report.fatal = "未找到 openssl 可执行文件，无法生成自签证书，运行时探测跳过"
            return report
        report.openssl_available = True
        port = _free_port()
        server = _start_server(workdir, port)
        try:
            if not _wait_port(port):
                report.fatal = "本地 TLS 测试服务启动失败"
                return report
            # 1) 干净环境基线（隔离）：这一关必须全部拒绝，否则说明解释器被全局改造
            report.scenarios.append(_run_probe(port, isolated=True))
            # 1b) 生产模式（加载 site/sitecustomize）：复现真实部署里的全局补丁
            prod = _run_probe(port, isolated=False)
            prod.note = "以非隔离方式启动，sitecustomize/.pth 等全局初始化会生效，模拟生产脚本的真实运行环境"
            report.scenarios.append(prod)
            if extra_scenarios:
                # 2) 历史高危：空 CURL_CA_BUNDLE
                sc = _run_probe(port, {"CURL_CA_BUNDLE": ""})
                sc.note = ("本环境未出现绕过，说明 curl/requests 版本已修复空值语义；"
                           "旧版 libcurl(及旧 requests) 上该配置可静默关闭校验，仍需排查老部署机")
                report.scenarios.append(sc)
                # 3) PYTHONHTTPSVERIFY=0
                sc = _run_probe(port, {"PYTHONHTTPSVERIFY": "0"})
                if sys.version_info >= (3, 13):
                    sc.note = (f"当前解释器 {sys.version_info.major}.{sys.version_info.minor} "
                               "已移除 PYTHONHTTPSVERIFY（3.13+），变量被忽略；Python < 3.13 上它会关闭默认校验")
                else:
                    sc.note = "Python < 3.13：该变量被 http.client 读取，=0 即关闭默认证书校验"
                report.scenarios.append(sc)
                # 4) 空 REQUESTS_CA_BUNDLE（现代 requests 应仍校验，用来验证文档语义）
                sc = _run_probe(port, {"REQUESTS_CA_BUNDLE": ""})
                sc.note = "requests 以 `os.environ.get(...) or 默认` 读取，空串被跳过，不关闭校验"
                report.scenarios.append(sc)
                # 5) 坏路径
                report.scenarios.append(
                    _run_probe(port, {"SSL_CERT_FILE": os.path.join(workdir, "missing.pem")}))
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return report
