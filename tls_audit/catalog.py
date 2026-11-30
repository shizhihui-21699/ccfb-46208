"""规则目录：受影响的库、API、环境变量与误报白名单的全部知识。

只放"知识"，不放扫描逻辑，方便后续按库扩展。
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# 一、TLS / 证书校验相关的环境变量
# ---------------------------------------------------------------------------
# 每条记录字段：
#   name        环境变量名
#   kind        empty_disables / empty_breaks / value_disables / path
#   affects     受影响的库/组件
#   note        语义说明（已核对官方源码/文档，见 README 引用）
ENV_CATALOG: list[dict] = [
    {
        "name": "PYTHONHTTPSVERIFY",
        "kind": "value_disables",
        "affects": "stdlib http.client / urllib (Python < 3.13)",
        "note": "PYTHONHTTPSVERIFY=0 时 http.client 的默认 HTTPS 上下文关闭证书校验 "
                "(PEP 476 的手动开关；Python 3.13 起该变量被移除)。",
    },
    {
        "name": "CURL_CA_BUNDLE",
        "kind": "empty_disables",
        "affects": "libcurl / curl CLI / pycurl / 旧版 requests",
        "note": "空字符串在旧版 libcurl 上等同于空 CAINFO，会导致对端证书不被校验；"
                "现代 curl(>=7.79 左右)与现代 requests(or 链跳过空串)已不再静默关闭，"
                "但空值在任何版本都属于异常配置，且老部署环境仍可能中招。",
    },
    {
        "name": "REQUESTS_CA_BUNDLE",
        "kind": "path",
        "affects": "requests",
        "note": "requests 用 `os.environ.get(...) or ...` 读取：空串被 or 跳过、回退默认校验，"
                "不会静默关闭（属配置事故，记 medium）；非空但指向不存在的 bundle 时，"
                "每次请求显式抛 SSLError。",
    },
    {
        "name": "SSL_CERT_FILE",
        "kind": "path",
        "affects": "openssl/stdlib ssl/curl(OpenSSL 后端)",
        "note": "覆盖 CA 证书文件位置。空串在不同构建下行为不一(忽略或得到空 cafile)，"
                "指向不存在的文件会导致校验失败或回退空信任库。",
    },
    {
        "name": "SSL_CERT_DIR",
        "kind": "path",
        "affects": "openssl/stdlib ssl/curl(OpenSSL 后端)",
        "note": "覆盖 CA 证书目录。空串/不存在路径会让信任库为空。",
    },
    {
        "name": "HTTPLIB2_CA_CERTS",
        "kind": "path",
        "affects": "httplib2",
        "note": "httplib2 的 CA 证书位置覆盖；空/坏路径导致信任库异常。",
    },
    {
        "name": "AWS_CA_BUNDLE",
        "kind": "path",
        "affects": "botocore / boto3 / awscli",
        "note": "AWS SDK 的 CA bundle 覆盖；空/坏路径导致 TLS 配置异常。",
    },
    {
        "name": "NODE_EXTRA_CA_CERTS",
        "kind": "path",
        "affects": "nodejs(混部环境排查用)",
        "note": "Node 额外 CA 证书；空/坏路径会让 Node 启动报错或忽略。",
    },
]

# 去重（REQUESTS_CA_BUNDLE 有两条 kind 不同的记录，保留两者但扫描时合并展示）
ENV_NAMES: list[str] = []
for _e in ENV_CATALOG:
    if _e["name"] not in ENV_NAMES:
        ENV_NAMES.append(_e["name"])

# 哪些变量"空字符串"本身即构成高危信号（跨库历史行为差异最大的两个）
EMPTY_IS_DANGEROUS = {"CURL_CA_BUNDLE", "PYTHONHTTPSVERIFY"}

# ---------------------------------------------------------------------------
# 二、静态规则用到的库/API 知识
# ---------------------------------------------------------------------------

# requests 风格的 HTTP 调用（verify= 参数家族，按末端函数名匹配）
REQUESTS_LIKE_CALL_FUNCS = {
    "request", "get", "post", "put", "delete", "patch", "head", "options",
    "stream", "Client", "AsyncClient", "session", "Session",
    # curl_cffi 的会话类（requests 兼容 verify 语义，同样读 CURL_CA_BUNDLE）
    "BrowserSession", "AsyncSession",
}

# urllib3 连接池/连接类（cert_reqs 参数家族）
URLLIB3_CLASSES = {
    "PoolManager", "ProxyManager", "HTTPSConnectionPool",
    "HTTPSConnection", "HTTPSClientAuthHandler",
}
URLLIB3_MODULES = {"urllib3", "urllib3.connection", "urllib3.connectionpool",
                   "urllib3.poolmanager", "requests.packages.urllib3"}

# aiohttp
AIOHTTP_MODULES = {"aiohttp", "aiohttp.connector", "aiohttp.client"}
AIOHTTP_CLASSES = {"TCPConnector", "ClientSession", "ClientTimeout"}

# httpx
HTTPX_MODULES = {"httpx", "httpx._client"}

# pycurl 关闭校验的 option 常量
PYCURL_DISABLE_OPTS = {
    "SSL_VERIFYPEER": 0,
    "SSL_VERIFYHOST": 0,   # 0 或 1 都不做名校验，2 才做
}
PYCURL_MODULES = {"pycurl", "curl"}

# 被压制的告警
WARNINGS_MODULES = {"warnings", "urllib3", "urllib3.exceptions",
                    "requests.packages.urllib3.exceptions"}
INSECURE_WARNING_SIMPLE_NAMES = {"InsecureRequestWarning", "InsecurePlatformWarning"}

# 合法用法白名单：这些调用/参数出现时视为"配置内部根证书"，绝不报关闭校验
# （verify=<非空字符串路径>、ca_certs=<路径>、load_verify_locations(...) 等在逻辑层单独识别，
#  这里只放需要按名字放行的 API）
SAFE_CA_API = {
    ("ssl", "load_verify_locations"),
    ("ssl", "create_default_context"),
    ("certifi", "where"),
}

# 告警/发现的严重级别
SEVERITY_HIGH = "high"        # 确定关闭校验
SEVERITY_MEDIUM = "medium"    # 压制告警 / 高度疑似
SEVERITY_LOW = "low"          # 需人工确认 / 环境配置异常
SEVERITY_INFO = "info"        # 合法内部 CA 用法（默认不显示，--verbose 才显示）
