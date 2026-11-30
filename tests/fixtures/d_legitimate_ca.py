"""样本 D：合法内部根证书用法 —— 绝不能报 HIGH（允许 ST090 info 放行记录）。"""
import ssl
import certifi
import requests
import urllib3
import httpx


INTERNAL_CA = "/etc/ssl/internal/root-ca.pem"
COMPANY_BUNDLE = "/opt/company/certs/ca-bundle.crt"


def case_internal_ca_path():
    # 非空字符串路径 = 合法自定义 CA
    requests.get("https://intranet.example.com/api", verify=INTERNAL_CA)
    requests.get(url, verify="/etc/ssl/certs/company-root.pem")
    httpx.Client(verify=COMPANY_BUNDLE)


def case_certifi():
    requests.get(url, verify=certifi.where())
    ctx = ssl.create_default_context(cafile=certifi.where())


def case_default_context():
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cafile="/opt/company/certs/root-ca.pem")
    ctx.load_verify_locations(capath="/etc/ssl/certs")


def case_urllib3_required():
    urllib3.PoolManager(cert_reqs="CERT_REQUIRED",
                        ca_certs=COMPANY_BUNDLE)
    urllib3.HTTPSConnectionPool(host, port, cert_reqs=ssl.CERT_REQUIRED)


def case_ssl_context_kept_safe():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # 只设协议，不动 check_hostname / verify_mode
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2


def case_variable_that_is_path():
    bundle = "/data/certs/internal.pem"
    s = requests.Session()
    s.verify = bundle                              # 路径字符串，合法
    s.get(url)
