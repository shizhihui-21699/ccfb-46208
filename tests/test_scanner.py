"""静态扫描器单元测试：识别能力 + 别名/数据流 + 误报控制。

直接用源码字符串喂给扫描器，不依赖磁盘文件。
"""
import ast
import sys
import os
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tls_audit.scanner import StaticScanner


def scan_src(src: str):
    tree = ast.parse(src)
    sc = StaticScanner("<in-memory>", src)
    sc.visit(tree)
    return sc.findings


def rules(findings):
    return sorted(f.rule_id for f in findings)


def high_rules(findings):
    return sorted(f.rule_id for f in findings if f.severity == "high")


class TestRequestsFamily(unittest.TestCase):
    def test_basic_verify_false_variants(self):
        src = """
import requests
import requests as rq
from requests import get as rget
requests.get(u, verify=False)
requests.post(u, verify=0)
rq.request('GET', u, verify=False)
rget(u, verify=False)
requests.get(u, verify='')
"""
        got = high_rules(scan_src(src))
        self.assertEqual(got.count("ST001"), 5)

    def test_variable_indirection(self):
        src = """
import requests
flag = False
zero = 0
requests.get(u, verify=flag)
requests.get(u, verify=zero)
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST001", "ST001"])

    def test_dict_unpack(self):
        src = """
import requests
opts = {'verify': False}
requests.get(u, **opts)
"""
        findings = scan_src(src)
        self.assertEqual([f.rule_id for f in findings], ["ST001"])

    def test_session_attr_assignment(self):
        src = """
import requests
s = requests.Session()
s.verify = False
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST001"])

    def test_session_method_with_type_inference(self):
        src = """
import requests
s = requests.Session()
s.get(u, verify=False)
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST001"])

    def test_with_statement_type_inference(self):
        src = """
import requests
with requests.Session() as s:
    s.get(u, verify=False)
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST001"])


class TestSslUrllib3(unittest.TestCase):
    def test_unverified_context_alias(self):
        src = """
import ssl
import ssl as m
ssl._create_unverified_context()
m._create_unverified_context()
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST010", "ST010"])

    def test_manual_context_attrs(self):
        src = """
import ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST002", "ST003"])

    def test_urllib3_cert_none_forms(self):
        src = """
import ssl
import urllib3
from urllib3 import PoolManager
from ssl import CERT_NONE
urllib3.PoolManager(cert_reqs='CERT_NONE')
PoolManager(cert_reqs=CERT_NONE)
urllib3.HTTPSConnectionPool(h, p, cert_reqs=ssl.CERT_NONE)
"""
        self.assertEqual(high_rules(scan_src(src)),
                         ["ST002", "ST002", "ST002"])

    def test_cert_none_indirect_variable(self):
        src = """
import urllib3
from ssl import CERT_NONE
mode = CERT_NONE
urllib3.PoolManager(cert_reqs=mode)
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST002"])

    def test_non_ssl_cert_none_not_flagged(self):
        # 同名但非 ssl 模块的枚举，不能误报
        src = """
class MyMode:
    CERT_NONE = 0
MyMode.CERT_NONE
"""
        self.assertEqual(scan_src(src), [])

    def test_bare_ssl_enum_without_import_is_conservative(self):
        # 用了 ssl.CERT_NONE 但没 import ssl（真实会 NameError），不应误判为高危
        src = "urllib3.HTTPSConnectionPool(h, p, cert_reqs=ssl.CERT_NONE)"
        self.assertEqual(high_rules(scan_src(src)), [])


class TestOtherLibs(unittest.TestCase):
    def test_aiohttp(self):
        src = """
import aiohttp
aiohttp.TCPConnector(verify_ssl=False)
aiohttp.ClientSession(ssl=False)
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST004", "ST004"])

    def test_pycurl_setopt(self):
        src = """
import pycurl
c = pycurl.Curl()
c.setopt(pycurl.SSL_VERIFYPEER, 0)
c.setopt(pycurl.SSL_VERIFYHOST, 0)
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST005", "ST005"])

    def test_pycurl_type_inference(self):
        # 变量类型推断：c = pycurl.Curl() 后 c.setopt 仍识别
        src = """
import pycurl
c = pycurl.Curl()
c.setopt(pycurl.SSL_VERIFYPEER, 0)
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST005"])

    def test_subprocess_curl_insecure(self):
        src = """
import subprocess
subprocess.run(['curl', '-k', url])
subprocess.call(['curl', '--insecure', url])
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST030", "ST030"])

    def test_warning_suppression_forms(self):
        src = """
import warnings
import urllib3
from urllib3.exceptions import InsecureRequestWarning
urllib3.disable_warnings()
warnings.simplefilter('ignore', InsecureRequestWarning)
warnings.filterwarnings('ignore', message='Unverified HTTPS request')
"""
        got = [f.rule_id for f in scan_src(src)]
        self.assertEqual(got, ["ST020", "ST020", "ST020"])

    def test_global_simplefilter_is_low(self):
        src = """
import warnings
warnings.simplefilter('ignore')
"""
        findings = scan_src(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "ST021")
        self.assertEqual(findings[0].severity, "low")


class TestFalsePositiveControl(unittest.TestCase):
    """合法内部根证书用法绝不能产生 high/medium/low 发现。"""

    def test_legitimate_ca_paths(self):
        src = """
import ssl, certifi, requests, httpx, urllib3
CA = '/etc/ssl/internal/root-ca.pem'
requests.get(u, verify=CA)
requests.get(u, verify='/etc/ssl/certs/company.pem')
httpx.Client(verify='/opt/bundle.crt')
requests.get(u, verify=certifi.where())
urllib3.PoolManager(cert_reqs='CERT_REQUIRED', ca_certs=CA)
ctx = ssl.create_default_context()
ctx.load_verify_locations(cafile=CA)
s = requests.Session()
s.verify = CA
"""
        findings = scan_src(src)
        # 只允许 ST090 info 放行记录
        non_info = [f for f in findings if f.severity != "info"]
        self.assertEqual(non_info, [], f"合法 CA 用法被误报: {non_info}")
        self.assertTrue(all(f.rule_id == "ST090" for f in findings))

    def test_safe_ssl_context_no_attr_change(self):
        src = """
import ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
"""
        self.assertEqual(scan_src(src), [])

    def test_unrelated_verify_keys(self):
        src = """
data = {'verify_identity': False, 'verify_signature': 0}
"""
        self.assertEqual(scan_src(src), [])

    def test_strings_and_comments_ignored(self):
        src = """
NOTE = "ssl.CERT_NONE 会关掉校验"
# ssl._create_unverified_context()
"""
        self.assertEqual(scan_src(src), [])

    def test_unknown_func_verify_false_is_low_confidence(self):
        src = """
def rpc(endpoint, verify=False):
    return endpoint
rpc('/x', verify=False)
"""
        findings = scan_src(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].confidence, "low")
        self.assertEqual(findings[0].severity, "medium")

    def test_dynamic_expression_not_flagged_high(self):
        # 无法静态确定的条件表达式，不应武断报 high
        src = """
import os, requests
should = os.environ.get('TLS_VERIFY', '1') != '0'
requests.get(u, verify=should)
requests.get(u, verify=(1 == 1))
"""
        self.assertEqual(high_rules(scan_src(src)), [])

    def test_nested_scope_constant_propagation(self):
        src = """
import requests
def outer():
    disabled = False
    def inner():
        requests.get(u, verify=disabled)
    inner()
"""
        self.assertEqual(high_rules(scan_src(src)), ["ST001"])


class TestSyntaxErrorHandling(unittest.TestCase):
    def test_broken_file_returns_st099(self):
        from tls_audit.scanner import scan_file
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
            fh.write("def broken(:\n")
            path = fh.name
        try:
            findings = scan_file(path)
            self.assertEqual(findings[0].rule_id, "ST099")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
