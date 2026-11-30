"""样本 B：ssl / urllib3 上下文变体（应命中 ST002/ST003/ST010）。"""
import ssl
import ssl as ssl_mod
import urllib3
from urllib3 import PoolManager
from urllib3.connection import HTTPSConnection
import urllib3.connectionpool as pool
from ssl import CERT_NONE, create_default_context


def case_unverified_factory():
    ctx = ssl._create_unverified_context()         # ST010
    ctx2 = ssl_mod._create_unverified_context()    # 别名 ST010
    return ctx, ctx2


def case_manual_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False                     # ST003
    ctx.verify_mode = ssl.CERT_NONE               # ST002
    return ctx


def case_constructor_kwargs():
    urllib3.PoolManager(cert_reqs="CERT_NONE", ca_certs=None)   # 字符串 CERT_NONE 也认
    PoolManager(cert_reqs=CERT_NONE)                            # from 导入的枚举
    HTTPSConnection(host, cert_reqs=ssl.CERT_NONE)
    pool.HTTPSConnectionPool(host, port, cert_reqs=CERT_NONE)


def case_indirect_enum():
    mode = CERT_NONE
    urllib3.PoolManager(cert_reqs=mode)            # 变量回溯
