"""样本 E：混淆/边界用例，检验置信度分级与抗误报。"""
import requests
import ssl


# 1) 名字里带 verify 但与 TLS 无关 —— 不应报
def unrelated_verify():
    data = {"verify_identity": False, "verify_signature": 0}
    return data


# 2) 业务自定义函数的 verify 参数 —— 低置信度 MEDIUM/LOW，不能是 HIGH
def internal_rpc_call(endpoint, verify=False):
    return endpoint, verify


internal_rpc_call("/rpc/settle", verify=False)


# 3) 条件表达式，静态无法确定 —— 不应武断报 HIGH（走通用兜底或不报）
import os
should_verify = os.environ.get("TLS_VERIFY", "1") != "0"
requests.get(url, verify=should_verify)


# 4) CERT_NONE 出现在注释/字符串里 —— 不应报
NOTE = "设置成 ssl.CERT_NONE 就会关掉校验，别这么写"
# ssl._create_unverified_context()  <- 注释里的也不能报


# 5) 同名但非 ssl 模块的枚举 —— 不应报
class MyMode:
    CERT_NONE = 0
    CERT_REQUIRED = 2


def use_my_mode():
    return MyMode.CERT_NONE


# 6) 嵌套作用域里的假值传播
def outer():
    disabled = False

    def inner():
        requests.get(url, verify=disabled)        # 应能沿作用域栈追到 False
    inner()


# 7) 三元/比较表达式 —— 无法确定时保持沉默，不瞎报
requests.get(url, verify=(1 == 1))
