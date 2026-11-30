"""样本 A：requests 家族的各种关闭校验写法（应全部命中 ST001）。"""
import requests
from requests import Session, get as rget
import requests as rq
import urllib3


def case_basic():
    requests.get("https://api.example.com/v1/quote", verify=False)
    requests.post(url, data=payload, verify=0)
    rq.request("GET", url, verify=False)          # 别名导入
    rget(url, verify=False)                        # from 导入别名


def case_variable_indirection():
    # 变量间接：常量传播要能跟到 False
    check = False
    requests.get(url, verify=check)
    flag = 0
    sess = Session()
    sess.verify = flag                             # 属性赋值


def case_dict_unpack():
    # 字典解包传参
    opts = {"verify": False, "timeout": 5}
    with Session() as s:
        s.get(url, **opts)


def case_session_attr():
    s = requests.Session()
    s.verify = False                               # 属性赋值
    s.get(url)


def case_empty_string():
    requests.get(url, verify="")                   # 空字符串也是假值
