"""样本 C：其他库与子进程变体（ST004/ST005/ST030/ST020/ST021）。"""
import asyncio
import subprocess
import warnings
import pycurl
import aiohttp
from urllib3.exceptions import InsecureRequestWarning
import urllib3


async def case_aiohttp():
    connector = aiohttp.TCPConnector(verify_ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        await session.get(url)
    async with aiohttp.ClientSession() as s:
        await s.get(url, ssl=False)


def case_pycurl():
    c = pycurl.Curl()
    c.setopt(pycurl.SSL_VERIFYPEER, 0)
    c.setopt(pycurl.SSL_VERIFYHOST, 0)
    c.setopt(pycurl.CAINFO, "")                    # 空 CAINFO


def case_curl_cli():
    subprocess.run(["curl", "-k", "https://h.example.com/x"])
    subprocess.run(["curl", "--insecure", url])
    subprocess.Popen("curl -s https://h.example.com", shell=True)  # 字符串形式不解析，保留人工


def case_warning_suppressed():
    urllib3.disable_warnings()
    warnings.simplefilter("ignore", InsecureRequestWarning)
    warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    requests.packages.urllib3.disable_warnings()


def case_global_warning():
    warnings.simplefilter("ignore")                # ST021 低置信度
