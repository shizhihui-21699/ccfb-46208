"""样本 F：curl_cffi / httpx 的 verify 变体（ST001）。"""
from curl_cffi import requests as cffi_requests
from curl_cffi.requests import Session as CffiSession
import curl_cffi
import httpx


def case_curl_cffi():
    cffi_requests.get("https://tls.example.com", verify=False)
    s = CffiSession(verify=False)
    s.get(url)
    curl_cffi.requests.post(url, verify=0)


def case_httpx_variants():
    httpx.Client(verify=False)
    httpx.AsyncClient(verify=False)
    with httpx.Client(verify=False) as client:
        client.get(url)
    disabled = False
    httpx.get(url, verify=disabled)
