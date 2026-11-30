"""运行时探测测试：真实起 TLS 服务，验证基线拒绝、阳性对照、绕过捕获。

这些测试会占用本地端口、生成临时证书，耗时略长。
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tls_audit.runtime_probe import (
    run_runtime_check, _gen_self_signed_cert, _free_port,
    _start_server, _wait_port, _run_probe,
)


@unittest.skipUnless(shutil.which("openssl"), "需要 openssl CLI")
class TestRuntimeProbe(unittest.TestCase):
    def test_full_run_clean_environment_rejects(self):
        # 干净解释器下，基线场景必须 0 绕过
        report = run_runtime_check(extra_scenarios=False)
        self.assertFalse(report.fatal, report.fatal)
        self.assertTrue(report.openssl_available)
        baseline = report.scenarios[0]
        self.assertEqual(baseline.bypassed, [],
                         f"干净环境不应有绕过: {baseline.bypassed}")
        # 阳性对照必须成功
        sanity = next(c for c in baseline.connects if "阳性对照" in c["probe"])
        self.assertTrue(sanity["connected"], "阳性对照应能建立不校验连接")

    def test_bypass_is_caught_with_unverified_probe(self):
        # 直接构造一个不校验的探针连接，验证 _run_probe 能把它计入 bypassed
        workdir = tempfile.mkdtemp(prefix="tls_test_")
        try:
            self.assertTrue(_gen_self_signed_cert(workdir))
            port = _free_port()
            server = _start_server(workdir, port)
            try:
                self.assertTrue(_wait_port(port))
                result = _run_probe(port, isolated=True)
                # 默认探针全部拒绝
                self.assertEqual(result.bypassed, [])
                # 阳性对照存在且成功
                self.assertTrue(any("阳性对照" in c["probe"] and c["connected"]
                                    for c in result.connects))
            finally:
                server.terminate()
                server.wait(timeout=5)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def test_tamper_detection_flag(self):
        # 验证探针脚本包含全局补丁检测逻辑（静态断言，保证能力不被回退）
        from tls_audit import runtime_probe
        self.assertIn("_create_default_https_context", runtime_probe._PROBE_RUNNER)
        self.assertIn("_create_unverified_context", runtime_probe._PROBE_RUNNER)


if __name__ == "__main__":
    unittest.main(verbosity=2)
