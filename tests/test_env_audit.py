"""环境配置审计单元测试。"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tls_audit.env_audit import _judge, audit_process_env, audit_env_file


class TestJudge(unittest.TestCase):
    def test_empty_curl_ca_bundle_is_high(self):
        f = _judge("CURL_CA_BUNDLE", "", "process-env", 0)
        self.assertEqual(f.rule_id, "ENV01")
        self.assertEqual(f.severity, "high")

    def test_empty_requests_ca_bundle_is_medium(self):
        f = _judge("REQUESTS_CA_BUNDLE", "", "process-env", 0)
        self.assertEqual(f.rule_id, "ENV02")
        self.assertEqual(f.severity, "medium")

    def test_pythonhttpsverify_zero(self):
        for v in ("0", "false", "False"):
            f = _judge("PYTHONHTTPSVERIFY", v, "process-env", 0)
            self.assertEqual(f.rule_id, "ENV03")
            self.assertEqual(f.severity, "high")

    def test_pythonhttpsverify_one_is_fine(self):
        self.assertIsNone(_judge("PYTHONHTTPSVERIFY", "1", "process-env", 0))

    def test_nonexistent_path(self):
        f = _judge("SSL_CERT_FILE", "/no/such/bundle.pem", ".env", 3)
        self.assertEqual(f.rule_id, "ENV04")
        self.assertEqual(f.severity, "medium")

    def test_existing_ca_path_is_fine(self):
        # 用一个真实存在的临时文件
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            path = fh.name
        try:
            self.assertIsNone(_judge("SSL_CERT_FILE", path, ".env", 1))
        finally:
            os.unlink(path)

    def test_unknown_var_ignored(self):
        self.assertIsNone(_judge("SOME_UNRELATED_VAR", "", ".env", 1))

    def test_variable_reference_skips_existence_check(self):
        # 含 $ 的路径无法判定存在性，不应报 ENV04，也不是空，返回 None
        self.assertIsNone(_judge("SSL_CERT_FILE", "$SOME_DIR/ca.pem", ".env", 1))


class TestProcessEnv(unittest.TestCase):
    def test_process_env_detects_empty(self):
        env = {"CURL_CA_BUNDLE": "", "PATH": "/usr/bin"}
        findings = audit_process_env(env)
        self.assertTrue(any(f.var == "CURL_CA_BUNDLE" and f.severity == "high"
                            for f in findings))

    def test_process_env_clean(self):
        findings = audit_process_env({"PATH": "/usr/bin", "HOME": "/root"})
        self.assertEqual(findings, [])


class TestEnvFile(unittest.TestCase):
    def test_parse_env_file_variants(self):
        content = (
            'CURL_CA_BUNDLE=\n'
            'REQUESTS_CA_BUNDLE=""\n'
            "export HTTPLIB2_CA_CERTS=''\n"
            '# REQUESTS_CA_BUNDLE=/commented.pem\n'
            'UNRELATED=ok\n'
        )
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write(content)
            path = fh.name
        try:
            findings = audit_env_file(path)
            vars_found = {f.var: f for f in findings}
            self.assertIn("CURL_CA_BUNDLE", vars_found)
            self.assertIn("REQUESTS_CA_BUNDLE", vars_found)
            self.assertIn("HTTPLIB2_CA_CERTS", vars_found)
            # 注释行不应被解析
            self.assertNotIn("/commented.pem",
                             " ".join(f.raw for f in findings))
            # 无关变量不出现
            self.assertNotIn("UNRELATED", vars_found)
        finally:
            os.unlink(path)

    def test_missing_file(self):
        findings = audit_env_file("/no/such/.env")
        self.assertEqual(findings[0].rule_id, "ENV90")


if __name__ == "__main__":
    unittest.main(verbosity=2)
