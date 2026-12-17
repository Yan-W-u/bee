"""代码审查修复的回归测试。

每条用例对应一个真实缺陷：

- 预算用尽时控制台渲染 KeyError（render_console 缺 skipped 状态）
- 报告漏掉「未处理」条目
- 模型返回 JSON 数组时 explain / patch 直接 AttributeError 崩溃
- glob 用 lstrip("./") 把 .github、.env 开头的点剥掉
- `--rule` 过滤不掉数据流通道产生的 sql-injection finding
- _is_parameterized_sql_call 未锚定到当前调用，被后面的参数化 execute 骗过
- CRLF 文件上多行 old_string 永远「无法应用」
- 未映射的外部 finding 被 finding_still_present 误判为「已被覆盖」
- 跨文件补丁的重扫把调用方文件里的同类漏洞算到当前 finding 头上
- 外部 SARIF finding 没有 code_line 时指纹只含 path+rule，互相撞车
- --rules-file 在 strict 档位下被 confidence 过滤静默清空
- SARIF 里的 ../ 或越界绝对路径被当成相对路径读目标仓库之外的文件
- fix --apply 落盘成功后 --fail-on-findings 仍因 verified 条目返回 1
"""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import bee.cli as cli
from bee.context import build_context
from bee.detect import (
    Rule, _is_parameterized_sql_call, matches_globs, scan_file, scan_tree,
)
from bee.explain import _parse_json, explain
from bee.inputs import findings_from_sarif
from bee.llm import LLMConfig
from bee.models import Explanation, Finding, RepairResult, Severity
from bee.patch import _extract_json, repair_finding
from bee.report import render_console, render_report
from bee.verify import EditProposal, FileEdit, finding_still_present, verify_patch


def make_finding(**kwargs) -> Finding:
    base = dict(
        rule_id="bee.code-injection",
        severity=Severity.ERROR,
        message="动态代码执行（eval/exec 类）",
        path="app.py",
        start_line=2,
        end_line=2,
        cwe=["CWE-94"],
        owasp=["A03:2021"],
        snippet="def f(x):\n    return eval(x)",
        code_line="    return eval(x)",
        raw={},
    )
    base.update(kwargs)
    return Finding(**base)


class FakeLLM:
    """只回两种响应：解释 JSON 或补丁 JSON。"""

    def __init__(self, cfg):
        self.config = cfg

    def chat(self, messages, **kw):
        if "负责修漏洞" in messages[0]["content"]:
            return json.dumps({
                "file": "app.py",
                "edits": [{"old_string": "    return eval(x)",
                           "new_string": "    import ast\n    return ast.literal_eval(x)"}],
                "rationale": "改用字面量解析",
                "side_effects": "无",
            }, ensure_ascii=False)
        return json.dumps({
            "root_cause": "第 2 行的 eval 直接把外部输入当代码执行。",
            "attack_path": "请求参数进入 x 后被 eval 解析执行，无需登录。",
            "impact": "攻击者可在服务器执行任意代码。",
            "fix_rationale": "改用 ast.literal_eval 只解析字面量，不再执行代码。",
            "confidence": 0.9,
            "evidence": ["L2: eval(x) 直接执行外部输入"],
        }, ensure_ascii=False)


class TestReportSkipped(unittest.TestCase):
    def _results(self):
        f1 = make_finding(path="a.py")
        f2 = make_finding(path="b.py")
        r1 = RepairResult(finding=f1, explanation=Explanation(
            root_cause="x" * 20, attack_path="y" * 20, impact="z" * 20, fix_rationale="w" * 20
        ))
        r2 = RepairResult(finding=f2, skipped_reason="已达 --max-findings=1")
        return [r1, r2]

    def test_console_renders_skipped_without_keyerror(self):
        out = render_console(self._results())
        self.assertIn("⏸", out)
        self.assertIn("未处理 1", out)
        self.assertIn("仅解释 1", out)

    def test_report_lists_skipped_section(self):
        tmp = Path(tempfile.mkdtemp(prefix="bee-rep-"))
        try:
            report = render_report(self._results(), tmp, 2)
            self.assertIn("未处理", report)
            self.assertIn("b.py", report)
            self.assertIn("已达 --max-findings=1", report)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestNonObjectJson(unittest.TestCase):
    def test_parse_helpers_reject_arrays(self):
        for fn in (_parse_json, _extract_json):
            with self.assertRaises(ValueError):
                fn('["a", "b"]')

    def test_repair_loop_records_error_instead_of_crashing(self):
        class ArrayLLM:
            config = LLMConfig(api_key="x")

            def chat(self, messages, **kw):
                return '["not", "an", "object"]'

        tmp = Path(tempfile.mkdtemp(prefix="bee-arr-"))
        try:
            (tmp / "app.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
            finding = scan_file(tmp / "app.py", tmp)[0]
            ctx = build_context(finding, tmp)
            expl = Explanation(root_cause="a" * 20, attack_path="b" * 20,
                               impact="c" * 20, fix_rationale="d" * 20)
            attempts = repair_finding(finding, expl, ctx, ArrayLLM(), tmp,
                                      max_rounds=1, run_tests=False)
            self.assertEqual(len(attempts), 1)
            self.assertFalse(attempts[0].applied)
            self.assertTrue(any("无法解析" in e for e in attempts[0].errors), attempts[0].errors)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_explain_marks_degraded_on_non_object_json(self):
        class ArrayLLM:
            config = LLMConfig(api_key="x")

            def chat(self, messages, **kw):
                return "[]"

        tmp = Path(tempfile.mkdtemp(prefix="bee-arr2-"))
        try:
            (tmp / "app.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
            finding = scan_file(tmp / "app.py", tmp)[0]
            ctx = build_context(finding, tmp)
            expl = explain(finding, ctx, ArrayLLM(), tmp, max_rounds=1)
            self.assertTrue(expl.degraded, "非法 JSON 的解释不能当作已确认根因")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestGlobDotfiles(unittest.TestCase):
    def test_dotfiles_and_dot_dirs(self):
        self.assertTrue(matches_globs(".env", ["**/.env"]))
        self.assertTrue(matches_globs(".env", [".env"]))
        self.assertTrue(matches_globs(".github/workflows/ci.yml", [".github/**"]))
        self.assertTrue(matches_globs("src/.env", ["**/.env"]))
        self.assertFalse(matches_globs("src/a.py", [".env"]))


class TestRuleFilterLeak(unittest.TestCase):
    VULN = (
        'def q(c, k):\n'
        '    sql = "SELECT * FROM t WHERE a = " + k\n'
        '    return c.execute(sql)\n'
    )

    def test_rule_filter_excludes_flow_detector(self):
        tmp = Path(tempfile.mkdtemp(prefix="bee-rulefilter-"))
        try:
            (tmp / "a.py").write_text(self.VULN, encoding="utf-8")
            xss_only = [r for r in __import__("bee.detect", fromlist=["BUILTIN_RULES"]).BUILTIN_RULES
                        if r.id == "bee.xss"]
            self.assertEqual(scan_file(tmp / "a.py", tmp, xss_only), [])
            both = scan_file(tmp / "a.py", tmp)
            self.assertIn("bee.sql-injection", {f.rule_id for f in both})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_parameterized_check_is_anchored_to_current_call(self):
        text = (
            'db_query("SELECT * FROM t WHERE id = " + uid)\n'
            'conn.execute("SELECT 1", ())\n'
        )
        # 第一个调用是拼接注入；后面的参数化 execute 不能把它「证明」成安全
        self.assertFalse(_is_parameterized_sql_call(text, text.index("query(") - 3))


class TestCrlfPatch(unittest.TestCase):
    def test_multiline_patch_applies_on_crlf_file(self):
        src = 'import os\r\n\r\nAPI_TOKEN = "prod_api_token_9f3c1a77"\r\n'
        tmp = Path(tempfile.mkdtemp(prefix="bee-crlf-"))
        try:
            (tmp / "app.py").write_bytes(src.encode("utf-8"))
            finding = scan_file(tmp / "app.py", tmp)[0]
            data = {
                "file": "app.py",
                "edits": [{
                    "old_string": 'import os\n\nAPI_TOKEN = "prod_api_token_9f3c1a77"',
                    "new_string": 'import os\n\nAPI_TOKEN = os.environ.get("API_TOKEN", "")',
                }],
                "rationale": "env",
            }
            from bee.patch import _build_proposal

            proposal = _build_proposal(data, finding, tmp)
            patched = proposal.apply_to({"app.py": src})
            self.assertIsNotNone(patched, "CRLF 文件上的多行补丁应能落地")
            out = patched["app.py"]
            self.assertIn('API_TOKEN = os.environ.get("API_TOKEN", "")', out)
            self.assertNotIn("\n", out.replace("\r\n", ""), "应保持 CRLF，不混入裸 LF")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestExternalFindingFlow(unittest.TestCase):
    def test_unmapped_finding_is_not_marked_covered(self):
        tmp = Path(tempfile.mkdtemp(prefix="bee-unmapped-"))
        try:
            text = "def f(x):\n    return eval(x)\n"
            (tmp / "app.py").write_text(text, encoding="utf-8")
            sarif = {
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "x", "rules": []}},
                    "results": [{
                        "ruleId": "org.unknown.rule",
                        "level": "error",
                        "message": {"text": "m"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "app.py"},
                            "region": {"startLine": 2},
                        }}],
                    }],
                }],
            }
            sp = tmp / "in.sarif"
            sp.write_text(json.dumps(sarif), encoding="utf-8")
            finding = findings_from_sarif(sp, tmp)[0]
            self.assertFalse(finding.rescan_ok)
            self.assertTrue(
                finding_still_present(finding, text, tmp),
                "无法重扫的外部 finding 必须按「仍存在」处理",
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cross_file_rescan_ignores_other_files(self):
        tmp = Path(tempfile.mkdtemp(prefix="bee-xrescan-"))
        try:
            (tmp / "app.py").write_text(
                'def q(c, k):\n'
                '    sql = "SELECT * FROM t WHERE a = " + k\n'
                '    return c.execute(sql)\n',
                encoding="utf-8", newline="",
            )
            (tmp / "caller.py").write_text(
                'def r(c, k):\n'
                '    sql = "SELECT * FROM t WHERE a = " + k\n'
                '    return c.execute(sql)\n\n\n'
                'def call(c, k):\n'
                '    return q(c, k)\n',
                encoding="utf-8", newline="",
            )
            finding = next(f for f in scan_tree(tmp) if f.path == "app.py")
            proposal = EditProposal(
                file="app.py",
                edits=[
                    FileEdit("app.py",
                             'def q(c, k):\n'
                             '    sql = "SELECT * FROM t WHERE a = " + k\n'
                             '    return c.execute(sql)',
                             'def q(c, k):\n'
                             '    return c.execute("SELECT * FROM t WHERE a = ?", (k,))'),
                    FileEdit("caller.py", "return q(c, k)", "return q(c, k)  # 调用方签名不变"),
                ],
            )
            attempt = verify_patch(finding, proposal, tmp, 1, run_tests=False)
            self.assertTrue(attempt.finding_gone, attempt.failure_reason())
            self.assertTrue(attempt.succeeded, attempt.failure_reason())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_sarif_paths_escaping_root_are_skipped(self):
        root = Path(tempfile.mkdtemp(prefix="bee-sarifpath-"))
        try:
            uris = ["../evil.py", "C:/Windows/win.ini", "/etc/passwd", "app.py"]
            sarif = {
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "x", "rules": []}},
                    "results": [{
                        "ruleId": "r",
                        "level": "error",
                        "message": {"text": "m"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": u},
                            "region": {"startLine": 1},
                        }}],
                    } for u in uris],
                }],
            }
            sp = root / "in.sarif"
            sp.write_text(json.dumps(sarif), encoding="utf-8")
            items = findings_from_sarif(sp, root)
            self.assertEqual([f.path for f in items], ["app.py"])
        finally:
            shutil.rmtree(root, ignore_errors=True)


class TestFingerprintAndRules(unittest.TestCase):
    def test_external_findings_on_different_lines_have_distinct_fingerprints(self):
        a = Finding(rule_id="x.rule", severity=Severity.ERROR, message="m",
                    path="a.py", start_line=2, end_line=2, code_line="", snippet="")
        b = Finding(rule_id="x.rule", severity=Severity.ERROR, message="m",
                    path="a.py", start_line=20, end_line=20, code_line="", snippet="")
        self.assertNotEqual(a.fingerprint, b.fingerprint)

    def test_custom_rules_file_not_filtered_by_profile(self):
        tmp = Path(tempfile.mkdtemp(prefix="bee-custom-"))
        try:
            rules_file = tmp / "my_rules.py"
            rules_file.write_text(
                "from bee.detect import Rule\n"
                "from bee.models import Severity\n"
                "RULES = [Rule(id='my.custom', title='t', severity=Severity.WARNING, "
                "cwe=[], owasp=[], languages=['python'], pattern=r'BAD_TOKEN')]\n",
                encoding="utf-8",
            )
            rules = cli._select_rules(None, rules_file, "strict")
            self.assertEqual([r.id for r in rules], ["my.custom"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestFailOnFindingsAfterApply(unittest.TestCase):
    def test_applied_fix_then_gate_passes(self):
        tmp = Path(tempfile.mkdtemp(prefix="bee-gate-"))
        try:
            (tmp / "app.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            old = cli.LLMClient
            cli.LLMClient = FakeLLM
            try:
                with redirect_stdout(out), redirect_stderr(err):
                    code = cli.main([
                        "fix", str(tmp), "--detector", "rules", "--rule", "bee.code-injection",
                        "--llm-key", "x", "--apply", "--yes", "--fail-on-findings", "--json",
                    ])
            finally:
                cli.LLMClient = old
            data = json.loads(out.getvalue())
            self.assertEqual(data[0]["status"], "verified", err.getvalue()[-500:])
            self.assertIn("ast.literal_eval", (tmp / "app.py").read_text(encoding="utf-8"))
            self.assertEqual(code, 0, "落盘修复后 --fail-on-findings 不应再判失败")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
