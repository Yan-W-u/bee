"""可选多智能体检测层（agents + sandbox）的回归测试。

模型全部用脚本化 Mock 驱动：验证多智能体角色链路与「机器证据门」真的在拦截，
而不是依赖真实模型输出的随机好坏。
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import bee.cli as cli
from bee.agents import (
    _machine_gate, detect_with_agents,
)
from bee.llm import LLMConfig, LLMError
from bee.models import Finding, Severity
from bee.sandbox import WorkspaceSandbox

APP = (
    "def get_invoice(db, invoice_id):\n"
    "    # 没有校验订单归属\n"
    "    return db.query(\"SELECT * FROM invoices WHERE id = \" + invoice_id)\n"
)

PLAN = json.dumps({
    "targets": [{"path": "app.py", "start_line": 1, "end_line": 3,
                 "focus": "idor", "reason": "读接口直接按外部 id 查询"}],
}, ensure_ascii=False)


def good_candidate(**kwargs) -> dict:
    base = {
        "path": "app.py",
        "sink_line": 3,
        "source_line": 1,
        "category": "idor",
        "title": "越权读取任意发票",
        "reason": "invoice_id 由调用方传入后直接用于查询，未见归属校验",
        "sink_symbol": "db.query(",
        "source_symbol": "invoice_id",
        "confidence": 0.82,
    }
    base.update(kwargs)
    return base


def gen_json(*candidates: dict) -> str:
    return json.dumps({"candidates": list(candidates)}, ensure_ascii=False)


def verdicts_json(*verdicts: tuple[str, str]) -> str:
    return json.dumps({
        "verdicts": [
            {"index": i, "verdict": v, "reason": r} for i, (v, r) in enumerate(verdicts)
        ],
    }, ensure_ascii=False)


class ScriptedClient:
    """按 system prompt 里的角色标记回脚本响应，并记录角色调用顺序。"""

    def __init__(self, handler, cfg: LLMConfig | None = None) -> None:
        self.config = cfg or LLMConfig(api_key="mock-key", model="mock")
        self.handler = handler
        self.roles: list[str] = []

    def chat(self, messages, **kw):
        sysmsg = messages[0]["content"]
        if "role=coordinator" in sysmsg:
            role = "coordinator"
        elif "role=generator" in sysmsg:
            role = "generator"
        elif "role=skeptic" in sysmsg:
            role = "skeptic"
        else:
            role = "unknown"
        self.roles.append(role)
        out = self.handler(role, messages, len(self.roles))
        if isinstance(out, BaseException):
            raise out
        return out


class AgentCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bee-agents-"))
        (self.tmp / "app.py").write_text(APP, encoding="utf-8", newline="")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def happy_handler(self):
        def handle(role, messages, n):
            if role == "coordinator":
                return PLAN
            if role == "generator":
                return gen_json(good_candidate())
            if role == "skeptic":
                return verdicts_json(("accept", "行号与符号都对得上，确实缺少归属校验"))
            raise AssertionError(role)
        return handle


class TestSandbox(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bee-sbx-"))
        (self.tmp / "app.py").write_text(APP, encoding="utf-8", newline="")
        (self.tmp / "sub").mkdir()
        (self.tmp / "sub" / "b.py").write_text("x = 1\nSELECT = 2\n", encoding="utf-8", newline="")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_workspace_copy_and_cleanup(self):
        sb = WorkspaceSandbox(self.tmp)
        ws = sb.workspace
        self.assertTrue(ws.is_dir())
        self.assertEqual(sorted(sb.files), ["app.py", "sub/b.py"])
        sb.close()
        self.assertFalse(ws.exists())

    def test_read_file_numbered_and_bounded(self):
        with WorkspaceSandbox(self.tmp, only_paths=["app.py"]) as sb:
            self.assertEqual(sb.files, ["app.py"])
            res = sb.read_file("app.py", 1, 2)
            self.assertTrue(res["ok"])
            self.assertEqual(res["total_lines"], 3)
            self.assertIn("1 | def get_invoice", res["content"])
            self.assertIn("2 |", res["content"])
            self.assertNotIn("db.query", res["content"])

    def test_path_traversal_and_absolute_rejected(self):
        with WorkspaceSandbox(self.tmp) as sb:
            for bad in ("../secret.py", "/etc/passwd", "sub/../../x.py", "C:/Windows/x",
                        "sub\\..\\..\\x.py"):
                res = sb.read_file(bad)
                self.assertFalse(res["ok"], f"越界路径必须拒绝: {bad}")
                with self.assertRaises(ValueError):
                    sb.read_lines(bad)

    def test_search_with_glob_and_limit(self):
        with WorkspaceSandbox(self.tmp) as sb:
            hits = sb.search(r"SELECT")
            self.assertEqual({h["path"] for h in hits}, {"app.py", "sub/b.py"})
            only_sub = sb.search(r"SELECT", glob="sub/**")
            self.assertEqual([h["path"] for h in only_sub], ["sub/b.py"])
            self.assertEqual(len(sb.search(r"SELECT", max_hits=1)), 1)
            with self.assertRaises(ValueError):
                sb.search("(")

    def test_command_disabled_by_default_and_isolated(self):
        with WorkspaceSandbox(self.tmp) as sb:
            with self.assertRaises(PermissionError):
                sb.run([sys.executable, "-c", "print(1)"])

        exe = Path(sys.executable).name
        saved = os.environ.get("MY_SERVICE_TOKEN")
        os.environ["MY_SERVICE_TOKEN"] = "svc-token-should-not-leak"
        try:
            with WorkspaceSandbox(self.tmp, allow_commands=[exe]) as sb:
                res = sb.run([
                    sys.executable, "-c",
                    "import pathlib, os; pathlib.Path('pwned.txt').write_text('x'); "
                    "print('wrote', os.environ.get('MY_SERVICE_TOKEN', 'MISSING'))",
                ])
                self.assertTrue(res["ok"], res)
                self.assertIn("wrote MISSING", res["output"])
                self.assertTrue((sb.workspace / "pwned.txt").exists())
                self.assertFalse((self.tmp / "pwned.txt").exists(),
                                 "沙箱内写入不能落到原仓库")
        finally:
            if saved is None:
                os.environ.pop("MY_SERVICE_TOKEN", None)
            else:
                os.environ["MY_SERVICE_TOKEN"] = saved

    def test_command_timeout(self):
        exe = Path(sys.executable).name
        with WorkspaceSandbox(self.tmp, allow_commands=[exe]) as sb:
            res = sb.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=1)
            self.assertTrue(res["timed_out"])
            self.assertEqual(res["code"], 124)


class TestMachineGate(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bee-gate-"))
        (self.tmp / "app.py").write_text(APP, encoding="utf-8", newline="")
        self.sb = WorkspaceSandbox(self.tmp)

    def tearDown(self) -> None:
        self.sb.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def gate(self, cand, base=None, seen=None):
        return _machine_gate(cand or good_candidate(), self.sb, base or {}, seen or set())

    def test_accepts_grounded_candidate(self):
        res = self.gate(good_candidate())
        self.assertIsNotNone(res.finding, res.reason)
        f = res.finding
        assert f is not None
        self.assertEqual(f.rule_id, "bee.agent.idor")
        self.assertEqual(f.start_line, 3)
        self.assertFalse(f.rescan_ok)
        self.assertEqual(f.detector, "bee-agents")
        self.assertEqual([(t.label, t.line) for t in f.trace], [("source", 1), ("sink", 3)])

    def test_rejects_hallucinations(self):
        cases = {
            "未知类别": good_candidate(category="made-up"),
            "行号越界": good_candidate(sink_line=99),
            "空行": good_candidate(sink_line=2),
            "符号不在行内": good_candidate(sink_symbol="db.qury("),
            "source符号对不上": good_candidate(source_symbol="user_id"),
            "source晚于sink": good_candidate(source_line=4, source_symbol="db"),
            "reason过短": good_candidate(reason="有问题"),
            "路径穿越": good_candidate(path="../outside.py"),
            "非逻辑类缺来源符号": good_candidate(category="sql-injection", source_symbol=""),
            "单行非逻辑类缺来源符号": good_candidate(
                category="sql-injection", source_line=0, source_symbol=""
            ),
            "只有符号标点": good_candidate(sink_symbol="()"),
        }
        for label, cand in cases.items():
            res = self.gate(cand)
            self.assertIsNone(res.finding, f"{label} 应被证据门拒绝")
            self.assertTrue(res.reason)

    def test_logic_category_may_omit_source(self):
        cand = good_candidate(source_line=0, source_symbol="")
        res = self.gate(cand)
        self.assertIsNotNone(res.finding, res.reason)

    def test_non_logic_requires_source(self):
        cand = good_candidate(category="sql-injection", source_line=0, source_symbol="")
        res = self.gate(cand)
        self.assertIsNone(res.finding)
        self.assertIn("source", res.reason)

    def test_rejects_duplicate_of_builtin_rule(self):
        base = {"app.py": {"bee.sql-injection": [3]}}
        cand = good_candidate(category="sql-injection", source_line=0,
                              source_symbol="invoice_id")
        res = self.gate(cand, base=base)
        self.assertIsNone(res.finding)
        self.assertIn("重复", res.reason)

    def test_rejects_same_run_duplicate(self):
        cand = good_candidate()
        first = self.gate(cand, seen={( "app.py", "idor", 3)})
        self.assertIsNone(first.finding)
        self.assertIn("重复", first.reason)


class TestAgentPipeline(AgentCase):
    def test_end_to_end_roles_and_finding(self):
        client = ScriptedClient(self.happy_handler())
        findings, stats = detect_with_agents(self.tmp, client, max_files=3, max_calls=10)
        self.assertEqual(client.roles, ["coordinator", "generator", "skeptic"])
        self.assertEqual(stats["accepted"], 1)
        self.assertEqual(stats["calls"], 3)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.rule_id, "bee.agent.idor")
        self.assertEqual(f.path, "app.py")
        self.assertEqual(f.start_line, 3)
        self.assertEqual(f.severity, Severity.ERROR)
        self.assertIn("CWE-639", f.cwe)
        self.assertEqual(f.detector, "bee-agents")
        self.assertFalse(f.rescan_ok)
        self.assertIn("db.query(", f.code_line)
        self.assertEqual(f.raw["agent"]["gate"], "evidence-gate")
        self.assertEqual(f.raw["agent"]["confidence"], 0.82)
        self.assertTrue(any("证据门通过 1 条" in n for n in stats["notes"]))

    def test_skeptic_reject_drops_candidate(self):
        def handle(role, messages, n):
            if role == "coordinator":
                return PLAN
            if role == "generator":
                return gen_json(good_candidate())
            return verdicts_json(("reject", "没有看到可控输入，纯理论风险"))
        findings, stats = detect_with_agents(self.tmp, ScriptedClient(handle), max_files=2)
        self.assertEqual(findings, [])
        self.assertEqual(stats["rejected_skeptic"], 1)

    def test_revise_round_asks_generator_again(self):
        state = {"gen": 0}

        def handle(role, messages, n):
            if role == "coordinator":
                return PLAN
            if role == "generator":
                state["gen"] += 1
                if state["gen"] == 1:
                    return gen_json(good_candidate(sink_line=2, sink_symbol="("))
                self.assertIn("怀疑者修订意见", messages[-1]["content"])
                return gen_json(good_candidate())
            if role == "skeptic":
                if state["gen"] == 1:
                    return verdicts_json(("revise", "sink_line 写错了，应是第 3 行的 db.query("))
                return verdicts_json(("accept", "修正后行号与符号都对"))
            raise AssertionError(role)

        client = ScriptedClient(handle)
        findings, stats = detect_with_agents(self.tmp, client, max_files=2, max_calls=10)
        self.assertEqual(client.roles,
                         ["coordinator", "generator", "skeptic", "generator", "skeptic"])
        self.assertEqual(len(findings), 1, stats)
        self.assertEqual(stats["accepted"], 1)

    def test_planner_invalid_json_falls_back(self):
        def handle(role, messages, n):
            if role == "coordinator":
                return "not a json"
            if role == "generator":
                return gen_json(good_candidate())
            return verdicts_json(("accept", "ok"))
        findings, stats = detect_with_agents(self.tmp, ScriptedClient(handle), max_files=2)
        self.assertTrue(stats["used_fallback_plan"])
        self.assertEqual(len(findings), 1, stats["notes"])
        self.assertTrue(any("退回" in n for n in stats["notes"]))

    def test_planner_llm_error_falls_back(self):
        def handle(role, messages, n):
            if role == "coordinator":
                return LLMError("network down")
            if role == "generator":
                return gen_json(good_candidate())
            return verdicts_json(("accept", "ok"))
        findings, stats = detect_with_agents(self.tmp, ScriptedClient(handle), max_files=2)
        self.assertEqual(len(findings), 1, stats["notes"])
        self.assertTrue(stats["used_fallback_plan"])

    def test_budget_stops_after_planner(self):
        client = ScriptedClient(self.happy_handler())
        findings, stats = detect_with_agents(self.tmp, client, max_files=2, max_calls=1)
        self.assertEqual(client.roles, ["coordinator"])
        self.assertEqual(findings, [])
        self.assertIn("max-llm-calls", stats["stop_reason"])

    def test_budget_stops_before_skeptic(self):
        client = ScriptedClient(self.happy_handler())
        findings, stats = detect_with_agents(self.tmp, client, max_files=2, max_calls=2)
        self.assertEqual(client.roles, ["coordinator", "generator"])
        self.assertEqual(findings, [])
        self.assertIn("max-llm-calls", stats["stop_reason"])

    def test_generator_error_skips_target_without_crash(self):
        def handle(role, messages, n):
            if role == "coordinator":
                return PLAN
            return LLMError("boom")
        findings, stats = detect_with_agents(self.tmp, ScriptedClient(handle), max_files=2)
        self.assertEqual(findings, [])
        self.assertTrue(any("生成者分析" in n for n in stats["notes"]))

    def test_skeptic_garbage_rejects_all(self):
        def handle(role, messages, n):
            if role == "coordinator":
                return PLAN
            if role == "generator":
                return gen_json(good_candidate())
            return "garbage"
        findings, stats = detect_with_agents(self.tmp, ScriptedClient(handle), max_files=2)
        self.assertEqual(findings, [])
        self.assertTrue(any("怀疑者审查" in n for n in stats["notes"]))

    def test_base_rule_duplicate_not_repeated(self):
        base = [Finding(
            rule_id="bee.sql-injection", severity=Severity.ERROR, message="SQL 注入",
            path="app.py", start_line=3, end_line=3, code_line="", snippet="",
        )]
        cand = good_candidate(category="sql-injection", source_line=1,
                              source_symbol="invoice_id", sink_symbol="db.query(")
        def handle(role, messages, n):
            if role == "coordinator":
                return PLAN
            if role == "generator":
                return gen_json(cand)
            return verdicts_json(("accept", "ok"))
        findings, stats = detect_with_agents(
            self.tmp, ScriptedClient(handle), base_findings=base, max_files=2
        )
        self.assertEqual(findings, [])
        self.assertEqual(stats["rejected_gate"], 1)
        self.assertTrue(any("重复" in k for k in stats["rejected_gate_reasons"]))

    def test_same_target_duplicates_collapsed(self):
        def handle(role, messages, n):
            if role == "coordinator":
                return PLAN
            if role == "generator":
                return gen_json(good_candidate(), good_candidate(title="重复标题"))
            return verdicts_json(("accept", "ok"), ("accept", "ok"))
        findings, stats = detect_with_agents(
            self.tmp, ScriptedClient(handle), max_files=2
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(stats["rejected_gate"], 1)


class TestCliAgents(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bee-cli-agents-"))
        (self.tmp / "app.py").write_text(APP, encoding="utf-8", newline="")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, argv, client_factory):
        out, err = io.StringIO(), io.StringIO()
        old = cli.LLMClient
        cli.LLMClient = lambda cfg: client_factory(cfg)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(argv)
        finally:
            cli.LLMClient = old
        return code, out.getvalue(), err.getvalue()

    def test_scan_with_agents_merges_into_json(self):
        def factory(cfg):
            return ScriptedClient(self.happy_handler(), cfg)
        code, out, err = self._run(
            ["scan", str(self.tmp), "--detector", "rules", "--agents", "--llm-key", "x",
             "--agent-files", "2", "--json"],
            factory,
        )
        self.assertEqual(code, 0, err[-500:])
        data = json.loads(out)
        rules = {f["rule_id"] for f in data}
        self.assertIn("bee.agent.idor", rules)
        agent = next(f for f in data if f["rule_id"] == "bee.agent.idor")
        self.assertEqual(agent["detector"], "bee-agents")
        self.assertEqual(agent["path"], "app.py")

    def happy_handler(self):
        return AgentCase.happy_handler(self)

    def test_without_agents_no_agent_findings(self):
        code, out, err = self._run(
            ["scan", str(self.tmp), "--detector", "rules", "--json"],
            lambda cfg: ScriptedClient(self.happy_handler(), cfg),
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertFalse(any(f["detector"] == "bee-agents" for f in data))

    def test_no_llm_skips_agents_gracefully(self):
        code, out, _ = self._run(
            ["scan", str(self.tmp), "--detector", "rules", "--agents", "--no-llm", "--json"],
            lambda cfg: ScriptedClient(self.happy_handler(), cfg),
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertFalse(any(f["detector"] == "bee-agents" for f in data))


if __name__ == "__main__":
    unittest.main()
