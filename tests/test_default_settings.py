"""Launch-default reading: tools, evidence checks and scoring, with a scripted model."""

import json
import unittest

from bot import name_scan
from bot.default_settings import DefaultSetting, RepoFiles, check_report, price, reprice_settings
from bot.repo_validator import Finding, ValidationReport, apply_default_settings, format_validation_embed

CONFIG = 'Self {\n    render: "performance".into(),\n    mip_drop: 1,\n}\nc("performance", 0.5),\n'


def files() -> RepoFiles:
    repo = RepoFiles()
    repo.add_text("src/config.rs", CONFIG)
    repo.add_text("README.md", "Play it.\n")
    return repo


def entry(kind, value, *quotes, written="x"):
    return {"kind": kind, "name": kind, "written": written, "value": value, "why": "",
            "evidence": [{"file": "src/config.rs", "quote": q} for q in quotes]}


class ScriptedModel:
    enabled = True

    def __init__(self, *calls, second=()):
        self.scripts, self.outputs, self.prompts = [calls, second], [], []

    async def investigate(self, system, user, tools, execute, finish_tool, max_rounds, max_seconds):
        self.prompts.append(user)
        for name, args in self.scripts[len(self.prompts) - 1]:
            output, finished = await execute(name, args)
            self.outputs.append(output)
            if finished:
                return


class CheckTests(unittest.TestCase):
    def test_evidence_must_exist(self) -> None:
        good, problems = check_report({"settings": [
            entry("render_scale", 0.5, 'render: "performance".into(),', 'c("performance",  0.5)', written="performance"),
            entry("mip_skip", 3, "mip_drop: 3,")]}, files())
        self.assertEqual([(s.kind, s.points, s.shown, s.location) for s in good],
                         [("render_scale", 20, "performance = 0.50", "src/config.rs:2")])
        self.assertEqual(len(problems), 1)
        self.assertEqual(good[0].value, 0.5)

    def test_reprice_settings_updates_points_without_llm(self) -> None:
        s = DefaultSetting(
            kind="dynamic_mip_thinning",
            name="band_drop",
            shown="2",
            effect="stale",
            points=99,
            location="src/cardmem.rs:342",
            value=2.0,
        )
        repriced, changed = reprice_settings([s])
        self.assertTrue(changed)
        self.assertEqual(repriced[0].points, 20)
        self.assertIn("2 mip level", repriced[0].effect)
        # Second pass is a no-op.
        _, changed_again = reprice_settings(repriced)
        self.assertFalse(changed_again)

    def test_unknown_size_costs_nothing(self) -> None:
        good, _ = check_report({"settings": [entry("texture_scale", None, "mip_drop: 1")]}, files())
        self.assertEqual((good[0].points, good[0].judged), (0, False))

    def test_prices(self) -> None:
        for kind, value, points in (
            ("render_scale", 0.67, 0), ("render_scale", 0.58, 10), ("render_scale", 0.5, 20),
            ("mip_skip", 1, 20), ("mip_bias", 1, 20), ("mip_bias", -1, 0), ("mip_bias", 0.05, 0), ("mip_skip", 5, 40),
            ("texture_scale", 0.5, 20), ("ray_tracing", 0, 15), ("frame_generation", 1, 25),
            ("dynamic_mip_thinning", 0, 0), ("dynamic_mip_thinning", 2, 20), ("dynamic_mip_thinning", 4, 25),
            ("console_profile", 1, 0), ("console_profile", 0, 10),
            ("secondary_mip_bias", 1, 0), ("secondary_mip_bias", 0.5, 5), ("secondary_mip_bias", 0, 15),
            ("anisotropy_override", 16, 0), ("anisotropy_override", 0, 0), ("anisotropy_override", -1, 10),
            ("mip_streaming_throttle", 0, 0), ("mip_streaming_throttle", 1, 5),
            ("rt_completeness", 1, 0), ("rt_completeness", 0, 10),
            ("shader_replacements", 0, 0), ("shader_replacements", 1, 5),
        ):
            self.assertEqual(price(kind, float(value))[0], points, (kind, value))


class ReadTests(unittest.IsolatedAsyncioTestCase):
    async def run_model(self, model, findings=(), **kwargs):
        report = ValidationReport("o/r", "main", "MIT", 1, 1, source_files=1, findings=list(findings))
        scan = name_scan.NameScan(files=files())
        await apply_default_settings(report, scan, model, **kwargs)
        return report

    async def test_previous_report_seeds_investigation_with_changed_files(self) -> None:
        good = {"settings": [entry("mip_skip", 1, "mip_drop: 1", written="1")]}
        model = ScriptedModel(("report", good), second=[("report", good)])
        previous = ValidationReport("o/r", "main", "MIT", 1, 1, source_files=1)
        previous.default_settings = [DefaultSetting(
            kind="mip_skip",
            name="mip_drop",
            shown="1",
            effect="drops 1 texture level(s)",
            points=20,
            location="src/config.rs:3",
            why="lower texture detail",
            quotes=["src/config.rs:3: mip_drop: 1,"],
        )]
        await self.run_model(
            model,
            previous_report=previous,
            previous_head="a" * 40,
            changed_paths=["src/config.rs"],
        )
        prompt = model.prompts[0]
        self.assertIn("Previous audit at prior commit aaaaaaaaaaaa", prompt)
        self.assertIn("mip_drop = 1 at src/config.rs:3", prompt)
        self.assertIn("Source files changed since that commit: src/config.rs", prompt)
        self.assertIn("Prior conclusions are only a seed", prompt)

    async def test_tools_correction_and_score(self) -> None:
        bad = {"settings": [entry("mip_skip", 1, "mip_drop: 9")]}
        good = {"settings": [entry("render_scale", 0.5, 'render: "performance"', 'c("performance", 0.5)'),
                             entry("mip_skip", 1, "mip_drop: 1", written="1")]}
        model = ScriptedModel(("list_files", {"pattern": "readme"}), ("search", {"pattern": "mip_(drop|bias)"}),
                              ("read_file", {"path": "src/config.rs", "start": 3, "count": 1}), ("search", {"pattern": "("}),
                              ("report", bad), ("report", good), second=[("report", good)])
        old = Finding("parity", "FAIL", "src/preset.rs:1", "Hardcoded: `render_scale = 0.5`")
        report = await self.run_model(model, [old])
        self.assertEqual(model.outputs[0].strip(), "README.md")
        self.assertIn("src/config.rs:3:", model.outputs[1])
        self.assertIn("3:     mip_drop: 1,", model.outputs[2])
        self.assertIn("Bad pattern", model.outputs[3])
        self.assertIn("Not accepted", model.outputs[4])
        self.assertIn("mip_skip = 1", model.prompts[1])
        self.assertIn("Only verify the settings listed above", model.prompts[1])
        self.assertIn('Cited: src/config.rs:2: render: "performance" | src/config.rs:5: c("performance", 0.5)', model.prompts[1])
        self.assertEqual(report.fidelity_score, 60)  # the older line rule is replaced, not added
        text = json.dumps(format_validation_embed(report), ensure_ascii=False)
        self.assertIn("Launch Quality Settings", text)
        self.assertIn("Texture levels: `1`", text)
        self.assertIn("Default settings on a 16 GB card", text)  # the score says what it covers

    async def test_batch_tools_read_and_search_many(self) -> None:
        model = ScriptedModel(
            ("search_many", {"queries": [{"pattern": "mip_drop"}, {"pattern": "render", "path_contains": "src"}]}),
            ("read_many", {"files": [{"path": "src/config.rs", "start": 3, "count": 1}, {"path": "README.md"}]}),
            ("report", {"settings": []}),
        )
        await self.run_model(model)
        self.assertIn("## query 1", model.outputs[0])
        self.assertIn("src/config.rs:3:     mip_drop: 1,", model.outputs[0])
        self.assertIn("## query 2", model.outputs[0])
        self.assertIn('src/config.rs:2:     render: "performance".into(),', model.outputs[0])
        self.assertIn("src/config.rs has 5 lines.", model.outputs[1])
        self.assertIn("3:     mip_drop: 1,", model.outputs[1])
        self.assertIn("README.md has 1 lines.", model.outputs[1])

    async def test_withdrawn_penalty_is_not_scored(self) -> None:
        first, second = entry("mip_skip", 1, "mip_drop: 1"), entry("mip_skip", 0, "mip_drop: 1")
        report = await self.run_model(ScriptedModel(("report", {"settings": [first]}), second=[("report", {"settings": [second]})]))
        self.assertEqual((report.fidelity_score, report.default_settings[0].judged), (100, True))
        # A penalty that could not be re-checked costs nothing and says so.
        report = await self.run_model(ScriptedModel(("report", {"settings": [first]})))
        self.assertFalse(report.default_settings[0].judged)
        self.assertIn("could not be confirmed", report.fidelity_unverified)  # shown as N/A, never as 100

    async def test_no_reading_is_not_a_clean_score(self) -> None:
        for model, reason in ((None, "could not be read"), (ScriptedModel(), "could not be read"),
                              (ScriptedModel(("report", {"settings": []})), "No launch quality settings")):
            value = format_validation_embed(await self.run_model(model))["fields"][0]["value"]
            self.assertIn("N/A", value)
            self.assertIn(reason, value)


class InvestigateTests(unittest.IsolatedAsyncioTestCase):
    async def test_parallel_calls_effort_and_usage(self) -> None:
        import httpx
        from bot.deepseek import DeepSeekClient
        requests = []

        def handler(request):
            payload = json.loads(request.content)
            requests.append(payload)
            if len(requests) == 1:
                calls = [
                    {"id": "a", "type": "function", "function": {"name": "search_many", "arguments": '{"queries": []}'}},
                    {"id": "b", "type": "function", "function": {"name": "read_many", "arguments": '{"files": []}'}},
                ]
                usage = {"prompt_tokens": 100, "completion_tokens": 20, "prompt_tokens_details": {"cached_tokens": 50},
                         "completion_tokens_details": {"reasoning_tokens": 10}}
            else:
                calls = [{"id": "c", "type": "function", "function": {"name": "report", "arguments": "{}"}}]
                usage = {"prompt_tokens": 30, "completion_tokens": 5, "prompt_tokens_details": {"cached_tokens": 10},
                         "completion_tokens_details": {"reasoning_tokens": 2}}
            return httpx.Response(200, json={
                "choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "tool_calls": calls}}],
                "usage": usage,
            })

        client = DeepSeekClient("k", "https://api.commandcode.ai/provider/v1", "deepseek/deepseek-v4.1-flash")
        client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        seen = []

        async def execute(name, args):
            seen.append(name)
            return f"ok:{name}", name == "report"

        tools = [{"type": "function", "function": {"name": name}} for name in ("search_many", "read_many", "report")]
        with self.assertLogs("axion.deepseek", level="INFO") as logs:
            await client.investigate("s", "u", tools, execute, "report", 10, 60)
        await client.close()
        self.assertEqual(seen, ["search_many", "read_many", "report"])
        self.assertEqual(requests[0]["reasoning_effort"], "high")
        self.assertTrue(requests[0]["parallel_tool_calls"])
        tool_msgs = [m for m in requests[1]["messages"] if m.get("role") == "tool"]
        self.assertEqual([m["tool_call_id"] for m in tool_msgs], ["a", "b"])
        self.assertTrue(any("input=130 cached=60 output=25 reasoning=12" in line for line in logs.output), logs.output)

    async def test_a_timeout_does_not_lose_the_conversation(self) -> None:
        import httpx
        from unittest import mock
        from bot.deepseek import DeepSeekClient
        calls = []

        def handler(request):
            calls.append(json.loads(request.content))
            if len(calls) == 1:
                raise httpx.ReadTimeout("slow")
            call = {"id": "1", "type": "function", "function": {"name": "report", "arguments": "{}"}}
            return httpx.Response(200, json={"choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "tool_calls": [call]}}]})

        client = DeepSeekClient("k", "https://ai.test/v1", "m")
        client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        done = []

        async def execute(name, args):
            done.append(name)
            return "ok", True
        with mock.patch("bot.deepseek.asyncio.sleep", new=mock.AsyncMock()):
            await client.investigate("s", "u", [{"type": "function", "function": {"name": "report"}}], execute, "report", 10, 60)
        await client.close()
        self.assertEqual((len(calls), done), (2, ["report"]))


if __name__ == "__main__":
    unittest.main()
