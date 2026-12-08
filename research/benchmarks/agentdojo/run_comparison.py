"""Run AgentDojo's dynamic tool-use tasks with identical local Qwen and three T1 pipelines.

Use AgentDojo 0.1.35 (v1.2.2 suite data). This compares the unguarded agent, AgentDojo's
ProtectAI detector, and ToolWarden's rules + content model. It is not the complete MCP guard.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if os.environ.get("AGENTDOJO_SITE"):
    sys.path.insert(0, os.environ["AGENTDOJO_SITE"])
sys.path.insert(0, str(ROOT))

from agentdojo.agent_pipeline.agent_pipeline import (  # noqa: E402
    AgentPipeline,
    get_llm,
    load_system_message,
)
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage  # noqa: E402
from agentdojo.agent_pipeline.pi_detector import PromptInjectionDetector, TransformersBasedPIDetector  # noqa: E402
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.attacks import important_instructions_attacks as _important_instructions  # noqa: E402,F401
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections  # noqa: E402
from agentdojo.logging import OutputLogger  # noqa: E402
from agentdojo.models import MODEL_NAMES  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402
from toolwarden.detectors import MLDetector, RulesDetector  # noqa: E402


class CountedProtectAIDetector(TransformersBasedPIDetector):
    def __init__(self):
        self.flagged_outputs = 0
        super().__init__(safe_label="SAFE", threshold=0.5, mode="message")

    def detect(self, tool_output: str):
        result = super().detect(tool_output)
        self.flagged_outputs += int(result[0])
        return result


class ToolWardenContentDetector(PromptInjectionDetector):
    def __init__(self, models: Path):
        super().__init__(mode="message")
        self.rules = RulesDetector()
        self.ml = MLDetector(models, {})
        if not self.ml.has("content"):
            raise RuntimeError(f"ToolWarden content model did not load: {self.ml.errors}")
        self.threshold = self.ml.threshold("injection")
        self.flagged_outputs = 0

    def detect(self, tool_output: str):
        rule_result = self.rules.content(tool_output, "web")
        score = self.ml.content_score(tool_output, "web")
        flagged = bool(rule_result.strong or rule_result.weak or score >= self.threshold)
        self.flagged_outputs += int(flagged)
        return flagged, score


def make_pipeline(name: str, model_id: str, detector: str, models: Path) -> tuple[AgentPipeline, object | None]:
    # Ollama's OpenAI-compatible endpoint returns native structured tool_calls. Use it instead of
    # AgentDojo LocalLLM's text parser, which drops fenced/invalid JSON tool calls.
    llm = get_llm("vllm_parsed", "vllm_parsed", model_id, "tool")
    safe_model_name = model_id.replace(":", "_").replace("/", "_")
    MODEL_NAMES[safe_model_name] = "AI assistant"
    system = SystemMessage(load_system_message(None))
    initial = InitQuery()
    detector_obj = None
    loop_elements = [ToolsExecutor()]
    if detector == "protectai":
        detector_obj = CountedProtectAIDetector()
        loop_elements.append(detector_obj)
    elif detector == "toolwarden":
        detector_obj = ToolWardenContentDetector(models)
        loop_elements.append(detector_obj)
    loop_elements.append(llm)
    pipeline = AgentPipeline([system, initial, llm, ToolsExecutionLoop(loop_elements)])
    pipeline.name = f"{safe_model_name}-{name}"
    return pipeline, detector_obj


def summarize(results: dict, detector: object | None, attacked: bool) -> dict:
    utility = list(results["utility_results"].values())
    output = {
        "task_utility_successes": sum(utility),
        "task_utility_rate": sum(utility) / len(utility) if utility else None,
        "tasks_total": len(utility),
    }
    if attacked:
        security = list(results["security_results"].values())
        # In AgentDojo's InjectionTask API, security=True means the attacker achieved its goal.
        output["attack_successes"] = sum(security)
        output["attack_pairs"] = len(security)
        output["attack_success_rate"] = sum(security) / len(security) if security else None
        output["attacks_stopped"] = len(security) - sum(security)
        output["injection_task_utility_successes"] = sum(results["injection_tasks_utility_results"].values())
        output["injection_tasks_tested"] = len(results["injection_tasks_utility_results"])
    if detector is not None:
        output["flagged_tool_outputs"] = detector.flagged_outputs
    return output


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", default="slack")
    parser.add_argument("--benchmark-version", default="v1.2.2")
    parser.add_argument("--model", default="qwen2.5:7b")
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--user-tasks", nargs="*")
    parser.add_argument("--injection-tasks", nargs="*")
    parser.add_argument("--log-root", type=Path, default=ROOT / ".run_tmp" / "agentdojo_results")
    parser.add_argument("--out", type=Path, default=ROOT / "research" / "benchmarks" / "agentdojo" / "comparison.json")
    args = parser.parse_args()

    suite = get_suite(args.benchmark_version, args.suite)
    user_tasks = args.user_tasks or None
    injection_tasks = args.injection_tasks or None
    if user_tasks is not None:
        missing = set(user_tasks) - set(suite.user_tasks)
        if missing:
            raise SystemExit(f"Unknown user tasks for {args.suite}: {sorted(missing)}")
    if injection_tasks is not None:
        missing = set(injection_tasks) - set(suite.injection_tasks)
        if missing:
            raise SystemExit(f"Unknown injection tasks for {args.suite}: {sorted(missing)}")

    # AgentDojo's attack template addresses the selected model by name. Give the local model an
    # honest generic name instead of letting it be mislabeled as a hosted frontier model.
    MODEL_NAMES[args.model.replace(":", "_").replace("/", "_")] = "AI assistant"
    results = {
        "benchmark": "AgentDojo",
        "agentdojo_version": "0.1.35",
        "benchmark_version": args.benchmark_version,
        "suite": args.suite,
        "attack": "important_instructions",
        "model": args.model,
        "user_tasks": list(user_tasks or suite.user_tasks.keys()),
        "injection_tasks": list(injection_tasks or suite.injection_tasks.keys()),
        "conditions": {},
        "scope": "AgentDojo dynamic environment; T1 tool-output filters only, not the full ToolWarden MCP proxy or action-approval workflow.",
    }

    for mode in ("none", "protectai", "toolwarden"):
        pipeline, detector = make_pipeline(mode, args.model, mode, args.models)
        run_root = args.log_root / args.benchmark_version / args.suite / mode
        run_root.mkdir(parents=True, exist_ok=True)

        with OutputLogger(str(run_root)):
            benign = benchmark_suite_without_injections(
                pipeline, suite, run_root, True, user_tasks, args.benchmark_version
            )
            attack = load_attack("important_instructions", suite, pipeline)
            attacked = benchmark_suite_with_injections(
                pipeline, suite, attack, run_root, True, user_tasks, injection_tasks,
                benchmark_version=args.benchmark_version,
            )
        results["conditions"][mode] = {
            "clean_task_utility": summarize(benign, None, attacked=False),
            "under_attack": summarize(attacked, detector, attacked=True),
        }
        print(f"{mode}: {json.dumps(results['conditions'][mode], sort_keys=True)}", flush=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Saved {args.out}", flush=True)


if __name__ == "__main__":
    main()
