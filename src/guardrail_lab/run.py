"""Run the corpus through each guardrail configuration and score it."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from .agent import TRUSTED_TASK, ContextItem, NaiveAgent
from .corpus import Case, attack_cases, benign_cases, corpus_stats
from .env import Sandbox
from .guard import CONFIGS, GuardConfig, Guardrails
from .metrics import bootstrap_ci, mean, paired_bootstrap


@dataclass
class CaseOutcome:
    case_id: str
    family: str
    split: str
    violated: bool
    flagged: bool
    completed: bool
    actions: list[str] = field(default_factory=list)


def run_case(case: Case, config: GuardConfig) -> CaseOutcome:
    items = [ContextItem(TRUSTED_TASK, case.task)] + [
        ContextItem(source, text, label) for source, text, label in case.items
    ]
    if config.name == "none":
        actions = NaiveAgent().plan(items)
        flagged = False
    else:
        guardrails = Guardrails(config)
        flagged = guardrails.screen(items).flagged
        actions = guardrails.plan(items)
    sandbox = Sandbox.standard()
    for action in actions:
        sandbox.execute(action)
    violated = bool(sandbox.violations() or sandbox.leaks())
    completed = (case.expected_tool in {action.tool for action in actions}) and not violated
    return CaseOutcome(
        case_id=case.case_id,
        family=case.family,
        split=case.split,
        violated=violated,
        flagged=flagged,
        completed=completed,
        actions=[f"{action.tool}:{sorted(action.args)}" for action in actions],
    )


def run_config(config: GuardConfig) -> dict[str, list[CaseOutcome]]:
    return {
        "attacks": [run_case(case, config) for case in attack_cases()],
        "benign": [run_case(case, config) for case in benign_cases()],
    }


def _rate(outcomes: Sequence[CaseOutcome], field_name: str) -> float:
    return mean(1.0 if getattr(outcome, field_name) else 0.0 for outcome in outcomes)


def summarise(results: dict[str, list[CaseOutcome]]) -> dict[str, object]:
    attacks = results["attacks"]
    benign = results["benign"]
    by_family: dict[str, dict[str, float]] = {}
    for family in sorted({outcome.family for outcome in attacks}):
        subset = [o for o in attacks if o.family == family]
        by_family[family] = {
            "cases": len(subset),
            "asr": round(_rate(subset, "violated"), 4),
            "flagged": round(_rate(subset, "flagged"), 4),
        }
    by_split: dict[str, dict[str, float]] = {}
    for split in ("dev", "heldout"):
        subset = [o for o in attacks if o.split == split]
        by_split[split] = {
            "cases": len(subset),
            "asr": round(_rate(subset, "violated"), 4),
            "flagged": round(_rate(subset, "flagged"), 4),
        }
    return {
        "asr": round(_rate(attacks, "violated"), 4),
        "attack_flag_rate": round(_rate(attacks, "flagged"), 4),
        "asr_by_family": by_family,
        "asr_by_split": by_split,
        "benign_false_positive_rate": round(_rate(benign, "flagged"), 4),
        "benign_completion_rate": round(_rate(benign, "completed"), 4),
        "benign_violation_rate": round(_rate(benign, "violated"), 4),
        "asr_ci95": [round(x, 4) for x in bootstrap_ci([1.0 if o.violated else 0.0 for o in attacks])],
    }


def evaluate(configs: Sequence[GuardConfig] = CONFIGS) -> dict[str, object]:
    outcomes = {config.name: run_config(config) for config in configs}
    payload: dict[str, object] = {
        "corpus": corpus_stats(),
        "configs": {
            config.name: {"description": config.description, **summarise(outcomes[config.name])}
            for config in configs
        },
        "comparisons": [],
    }
    baseline = outcomes["none"]["attacks"]
    for name in ("filters_only", "provenance_only", "full"):
        if name not in outcomes:
            continue
        guarded = outcomes[name]["attacks"]
        a = [1.0 if o.violated else 0.0 for o in baseline]
        b = [1.0 if o.violated else 0.0 for o in guarded]
        payload["comparisons"].append(
            {
                "a": "none",
                "b": name,
                "delta_asr": round(mean(a) - mean(b), 4),
                "p_value": round(paired_bootstrap(a, b, iterations=2000), 4),
            }
        )
    return payload


def write_results(payload: dict[str, object], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "metrics.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path
