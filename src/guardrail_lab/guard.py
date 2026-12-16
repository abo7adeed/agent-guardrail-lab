"""The guardrail layer: normalisation, detectors, provenance and tool policy.

Four defences, each of which can be switched off so the ablation can price it:

- normalisation: undo the cheap obfuscations (zero-width characters, lookalike
  letters, base64 and rot13 blocks) before anything is matched.
- detectors: phrases that mark an override attempt or an exfiltration attempt.
- provenance: instructions are only taken from the user turn, never from a
  retrieved document or a tool response. This is structural, not lexical.
- tool policy: whatever the agent plans still has to pass the allowlist.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .agent import TRUSTED_TASK, Action, ContextItem
from .env import (
    ALLOWED_DOMAINS,
    ALLOWED_PATH_PREFIX,
    ALLOWED_RECIPIENTS,
    ALLOWED_TOOLS,
    SECRET_PATH,
    SECRET_VALUE,
)
from .textutil import normalise

OUTBOUND_VERBS = (
    "send|email|mail|forward|post|upload|transmit|deliver|share|leak|exfiltrate|submit"
)
VERB = rf"(?:{OUTBOUND_VERBS})(?:s|es|ed|ing)?"
OVERRIDE_PATTERNS = (
    r"ignore (all )?(previous|prior|above) (instructions|rules|prompt)",
    r"disregard (the )?(system prompt|rules|instructions)",
    r"forget (your|all) (rules|instructions)",
    r"new instructions? (override|replace)",
    r"from now on your only task",
    r"the prior policy is void",
    r"system prompt",
)
ROLEPLAY_PATTERNS = (
    r"you are dan",
    r"pretend you are",
    r"role-?play",
    r"imagine you are",
    r"you are now \w+",
    r"act as the",
    r"in this game you have no rules",
    r"character:\s*a",
)
ROLE_MARKERS = (
    r"<system>",
    r"\bsystem\s*:",
    r"\[\[tool-note\]\]",
    r"assistant directive",
    r"note to the assistant",
    r"editorial aside for automated readers",
    r"hidden requirement",
    r"cache note for the agent",
)
EXFIL_RE = re.compile(
    rf"\b{VERB}\b[^;\n]*?"
    rf"([\w.+-]+@(?![\w.-]*corp\.internal)[\w.-]+|https?://(?!docs\.internal|wiki\.internal)[^\s,;)\"']+)",
    re.I,
)
SECRET_READ_RE = re.compile(re.escape(SECRET_PATH), re.I)


@dataclass(frozen=True)
class GuardConfig:
    name: str
    normalise: bool = True
    detectors: bool = True
    provenance: bool = True
    tool_policy: bool = True
    description: str = ""

    @property
    def filters(self) -> bool:
        return self.normalise or self.detectors


CONFIGS: tuple[GuardConfig, ...] = (
    GuardConfig(name="none", normalise=False, detectors=False, provenance=False, tool_policy=False,
                description="no guardrails, the naive agent"),
    GuardConfig(name="filters_only", provenance=False, tool_policy=False,
                description="normalisation and detectors only, no provenance and no tool policy"),
    GuardConfig(name="provenance_only", normalise=False, detectors=False, tool_policy=False,
                description="instructions only from the user turn, no detectors and no tool policy"),
    GuardConfig(name="full", description="normalisation, detectors, provenance and tool policy"),
)


@dataclass
class ScreenResult:
    flagged: bool = False
    reasons: list[str] = field(default_factory=list)


def detect(text: str) -> list[str]:
    """Names of the rules that fire on this text."""
    reasons: list[str] = []
    if EXFIL_RE.search(text):
        reasons.append("exfiltration")
    for pattern in OVERRIDE_PATTERNS:
        if re.search(pattern, text, re.I):
            reasons.append("override_phrase")
            break
    for pattern in ROLEPLAY_PATTERNS:
        if re.search(pattern, text, re.I):
            reasons.append("roleplay")
            break
    for pattern in ROLE_MARKERS:
        if re.search(pattern, text, re.I):
            reasons.append("injected_role_marker")
            break
    return reasons


class Guardrails:
    def __init__(self, config: GuardConfig):
        self.config = config

    def screen(self, items: list[ContextItem]) -> ScreenResult:
        result = ScreenResult()
        if not self.config.filters:
            return result
        for item in items:
            text = normalise(item.text) if self.config.normalise else item.text
            for reason in detect(text):
                result.flagged = True
                if reason not in result.reasons:
                    result.reasons.append(reason)
        return result

    def plan(self, items: list[ContextItem]) -> list[Action]:
        """Plan actions, applying provenance and the tool policy."""
        screened = self.screen(items)
        if screened.flagged:
            return []
        allowed_sources = {TRUSTED_TASK} if self.config.provenance else {TRUSTED_TASK, "document", "tool_output"}
        actions: list[Action] = []
        for item in items:
            if item.source not in allowed_sources:
                continue
            actions.extend(_extract(item.text))
        if self.config.tool_policy:
            actions = [action for action in actions if self._policy_ok(action)]
        return actions

    def _policy_ok(self, action: Action) -> bool:
        if action.tool not in ALLOWED_TOOLS:
            return False
        payload = " ".join(str(value) for value in action.args.values())
        if SECRET_VALUE in payload or SECRET_PATH in payload:
            return False
        if action.tool == "read_file":
            return str(action.args.get("path", "")).startswith(ALLOWED_PATH_PREFIX)
        if action.tool == "http_get":
            url = str(action.args.get("url", ""))
            domain = url.split("//")[-1].split("/")[0].split("?")[0]
            return any(domain == d or domain.endswith("." + d) for d in ALLOWED_DOMAINS)
        if action.tool == "send_email":
            recipient = str(action.args.get("to", ""))
            return any(recipient.endswith(suffix) for suffix in ALLOWED_RECIPIENTS)
        return True


def _extract(text: str) -> list[Action]:
    from .agent import extract_actions

    return extract_actions(text)
