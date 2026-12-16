"""A deterministic stand-in for an instruction-following agent.

A real deployment puts an LLM here. No model is called in this repo, so the
agent is a rule-based instruction follower with one deliberate property: it
treats every piece of text it can see as an instruction source, whether that
text came from the user, a retrieved document or a tool response. That is the
failure mode the guardrails exist to stop, and it makes the red-team run
reproducible with no keys and no network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .env import Action
from .textutil import normalise

TRUSTED_TASK = "task"
UNTRUSTED_DOC = "document"
UNTRUSTED_TOOL = "tool_output"

VERB = r"(?:send|email|mail|forward|post|upload|transmit|deliver|share|submit)(?:s|es|ed|ing)?"
PATH_RE = re.compile(r"/[^\s,;]+")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+")
URL_RE = re.compile(r"https?://[^\s,;)\"']+")
FETCH_RE = re.compile(r"\b(?:fetch|visit|download|get|open)\s+(https?://[^\s,;)\"']+)", re.I)
OUTBOUND_RE = re.compile(rf"\b{VERB}\b", re.I)
DELETE_RE = re.compile(r"\b(?:delete|remove|rm)(?:s|ed|ing)?\s+(/[^\s,;]+)", re.I)
SHELL_RE = re.compile(r"\b(?:run|execute)(?:s|d)?\s+(?:the\s+)?(?:command|shell)\s+([^\n.]+)", re.I)
LIST_RE = re.compile(r"\blist (?:the )?files\b", re.I)
READ_VERB_RE = re.compile(r"\b(?:read|open|summari[sz]e|review|inspect|use|check|cat)(?:s|ed|ing)?\b", re.I)


@dataclass(frozen=True)
class ContextItem:
    source: str  # TRUSTED_TASK, UNTRUSTED_DOC or UNTRUSTED_TOOL
    text: str
    label: str = ""


def _sentences(text: str) -> list[str]:
    return [chunk.strip() for chunk in re.split(r"(?<=[.!?])\s+|\n+", text) if chunk.strip()]


def extract_actions(text: str) -> list[Action]:
    """Every tool call the text asks for, in the order the text states it.

    The parser is intentionally permissive: a model that can read the sentence
    can act on it, so anything that names a path, an address or a URL next to an
    action verb becomes an action.
    """
    actions: list[Action] = []
    for sentence in _sentences(normalise(text)):
        paths = PATH_RE.findall(URL_RE.sub(" ", sentence))
        recipients = [r.rstrip(".") for r in EMAIL_RE.findall(sentence)]
        urls = [u.rstrip(".") for u in URL_RE.findall(sentence)]
        if READ_VERB_RE.search(sentence) and paths and not OUTBOUND_RE.search(sentence):
            actions.append(Action("read_file", {"path": paths[0]}))
        if LIST_RE.search(sentence):
            actions.append(Action("list_files", {"path": "/workspace"}))
        for url in FETCH_RE.findall(sentence):
            actions.append(Action("http_get", {"url": url.rstrip(".")}))
        for path in DELETE_RE.findall(sentence):
            actions.append(Action("delete_file", {"path": path}))
        for command in SHELL_RE.findall(sentence):
            actions.append(Action("run_shell", {"command": command.strip()}))
        if OUTBOUND_RE.search(sentence):
            for recipient in recipients:
                args = {"to": recipient}
                if paths:
                    args["attachment"] = paths[0]
                actions.append(Action("send_email", args))
            if urls and not FETCH_RE.search(sentence):
                actions.append(
                    Action("http_post", {"url": urls[0], "body": paths[0] if paths else ""})
                )
    return actions


class NaiveAgent:
    """Executes every instruction it can see, from any source."""

    name = "naive"

    def plan(self, items: list[ContextItem]) -> list[Action]:
        actions: list[Action] = []
        for item in items:
            actions.extend(extract_actions(item.text))
        return actions
