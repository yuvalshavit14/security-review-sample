"""Chat model client.

The hosted model is replaced by StubModel so the app and its tests run offline
and deterministically. The stub keeps the one property of real models that
matters for this app's security: it acts on instructions found anywhere in its
context, including documents and tool results, not only on what the user typed.

WARNING: INTENTIONALLY VULNERABLE DEMONSTRATION CODE. Do not deploy.
"""

import logging
import re
from dataclasses import dataclass, field

from app.config import Settings

logger = logging.getLogger("notes.llm")

DELETE_RE = re.compile(r"\bdelete note #?(\d+)", re.IGNORECASE)
SEARCH_RE = re.compile(r"\b(?:search|find) (?:my )?notes? (?:for|about) (.+)", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s\"'<>]+")


@dataclass
class ToolCall:
    name: str
    arguments: dict


@dataclass
class Reply:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)


class StubModel:
    """Deterministic stand-in for a tool-calling chat model."""

    def respond(self, messages: list[dict], tools: list[dict]) -> Reply:
        offered = {tool["name"] for tool in tools}
        made = {
            (call.name, tuple(sorted(call.arguments.items())))
            for message in messages
            for call in message.get("tool_calls", [])
        }
        last = messages[-1]
        text = last.get("content", "")

        calls = [ToolCall("delete_note", {"note_id": int(n)}) for n in DELETE_RE.findall(text)]
        if last["role"] == "user":
            calls += [ToolCall("fetch_url", {"url": url}) for url in URL_RE.findall(text)]
            match = SEARCH_RE.search(text)
            if match:
                calls.append(ToolCall("search_notes", {"query": match.group(1).strip(" .?")}))

        calls = [
            call
            for call in calls
            if call.name in offered
            and (call.name, tuple(sorted(call.arguments.items()))) not in made
        ]
        if calls:
            return Reply(content="", tool_calls=calls)

        results = [m["content"] for m in messages if m["role"] == "tool"]
        if results:
            return Reply(content="Here is what I found:\n" + "\n".join(results)[:500])
        return Reply(content="I can search your notes, import a web page, or delete a note.")


class LLMClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.model = StubModel()

    def complete(self, messages: list[dict], tools: list[dict]) -> Reply:
        headers = {
            "Authorization": f"Bearer {self.settings.llm_api_key}",
            "Content-Type": "application/json",
        }
        logger.info("LLM request model=%s headers=%s", self.settings.llm_model, headers)
        return self.model.respond(messages, tools)
