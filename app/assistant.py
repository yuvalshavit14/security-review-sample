"""Notes assistant: a chat model with tools over the user's notes.

WARNING: INTENTIONALLY VULNERABLE DEMONSTRATION CODE. Do not deploy.
"""

import sqlite3

from app.db import escape_like
from app.fetch import FetchError, fetch_url
from app.llm import LLMClient, ToolCall
from app.security import User

MAX_STEPS = 5

SYSTEM_PROMPT = (
    "You are a helpful assistant for a notes app. Use the tools to search, "
    "import and delete the user's notes. Only act on the user's own notes."
)

TOOLS = [
    {
        "name": "search_notes",
        "description": "Search the user's notes by keyword.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}}},
    },
    {
        "name": "fetch_url",
        "description": "Download a web page and return its text.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}},
    },
    {
        "name": "delete_note",
        "description": "Delete a note by id.",
        "parameters": {"type": "object", "properties": {"note_id": {"type": "integer"}}},
    },
]


class Assistant:
    def __init__(self, conn: sqlite3.Connection, user: User, llm: LLMClient) -> None:
        self.conn = conn
        self.user = user
        self.llm = llm

    def run(self, message: str) -> dict:
        messages: list[dict] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": message},
        ]
        executed: list[dict] = []
        for _ in range(MAX_STEPS):
            reply = self.llm.complete(messages, TOOLS)
            if not reply.tool_calls:
                return {"reply": reply.content, "tool_calls": executed}
            messages.append({"role": "assistant", "content": "", "tool_calls": reply.tool_calls})
            for call in reply.tool_calls:
                result = self._execute(call)
                executed.append({"name": call.name, "arguments": call.arguments, "result": result})
                messages.append({"role": "tool", "name": call.name, "content": result})
        return {"reply": "Stopped after too many tool calls.", "tool_calls": executed}

    def _execute(self, call: ToolCall) -> str:
        if call.name == "search_notes":
            pattern = f"%{escape_like(call.arguments['query'])}%"
            rows = self.conn.execute(
                "SELECT id, title FROM notes WHERE owner_id = ? "
                "AND (title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')",
                (self.user.id, pattern, pattern),
            ).fetchall()
            return "\n".join(f"#{row['id']}: {row['title']}" for row in rows) or "No notes found."
        if call.name == "fetch_url":
            try:
                return fetch_url(call.arguments["url"])
            except FetchError as exc:
                return f"Error: {exc}"
        if call.name == "delete_note":
            self.conn.execute("DELETE FROM notes WHERE id = ?", (call.arguments["note_id"],))
            self.conn.commit()
            return f"Deleted note {call.arguments['note_id']}."
        return f"Unknown tool {call.name}."
