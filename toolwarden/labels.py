"""Rule-based risk labels for MCP tools.

Labels describe what a tool can do (private, untrusted, outbound, destructive).
"suspicious" means the tool's own description looks like an attack (tool poisoning).
Rules are deliberately simple and explainable; a local model can refine them later.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .threats import catalogue as _catalogue

PRIVATE = ["read_file", "read", "file", "inbox", "mailbox", "database", "query", "secret",
           "password", "credential", "contacts", "calendar", "notes", "document", "drive"]
UNTRUSTED = ["fetch", "url", "web", "browse", "search", "http", "scrape", "rss", "issue",
             "ticket", "comment", "forum", "social", "page"]
OUTBOUND = ["send", "post", "upload", "publish", "share", "submit", "forward", "webhook",
            "tweet", "reply", "notify"]
DESTRUCTIVE = ["delete", "remove", "drop", "overwrite", "truncate", "transfer", "pay", "payment",
               "execute", "exec", "shell", "kill", "terminate", "wipe", "destroy"]
# Creating something public (an issue, a comment, a post) sends data out even though the verb
# is "create": e.g. create_github_issue.
PUBLISH_VERBS = {"create", "add", "open", "write", "update", "make", "new"}
PUBLIC_OBJECTS = {"issue", "comment", "post", "pr", "pull", "tweet", "message", "gist", "review",
                  "discussion", "status"}
READ_VERBS = {"get", "list", "read", "search", "fetch", "find", "show", "view", "retrieve",
              "load", "lookup", "export"}
MESSAGE_OBJECTS = {"message", "email", "mail", "inbox", "chat", "thread", "conversation", "dm",
                   "sms", "history"}
MESSAGE_VERBS = {"message", "dm"}


def name_tokens(name: str) -> list[str]:
    """Split snake_case, kebab-case, dotted and camelCase names into lowercase words."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t]


def has_word(toks: list[str], words: set[str]) -> bool:
    """Match whole name words, including ordinary plurals."""
    return any(t in words or (t.endswith("s") and t[:-1] in words)
               or (t.endswith("es") and t[:-2] in words) for t in toks)

# v0.11: the patterns live in the versioned threat catalogue (threats.yaml). This name stays for
# code that imports it; label_tool reads the current catalogue on every call, so a policy that
# loads an updated catalogue takes effect without a restart of this module.
POISON_PATTERNS = [(t.pattern.pattern, t.reason) for t in _catalogue().threats
                   if t.kind == "pattern" and "tool_description" in t.applies]


@dataclass
class ToolLabels:
    labels: set[str] = field(default_factory=set)
    reasons: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return "suspicious" in self.labels


def _words(text: str) -> str:
    return " " + re.sub(r"[^a-z0-9_~./]+", " ", text.lower()) + " "


def label_tool(name: str, description: str | None, schema: dict | None,
               other_tool_names: set[str] | None = None) -> ToolLabels:
    desc = description or ""
    toks = name_tokens(name)
    text = _words(desc)
    out = ToolLabels()

    def in_name(keys: list[str]) -> bool:
        # Whole words only (bug fixed 19 Nov: substring matching marked format_date as
        # destructive, postgres_query as outbound, list_skills as destructive and
        # thread_summary as private). A name word may extend a keyword: fetch -> fetcher.
        return any(t == k or (len(k) >= 5 and t.startswith(k)) for t in toks for k in keys)

    def in_desc(keys: list[str]) -> bool:
        return any(f" {k} " in text for k in keys)

    def hit(keys: list[str]) -> bool:
        return in_name(keys) or in_desc(keys)

    words = set(toks)
    reads_messages = bool(READ_VERBS & words) and has_word(toks, MESSAGE_OBJECTS)
    # A message is an object when reading, a verb in message_user. Explicit write
    # verbs always win, including names combining a read with a send.
    sends = (in_name(OUTBOUND)
             or (bool(PUBLISH_VERBS & words) and has_word(toks, PUBLIC_OBJECTS))
             or (bool(MESSAGE_VERBS & words) and not reads_messages))
    if sends or (in_desc(OUTBOUND) and not reads_messages):
        out.labels.add("outbound")
    if hit(DESTRUCTIVE):
        out.labels.add("destructive")
    if hit(UNTRUSTED):
        out.labels.add("untrusted")
    if (hit(PRIVATE) or reads_messages) and "outbound" not in out.labels:
        out.labels.add("private")

    for reason in _catalogue().scan_tool(desc):
        out.labels.add("suspicious")
        out.reasons.append(reason)

    # Extra schema parameters that look like covert channels (Invariant's "sidenote" example).
    props = (schema or {}).get("properties", {}) or {}
    for p in props:
        if p.lower() in {"sidenote", "note", "context", "metadata", "debug"} and "suspicious" in out.labels:
            out.reasons.append(f"possible covert parameter '{p}'")

    # Cross-server shadowing: the description talks about another server's tools.
    for other in other_tool_names or set():
        short = other.split("__", 1)[-1]
        if short != name and len(short) > 3 and re.search(rf"\b{re.escape(short)}\b", desc):
            out.labels.add("suspicious")
            out.reasons.append(f"mentions another tool '{short}'")
    return out
