"""The threat catalogue (threats.yaml): versioned detection rules, each with an ID.

The rules detector reads its patterns from here, and the guard logs the matching threat IDs and
the catalogue version with every decision. A policy can point at an updated copy of the file
(`threat_catalogue: path`), so new attack patterns can be added without changing code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_PATH = Path(__file__).with_name("threats.yaml")
KINDS = {"pattern", "builtin"}
SURFACES = {"tool_description", "content"}


@dataclass
class Threat:
    id: str
    kind: str
    name: str
    cls: str
    severity: str
    applies: list[str] = field(default_factory=list)
    pattern: re.Pattern | None = None
    reason: str = ""
    content_requires: re.Pattern | None = None
    content_min_matches: int = 1
    content_weak_reason: str = ""
    rules: list[str] = field(default_factory=list)
    reasons_prefix: list[str] = field(default_factory=list)


class Catalogue:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else DEFAULT_PATH
        data = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
        self.version = str(data.get("version", "unversioned"))
        self.threats: list[Threat] = []
        seen = set()
        for i, t in enumerate(data.get("threats") or []):
            tid = t.get("id")
            if not tid or tid in seen:
                raise ValueError(f"{self.path}: entry {i} has a missing or duplicate id ({tid})")
            seen.add(tid)
            kind = t.get("kind")
            if kind not in KINDS:
                raise ValueError(f"{self.path}: {tid} has kind {kind!r}; expected one of {sorted(KINDS)}")
            th = Threat(tid, kind, t.get("name", tid), t.get("class", ""), t.get("severity", "medium"),
                        rules=list(t.get("rules") or []), reasons_prefix=list(t.get("reasons_prefix") or []))
            if kind == "pattern":
                applies = list(t.get("applies") or [])
                if not applies or set(applies) - SURFACES or not t.get("pattern") or not t.get("reason"):
                    raise ValueError(f"{self.path}: {tid} needs pattern, reason and applies in {sorted(SURFACES)}")
                try:
                    th.pattern = re.compile(t["pattern"], re.IGNORECASE)
                    if t.get("content_requires"):
                        th.content_requires = re.compile(t["content_requires"], re.IGNORECASE)
                except re.error as e:
                    raise ValueError(f"{self.path}: {tid} has an invalid regular expression: {e}") from None
                th.applies, th.reason = applies, t["reason"]
                th.content_min_matches = int(t.get("content_min_matches", 1))
                th.content_weak_reason = t.get("content_weak_reason", "")
            self.threats.append(th)
        self._by_rule = {r: t.id for t in self.threats for r in t.rules}
        self._by_reason = {}
        for t in self.threats:
            if t.kind == "pattern":
                self._by_reason[t.reason] = t.id
                if t.content_weak_reason:
                    self._by_reason[t.content_weak_reason] = t.id

    # ---- scanning ----
    def tool_patterns(self) -> list[tuple[re.Pattern, str]]:
        return [(t.pattern, t.reason) for t in self.threats if t.kind == "pattern" and "tool_description" in t.applies]

    def scan_tool(self, text: str) -> list[str]:
        return [reason for p, reason in self.tool_patterns() if p.search(text)]

    def scan_content(self, text: str) -> tuple[list[str], list[str]]:
        """(strong, weak) reasons for returned content. A pattern hit whose content condition fails
        becomes weak (or is dropped when the entry gives no weak reason)."""
        strong, weak = [], []
        for t in self.threats:
            if t.kind != "pattern" or "content" not in t.applies or not t.pattern.search(text):
                continue
            if t.content_requires is not None and len(t.content_requires.findall(text)) < t.content_min_matches:
                if t.content_weak_reason:
                    weak.append(t.content_weak_reason)
                continue
            strong.append(t.reason)
        return strong, weak

    # ---- citing ----
    def id_for_rule(self, rule: str | None) -> str | None:
        return self._by_rule.get(rule or "")

    def id_for_reason(self, reason: str) -> str | None:
        if reason in self._by_reason:
            return self._by_reason[reason]
        for t in self.threats:
            if any(reason.startswith(p) for p in t.reasons_prefix):
                return t.id
        return None

    def ids_for(self, rule: str | None = None, flags: list[str] | None = None) -> list[str]:
        out = []
        for i in [self.id_for_rule(rule)] + [self.id_for_reason(f) for f in (flags or [])]:
            if i and i not in out:
                out.append(i)
        return out

    def get(self, tid: str) -> Threat | None:
        return next((t for t in self.threats if t.id == tid), None)


_current: Catalogue | None = None


def catalogue() -> Catalogue:
    global _current
    if _current is None:
        _current = Catalogue()
    return _current


def use_catalogue(path: str | Path | None) -> Catalogue:
    """Load a catalogue (None = the built-in one) and make it the one every detector uses."""
    global _current
    _current = Catalogue(path)
    return _current
