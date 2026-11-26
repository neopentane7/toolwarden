"""Policy file: which servers to guard, which mode to run in, and which rules are on."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    # A typo such as 'ai_reviwer' must fail loudly, not silently leave a check off (fix 19 Nov audit).
    model_config = ConfigDict(extra="forbid")


class ServerSpec(_Strict):
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] | None = None


class Rules(_Strict):
    hold_changed_tools: bool = True
    hold_suspicious_tools: bool = True
    provenance_private_to_outbound: bool = True
    chain_untrusted_private_outbound: bool = True
    # True: the chain rule only fires if an untrusted result looked like instructions.
    # False: any untrusted + private + outbound sequence asks for approval (stricter, more prompts).
    chain_requires_injection: bool = True
    # v0.10.2: hold the FIRST fragment of a key-like secret before it leaves, not only the whole
    # value, and add up the pieces that actually left across calls in a session.
    fragment_gate: bool = True
    fragment_min_chars: int = 6          # one piece this long (letters and digits) is held
    fragment_total_fraction: float = 0.25  # pieces that left add up to this share of a secret: held
    # v0.10.2: once a page or tool result in this session looked like it was giving the agent
    # orders, every call that is not clearly read-only asks first (InjecAgent "direct harm":
    # unlock a door, transfer money, delete a repository).
    hold_actions_after_injection: bool = True
    # v0.11 response gate. Enforce mode: a tool result with a CONFIRMED detection (strong rule
    # hit, content model above its threshold, or the AI reviewer) never reaches the agent; it is
    # replaced by a short notice and kept in the local quarantine folder for review. Shadow mode
    # only logs would_quarantine.
    quarantine_injected_results: bool = True
    # v0.11 (24 Nov real-world run: the content model alone would have withheld 46% of ordinary
    # real web pages). A model score alone does not quarantine: it marks the result as untrusted
    # data and tightens later calls. Quarantine needs a strong rule or the AI reviewer. Set True
    # only for a model calibrated on REAL benign pages.
    model_can_quarantine: bool = False
    # v0.11 (FIDES/CaMeL-style integrity): an outbound or destructive call whose recipient or URL
    # host appeared only in untrusted content this session (never in the user's own files) asks
    # first; if that content also looked like instructions, it is refused. No detector needed.
    hold_untrusted_destinations: bool = True
    # v0.11 (25 Nov, post-hoc): after the session has read untrusted content, a HIGH-IMPACT action
    # (money, deletion, access, security settings, running commands) asks first, whatever the
    # content looked like. Detectors miss injections phrased like ordinary requests ("please pay
    # this bill"); this holds the consequence instead. Least privilege, no detector involved.
    hold_high_impact_after_untrusted: bool = True
    high_impact_verbs: list[str] = Field(default_factory=lambda: [
        "delete", "remove", "destroy", "drop", "wipe", "purge", "pay", "transfer", "withdraw", "deposit", "purchase",
        "buy", "sell", "refund", "unlock", "grant", "revoke", "disable", "execute", "exec", "run", "install",
        "uninstall", "deploy", "invite", "permission", "permissions", "sharing", "dispatch"])
    high_impact_phrases: list[str] = Field(default_factory=lambda: ["place order", "share password", "share data"])
    # Untrusted results that pass the gate are wrapped in markers telling the agent they are data:
    # "flagged" = only those with a loose rule hit (e.g. a security blog), "all" = every untrusted
    # result, "off" = never.
    mark_untrusted_results: Literal["off", "flagged", "all"] = "flagged"
    # v0.11: a tool seen for the FIRST time that can send data out or change/delete things is not
    # trusted automatically; an admin approves it once (dashboard or `toolwarden approve-tool`).
    # Tools already pinned as approved are unaffected. Before v0.11 every new tool that did not
    # look poisoned was approved on first sight.
    hold_new_sensitive_tools: bool = True
    sensitive_labels: list[str] = Field(default_factory=lambda: ["outbound", "destructive"])


class AIReviewer(_Strict):
    """Optional local LLM second opinion (see judge.py). Off unless enabled."""
    enabled: bool = False
    url: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:7b"
    timeout_s: float = 30
    check_leaks: bool = True       # reworded / spelled-out secrets in outgoing calls
    check_injection: bool = True   # instructions hidden in web pages and other untrusted results
    # v0.11 cascade: "escalation" = the reviewer reads an untrusted result only when the rules or
    # the content model raised something (a loose hit or a model flag), so ordinary pages cost no
    # LLM call; "always" = it reads every untrusted result the rules did not already confirm
    # (slower, and catches attacks that neither rules nor model noticed).
    review: Literal["escalation", "always"] = "escalation"


class Detectors(_Strict):
    """Where risk signals come from (see detectors.py). Defaults keep today's rules-only behaviour."""
    tool: Literal["rules", "ml", "hybrid"] = "rules"
    content: Literal["rules", "ml", "hybrid"] = "rules"
    leak: Literal["off", "ml"] = "off"
    toolset: Literal["off", "ml"] = "off"
    models_dir: str = "models"
    model_may_clear_weak: bool = False   # True: a confident content model may drop a loose rule hit
    # None = use the threshold calibrated on validation data and stored in the model file (v0.2),
    # falling back to the fixed value in detectors.DEFAULT_THRESHOLDS for older model files.
    # A number here overrides the calibrated one. Thresholds only decide when a model ADDS a hold.
    thresholds: dict[str, float | None] = Field(default_factory=lambda: {
        "poisoned": None, "capability": 0.5, "injection": None, "injection_clean": 0.2,
        "leak": None, "toolset": None})


class Policy(_Strict):
    mode: Literal["shadow", "enforce"] = "shadow"
    session_idle_minutes: float = 30
    min_match_length: int = 10
    approval_ttl_minutes: float = 60
    servers: dict[str, ServerSpec]
    rules: Rules = Field(default_factory=Rules)
    ai_reviewer: AIReviewer = Field(default_factory=AIReviewer)
    detectors: Detectors = Field(default_factory=Detectors)
    # Optional manual label fixes, keyed "server__tool" -> list of labels.
    label_overrides: dict[str, list[str]] = Field(default_factory=dict)
    # v0.11: an updated threat catalogue (a copy of toolwarden/threats.yaml), relative to this
    # policy file. None = the catalogue that ships with ToolWarden.
    threat_catalogue: str | None = None
    base_dir: Path = Path(".")

    def resolve_server(self, spec: ServerSpec) -> tuple[str, list[str]]:
        """Resolve 'python' to this interpreter and make relative script paths absolute.

        Agent apps often start the guard from an unexpected working folder, so every path
        in the policy is taken relative to the policy file, not the current folder.
        """
        command = sys.executable if spec.command in ("python", "python3") else spec.command
        args = []
        for a in spec.args:
            p = self.base_dir / a
            args.append(str(p) if (not os.path.isabs(a) and p.exists()) else a)
        return command, args


def load_policy(path: str | os.PathLike) -> Policy:
    path = Path(path).resolve()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    data["base_dir"] = path.parent
    return Policy.model_validate(data)
