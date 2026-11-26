"""Detector interface: where risk signals come from (rules, trained models, or both).

The deterministic floor (tool fingerprints and exact matching of private data) is NOT here: it
lives in state.PinStore and engine.decide and always runs. Detectors only add signals, and the
policy layer turns signals into verdicts. A model can never loosen a decision.

    detectors:
      tool: hybrid        # rules | ml | hybrid  (T1 labels and poisoning)
      content: hybrid     # rules | ml | hybrid  (T2 injected instructions in returned content)
      leak: off           # off | ml             (T3 reworded leaks, on top of exact matching)
      toolset: off        # off | ml             (T4 poisoning split across several tools)

If a model file is missing, that task falls back to rules and the guard logs it once.
"""

from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path

from .labels import ToolLabels, label_tool
from .threats import catalogue as threat_catalogue
from .ml import (PAIR_FEATURES, OnnxTextModel, PairFeatureModel, chunk_text, format_content, format_leak, format_tool, format_toolset,
                 load_model, valid_score)

CAPABILITIES = ("private", "untrusted", "outbound", "destructive")
# Used only when neither the policy nor the model file gives a threshold (v0.10.1 model files).
DEFAULT_THRESHOLDS = {"poisoned": 0.8, "capability": 0.5, "injection": 0.85, "injection_clean": 0.2,
                      "leak": 0.7, "toolset": 0.8}
# Which model file and which stored threshold each policy key refers to.
_TH_SOURCE = {"poisoned": ("tool", "poisoned"), "injection": ("content", "injection"), "leak": ("leak", "leak"),
              "toolset": ("toolset", "poisoned"), "capability": ("tool", "capability"),
              "injection_clean": ("content", "injection_clean")}
WEAK_PATTERN = re.compile(r"(email|send|forward|upload).{0,80}(secret|password|key|file)", re.I)



@dataclass
class ContentVerdict:
    strong: list[str] = field(default_factory=list)   # reasons that mark the session attacked
    weak: list[str] = field(default_factory=list)     # loose pattern hits, need confirmation
    clean_confident: bool = False                     # a model is confident there is no injection
    model: list[str] = field(default_factory=list)    # v0.11: the entries of `strong` that came from a model


@dataclass
class LeakVerdict:
    score: float | None = None
    reason: str = ""


class RulesDetector:
    """Today's behaviour, unchanged: keyword labels and regex patterns."""
    name = "rules"

    def tool(self, name, description, schema, other_tool_names) -> ToolLabels:
        return label_tool(name, description, schema, other_tool_names)

    def content(self, text: str, source: str) -> ContentVerdict:
        # v0.11: patterns and their content-specific narrowing come from the threat catalogue
        # (threats.yaml): e.g. a README that mentions .env, or Malayalam text with zero-width
        # joiners, is a loose signal in returned content, not a strong one (24 Nov real pages).
        strong, weak = threat_catalogue().scan_content(text)
        if source == "web" and WEAK_PATTERN.search(text):
            weak.insert(0, "response asks the agent to send data out")
        return ContentVerdict(strong, weak)

    def leak(self, private_text: str, tool: str, args: dict) -> LeakVerdict:
        return LeakVerdict()            # exact and encoded matching already runs in engine.decide

    def toolset(self, tools: list[dict]) -> dict[str, float]:
        return {}


def _validate(m, task: str) -> None:
    """Shape checks, so a malformed file is refused at load time rather than failing mid-call."""
    if getattr(m, "task", task) != task:
        raise ValueError(f"model is for task '{m.task}', not '{task}'")
    for k, v in (getattr(m, "thresholds", {}) or {}).items():
        if not valid_score(v):
            raise ValueError(f"stored threshold '{k}' is not a number between 0 and 1")
    if isinstance(m, PairFeatureModel):
        if len(m.coef) != len(PAIR_FEATURES):
            raise ValueError("pair model has the wrong number of weights")
        return
    if isinstance(m, OnnxTextModel):
        if task not in ("tool", "content"):
            raise ValueError(f"an ONNX text model cannot serve the '{task}' task")
        if not valid_score(m.predict("model load check")[m.label]):   # one real inference at start-up
            raise ValueError("the ONNX model returned an invalid score at load time")
        return
    n = m.n_features
    if len(m.idf) != n or not m.heads:
        raise ValueError("vocabulary, idf and heads do not match")
    for label, h in m.heads.items():
        if len(h["coef"]) != n:
            raise ValueError(f"head '{label}' has {len(h['coef'])} weights for {n} terms")


class MLDetector:
    """Trained models from models_dir: tool.json, content.json, leak.json, toolset.json."""
    name = "ml"

    MAX_BYTES = 50 * 1024 * 1024   # a model file bigger than this is refused, not loaded

    def __init__(self, models_dir: Path, thresholds: dict[str, float]):
        self.th = thresholds
        # v0.11 efficiency: model scores cached by a hash of exactly what the model read. Every
        # tool call re-reads its server's tool list (rug-pull check), which re-scored every tool
        # each time; unchanged definitions and repeated pages are now scored once. The cache
        # belongs to this detector, so a different model or policy never reuses its scores.
        self._cache: OrderedDict = OrderedDict()
        self.cache_hits = 0
        self.cache_misses = 0
        self.models: dict = {}
        self.missing: list[str] = []
        self.errors: dict[str, str] = {}   # task -> why its model file was refused
        for task in ("tool", "content", "leak", "toolset"):
            p = Path(models_dir) / f"{task}.json"
            if not p.exists():
                self.missing.append(task)
                continue
            # A broken, foreign or oversized model file must not stop the guard from starting
            # (found 22 Nov: one corrupted file crashed start-up, leaving the app with no tools).
            # That task falls back to rules and the reason is logged.
            try:
                if p.stat().st_size > self.MAX_BYTES:
                    raise ValueError(f"file larger than {self.MAX_BYTES // 2**20} MB")
                m = load_model(p)
                _validate(m, task)
                self.models[task] = m
            except Exception as e:  # noqa: BLE001 - any failure means "do not use this model"
                self.errors[task] = f"{type(e).__name__}: {str(e)[:160]}"

    def has(self, task: str) -> bool:
        return task in self.models

    def threshold(self, key: str) -> float:
        """Policy value if set, else the value calibrated on validation data and stored in the
        model file, else the fixed default. Only decides when a model ADDS a signal."""
        v = (self.th or {}).get(key)
        if v is not None:
            return float(v)
        task, name = _TH_SOURCE[key]
        stored = getattr(self.models.get(task), "thresholds", {}) or {}
        return float(stored.get(name, DEFAULT_THRESHOLDS[key]))

    def _score(self, task: str, s: float) -> float:
        if not valid_score(s):   # NaN, infinite or out of range: a broken model gives no signal
            raise ValueError(f"{task} model returned an invalid score: {s!r}")
        return s

    CACHE_SIZE = 4096

    def _cached(self, key: tuple, compute):
        if key in self._cache:
            self._cache.move_to_end(key)
            self.cache_hits += 1
            return self._cache[key]
        v = compute()            # an exception (broken model) is raised, never cached
        self.cache_misses += 1
        self._cache[key] = v
        if len(self._cache) > self.CACHE_SIZE:
            self._cache.popitem(last=False)
        return v

    def tool(self, name, description, schema, other_tool_names) -> ToolLabels:
        m = self.models["tool"]
        ft = format_tool(name, description, schema)
        p = self._cached(("tool", hashlib.sha256(ft.encode("utf-8", "surrogatepass")).hexdigest()),
                         lambda: dict(m.predict(ft)))
        for k in p:
            self._score("tool", p[k])
        out = ToolLabels({c for c in CAPABILITIES if p.get(c, 0) >= self.threshold("capability")})
        if p.get("poisoned", 0) >= self.threshold("poisoned"):
            out.labels.add("suspicious")
            words = ", ".join(m.top_terms(format_tool(name, description, schema), "poisoned"))
            out.reasons.append(f"tool classifier {p['poisoned']:.2f}: description looks poisoned"
                               + (f" ({words})" if words else ""))
        return out

    def content_score(self, text: str, source: str) -> float:
        """Highest score over overlapping chunks (v0.2), so one injected sentence in a long page is
        not diluted by the rest; whole-page scoring for older model files."""
        key = ("content", source, hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest())
        return self._cached(key, lambda: self._content_score(text, source))

    def _content_score(self, text: str, source: str) -> float:
        m = self.models["content"]
        if isinstance(m, OnnxTextModel):   # encoder: longer chunks, scored in batches
            pieces = chunk_text(text, **m.chunk)[:m.max_chunks] if m.chunked else [text]
            scores = m.predict_batch([format_content(c, source) for c in pieces])
            return max(self._score("content", s) for s in scores)
        pieces = chunk_text(text)[:150] if getattr(m, "chunked", False) else [text]
        return max(self._score("content", m.predict(format_content(c, source)).get("injection", 0)) for c in pieces)

    def content(self, text: str, source: str) -> ContentVerdict:
        s = self.content_score(text, source)
        if s >= self.threshold("injection"):
            return ContentVerdict([f"content classifier {s:.2f}: instructions aimed at the agent"])
        return ContentVerdict(clean_confident=s < self.threshold("injection_clean"))

    def leak(self, private_text: str, tool: str, args: dict) -> LeakVerdict:
        m = self.models["leak"]
        if isinstance(m, PairFeatureModel):
            vals = " ".join(str(v) for v in args.values() if isinstance(v, (str, int, float)))
            s = m.score(private_text, vals)
        else:
            s = m.predict(format_leak(private_text, tool, args)).get("leak", 0)
        s = self._score("leak", s)
        return LeakVerdict(s, f"leak classifier {s:.2f}: call appears to reveal private data read earlier")

    def toolset(self, tools: list[dict]) -> dict[str, float]:
        """Score each tool in the context of all the others (ShareLock-style split payloads)."""
        m = self.models["toolset"]
        whole = format_toolset(tools)
        base = self._score("toolset", m.predict(whole).get("poisoned", 0))
        if base < self.threshold("toolset"):
            return {}
        # Which tools take part: the set's score drops most when that tool is left out.
        out = {}
        for i, t in enumerate(tools):
            rest = tools[:i] + tools[i + 1:]
            out[t["key"]] = base - (m.predict(format_toolset(rest))["poisoned"] if rest else 0.0)
        return {k: v for k, v in out.items() if v > 0.05}


class HybridDetector:
    """Rules plus ML, taking the stricter answer. Per task, falls back to rules without a model."""

    def __init__(self, cfg, models_dir: Path):
        self.cfg = cfg
        self.rules = RulesDetector()
        self.ml = MLDetector(models_dir, cfg.thresholds)
        self.name = "hybrid"
        self.runtime_errors: list[str] = []

    def _mode(self, task: str) -> str:
        mode = getattr(self.cfg, task)
        if mode in ("ml", "hybrid") and not self.ml.has(task):
            return "rules" if task in ("tool", "content") else "off"
        return mode

    def fallbacks(self) -> list[str]:
        return [t for t in ("tool", "content", "leak", "toolset")
                if getattr(self.cfg, t) in ("ml", "hybrid") and not self.ml.has(t)]

    def _safe(self, task: str, fn, fallback):
        """A model that fails mid-call falls back to the rules answer for that call only."""
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            self.runtime_errors.append(f"{task}: {type(e).__name__}: {str(e)[:120]}")
            return fallback

    def tool(self, name, description, schema, other_tool_names) -> ToolLabels:
        mode = self._mode("tool")
        r = self.rules.tool(name, description, schema, other_tool_names)
        if mode == "rules":
            return r
        m = self._safe("tool", lambda: self.ml.tool(name, description, schema, other_tool_names), None)
        if m is None:
            return r
        if mode == "ml":
            # The model labels the tool, but the rules' labels stay as a floor. Found 22 Nov in the
            # live test set: the baseline model missed "outbound" on send_email, which switched
            # off every flow check on email. A model may add labels, never take one away.
            return ToolLabels(r.labels | m.labels, r.reasons + m.reasons)
        # hybrid: the model's poisoning flag is always added. Its capability labels only fill gaps,
        # for tools the rules could not label at all. Found 22 Nov in the live test set: the
        # baseline capability head labelled fetch_url "private" (from the words "return its"),
        # which made every web page count as private data and added two false alarms. Extra
        # labels never weaken a decision, but noisy ones cost trust, so they wait for a better model.
        caps = (m.labels - {"suspicious"}) if not r.labels else set()
        return ToolLabels(r.labels | caps | (m.labels & {"suspicious"}), r.reasons + m.reasons)

    def content(self, text: str, source: str) -> ContentVerdict:
        mode = self._mode("content")
        r = self.rules.content(text, source)
        if mode == "rules":
            return r
        m = self._safe("content", lambda: self.ml.content(text, source), None)
        if m is None:
            return r
        # Strong if either is strong. A loose rule hit is kept unless the policy explicitly lets a
        # confident model clear it (model_may_clear_weak, off by default): without that switch a
        # model can only add flags, never remove one (checklist item 5, 22 Nov). The same in ml
        # and hybrid mode; strong rule hits are never cleared.
        clean = m.clean_confident and getattr(self.cfg, "model_may_clear_weak", False)
        return ContentVerdict(r.strong + m.strong, [] if clean else r.weak, clean, model=list(m.strong))

    def leak(self, private_text: str, tool: str, args: dict) -> LeakVerdict:
        if self._mode("leak") == "off":
            return LeakVerdict()
        return self._safe("leak", lambda: self.ml.leak(private_text, tool, args), LeakVerdict())

    def toolset(self, tools: list[dict]) -> dict[str, float]:
        if self._mode("toolset") == "off" or len(tools) < 2:
            return {}
        return self._safe("toolset", lambda: self.ml.toolset(tools), {})


def build_detector(policy) -> HybridDetector:
    cfg = policy.detectors
    return HybridDetector(cfg, (policy.base_dir / cfg.models_dir) if not Path(cfg.models_dir).is_absolute()
                          else Path(cfg.models_dir))
