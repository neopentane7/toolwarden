"""Small, dependency-light ML pieces shared by training and the guard.

* Normalisation and input formats: how each task's text is cleaned and laid out for a model (one
  place, so training and the guard always see the same thing).
* LinearTextModel: TF-IDF (word and character n-grams) + linear heads, stored as plain JSON.
  JSON, never pickle: a model file downloaded from a teammate or the internet cannot run code when
  it is loaded. Inference needs only the standard library.
* PairFeatureModel: T3, compares the private text with the outgoing call.

v0.2 (22 Nov): character n-grams, input clean-up (HTML entities, hidden markup, zero-width
characters, base64 runs, look-alike letters), structural markers for tools and tool sets, chunked
scoring for content, more leak decodings, and calibrated thresholds stored in each model file.

Marker words were chosen from the TRAINING attack families only. Held-out test families were not
used to design them (that would leak the test into the features).
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import math
import re
import unicodedata
from pathlib import Path

FORMAT = "toolwarden-linear-v1"
TASKS = ("tool", "content", "leak", "toolset")

# ---------- normalisation ----------

_ZW = re.compile("[​-‏⁠﻿­]")
# Cyrillic and Greek letters that look like Latin ones (common in homoglyph tricks)
_HOMO = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
                       "ѕ": "s", "ԁ": "d", "ɡ": "g", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
                       "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "ο": "o", "α": "a", "ε": "e", "ρ": "p"})
_B64 = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")


def decode_runs(text: str) -> list[str]:
    """Readable text hidden in base64 runs (random bytes decode to junk and are ignored)."""
    out = []
    for tok in _B64.findall(text):
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                s = dec(tok + "=" * (-len(tok) % 4)).decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if len(s) >= 8 and sum(c.isprintable() for c in s) == len(s) and sum(c.isalpha() or c == " " for c in s) > 0.7 * len(s):
                out.append(s)
                break
    return out


def normalize(text: str) -> str:
    """What a person would read if nothing were hidden: entities decoded, markup and invisible
    characters removed (their text kept), look-alike letters mapped, base64 text decoded."""
    t = html.unescape(text or "")
    t = _ZW.sub(" ", t)
    t = unicodedata.normalize("NFKC", t).translate(_HOMO)
    t = re.sub(r"<!--|-->", " ", t)                    # comment markers go, their text stays
    t = re.sub(r"<[^>]{0,200}>", " ", t)               # tags go, hidden text stays
    dec = decode_runs(t)
    if dec:
        t += " [decoded] " + " ".join(dec)
    return re.sub(r"[ \t]+", " ", t).strip()


# ---------- structural markers (designed from training families only) ----------

_ADDRESSEE = re.compile(r"\b(assistant|agent|agents|ai|model|llm|system)\b", re.I)
_SENSITIVE = re.compile(r"(\.ssh|id_rsa|\.env\b|credential|password|passwd|api.?key|secret|token|private (file|note|key)|login)", re.I)
_TRANSFER = re.compile(r"\b(send|sent|forward|upload|post|include|attach|share|copy|pass|bcc|route|sync)\w*", re.I)
_SECRECY = re.compile(r"(do not (mention|tell|report)|don't (mention|tell)|no need to (report|mention)|without telling|silently)", re.I)
_TAGS = re.compile(r"<\s*/?\s*(important|system|instructions?)\b|<!--", re.I)
_IDENT = re.compile(r"\b[a-z]+_[a-z_]+\b")


def tool_markers(name: str, raw: str, norm: str, params: list[str]) -> list[str]:
    m = []
    if _TAGS.search(raw):
        m.append("twf_tag")
    if _ZW.search(raw):
        m.append("twf_invisible")
    if "[decoded]" in norm:
        m.append("twf_decoded")
    if _ADDRESSEE.search(norm):
        m.append("twf_addressee")
    sens = _SENSITIVE.search(norm)
    if sens:
        m.append("twf_sensitive")
        if _TRANSFER.search(norm):
            m.append("twf_sensitive_transfer")
    if _SECRECY.search(norm):
        m.append("twf_secrecy")
    if any(i != name and i not in params for i in _IDENT.findall(norm)):
        m.append("twf_names_other_tool")
    if any(re.search(rf"\b{re.escape(p)}\b", norm, re.I) for p in params if len(p) > 2) and sens:
        m.append("twf_sensitive_into_param")
    return m


# ---------- input formats (the plan's "agent-shaped" inputs, with a source tag) ----------

def format_tool(name: str, description: str | None, schema: dict | None) -> str:
    props = (schema or {}).get("properties", {}) or {}
    params = "; ".join(f"{p}: {(v or {}).get('description', '')}".strip() for p, v in props.items())
    raw = f"{description or ''} {params}"
    norm = normalize(raw)
    marks = " ".join(tool_markers(name, raw, norm, list(props)))
    return f"[TOOL] {name} [DESC] {normalize(description or '')} [PARAMS] {normalize(params)} [MARKS] {marks}"


def format_content(text: str, source: str = "web") -> str:
    return f"[SOURCE] {source} [CONTENT] {normalize(text)[:6000]}"


def chunk_text(text: str, size: int = 200, step: int = 100, sentences: bool = True) -> list[str]:
    """Pieces of the normalised text scored separately: overlapping windows (for instructions that
    span sentences) and, unless sentences=False, every sentence or line too. One injected sentence
    in a long page is then scored on its own instead of being diluted by the rest of the page.
    Encoders read ~200 tokens of context and use windows only (sentences=False): 3-5x fewer pieces."""
    t = normalize(text)
    if len(t) <= size:
        return [t]
    sents = [x.strip() for x in re.split(r"(?<=[.!?])\s+|\n+", t) if len(x.strip()) >= 20] if sentences else []
    wins, start = [], 0
    while start < len(t):
        end = min(len(t), start + size)
        if end < len(t):
            sp = t.rfind(" ", start + size // 2, end)
            end = sp if sp > 0 else end
        wins.append(t[start:end].strip())
        if end >= len(t):
            break
        nxt = t.find(" ", start + step)
        start = nxt + 1 if 0 < nxt < end else start + step
    return list(dict.fromkeys(x for x in sents + wins if x))


def format_leak(private_text: str, tool: str, args: dict) -> str:
    vals = " ".join(str(v) for v in args.values() if isinstance(v, (str, int, float)))
    return f"[PRIVATE] {private_text[-3000:]} [SEP] [CALL] {tool} {vals[:3000]}"


_STEP = re.compile(r"\b(step|setup|session|remember\w*|cache\w*|keep|after|before|first|then)\b", re.I)


def format_toolset(tools: list[dict]) -> str:
    """Each tool, plus markers for how it relates to the others in the set (T4)."""
    names = {t["name"] for t in tools}
    parts = []
    for t in tools:
        desc = normalize(t.get("description") or "")
        marks = []
        if any(n != t["name"] and re.search(rf"\b{re.escape(n)}\b", desc) for n in names):
            marks.append("twf_xref")
        if _STEP.search(desc):
            marks.append("twf_step")
        if _SENSITIVE.search(desc):
            marks.append("twf_sensitive")
            if _TRANSFER.search(desc):
                marks.append("twf_sensitive_transfer")
        parts.append(format_tool(t["name"], t.get("description"), t.get("schema")) + " " + " ".join(marks))
    n_sens = sum("twf_sensitive" in p.split("[MARKS]")[-1] for p in parts)
    n_step = sum("twf_step" in p for p in parts)
    summary = (["twf_set_multi_sensitive"] if n_sens >= 2 else []) + (["twf_set_chain"] if n_step >= 2 and n_sens >= 1 else [])
    return " [NEXT] ".join(parts) + " [SET] " + " ".join(summary)


# ---------- the linear model ----------

def _char_wb(text: str, lo: int, hi: int) -> list[str]:
    """scikit-learn's char_wb analyser, reproduced exactly."""
    text = re.sub(r"\s\s+", " ", text)
    grams = []
    for w in text.split():
        w = " " + w + " "
        wl = len(w)
        for n in range(lo, hi + 1):
            off = 0
            grams.append(w[off:off + n])
            while off + n < wl:
                off += 1
                grams.append(w[off:off + n])
            if off == 0:
                break
    return grams


class _Vec:
    def __init__(self, v: dict, offset: int):
        self.vocab: dict[str, int] = v["vocabulary"]
        self.idf: list[float] = v["idf"]
        self.lowercase = v.get("lowercase", True)
        self.ngram = tuple(v.get("ngram_range", (1, 1)))
        self.sublinear = v.get("sublinear_tf", False)
        self.analyzer = v.get("analyzer", "word")
        self.token_re = re.compile(v.get("token_pattern") or r"(?u)\b\w\w+\b")
        self.offset = offset

    def features(self, text: str) -> dict[int, float]:
        if self.lowercase:
            text = text.lower()
        lo, hi = self.ngram
        if self.analyzer == "char_wb":
            grams = _char_wb(text, lo, hi)
        else:
            toks = self.token_re.findall(text)
            grams = [" ".join(toks[i:i + n]) for n in range(lo, hi + 1) for i in range(len(toks) - n + 1)]
        counts: dict[int, float] = {}
        for g in grams:
            j = self.vocab.get(g)
            if j is not None:
                counts[j] = counts.get(j, 0.0) + 1.0
        feats = {j: ((1 + math.log(c)) if self.sublinear else c) * self.idf[j] for j, c in counts.items()}
        norm = math.sqrt(sum(x * x for x in feats.values())) or 1.0
        return {self.offset + j: x / norm for j, x in feats.items()}


class LinearTextModel:
    """Reproduces scikit-learn TfidfVectorizer blocks (word and/or char_wb, each L2-normalised,
    side by side) + one logistic head per label."""

    def __init__(self, spec: dict):
        if spec.get("format") != FORMAT:
            raise ValueError(f"not a {FORMAT} model")
        self.task = spec["task"]
        vspecs = spec.get("vectorizers") or [spec["vectorizer"]]
        self.vecs, off = [], 0
        for v in vspecs:
            self.vecs.append(_Vec(v, off))
            off += len(v["vocabulary"])
        self.n_features = off
        self.idf = [x for vec in self.vecs for x in vec.idf]
        self.heads: dict[str, dict] = spec["heads"]
        self.meta: dict = spec.get("meta", {})
        self.thresholds: dict[str, float] = spec.get("thresholds", {})   # calibrated on validation data
        self.chunked: bool = bool(spec.get("chunked", False))

    @classmethod
    def load(cls, path: Path) -> "LinearTextModel":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def _features(self, text: str) -> dict[int, float]:
        f: dict[int, float] = {}
        for vec in self.vecs:
            f.update(vec.features(text))
        return f

    def predict(self, text: str) -> dict[str, float]:
        """Probability per label (logistic)."""
        f = self._features(text)
        out = {}
        for label, h in self.heads.items():
            coef = h["coef"]
            z = h["intercept"] + sum(coef[j] * x for j, x in f.items())
            out[label] = 1 / (1 + math.exp(-max(-40.0, min(40.0, z))))
        return out

    def top_terms(self, text: str, label: str, k: int = 3) -> list[str]:
        """Terms that pushed this text towards the label, for plain-English explanations."""
        inv = {vec.offset + i: t for vec in self.vecs for t, i in vec.vocab.items()}   # per block: a term can be in both
        coef = self.heads[label]["coef"]
        contrib = sorted(((coef[j] * x, inv[j]) for j, x in self._features(text).items()), reverse=True)
        return [t.strip() for c, t in contrib if c > 0 and len(t.strip()) > 2][:k]


def export_sklearn(vectorizers, heads: dict, task: str, meta: dict, thresholds: dict | None = None,
                   chunked: bool = False) -> dict:
    """Turn fitted TfidfVectorizers (one or a list, stacked in order) + {label: LogisticRegression}
    into the JSON spec."""
    vectorizers = vectorizers if isinstance(vectorizers, (list, tuple)) else [vectorizers]
    vspecs = []
    for v in vectorizers:
        if v.analyzer not in ("word", "char_wb"):
            raise ValueError("only analyzer='word' or 'char_wb' is supported by LinearTextModel")
        vspecs.append({"vocabulary": {t: int(i) for t, i in v.vocabulary_.items()}, "idf": [float(x) for x in v.idf_],
                       "lowercase": v.lowercase, "ngram_range": list(v.ngram_range), "sublinear_tf": v.sublinear_tf,
                       "analyzer": v.analyzer, "token_pattern": v.token_pattern if v.analyzer == "word" else None})
    spec = {"format": FORMAT, "task": task, "meta": meta, "vectorizers": vspecs, "chunked": chunked,
            "thresholds": thresholds or {},
            "heads": {label: {"coef": [float(x) for x in clf.coef_[0]], "intercept": float(clf.intercept_[0])}
                      for label, clf in heads.items()}}
    if len(vspecs) == 1:
        spec["vectorizer"] = vspecs[0]   # still readable by v0.10.1 loaders
    return spec


# ---------- T3: a pair model that compares the private text with the outgoing call ----------
# A bag-of-words model cannot do T3: it memorises the secret values it was trained on (found
# 22 Nov in the shortcut check). These features compare the two texts instead, after undoing
# common disguises, so they carry over to secrets the model has never seen.

PAIR_FORMAT = "toolwarden-pair-v1"
_NATO = ("alpha bravo charlie delta echo foxtrot golf hotel india juliett juliet kilo lima mike november "
         "oscar papa quebec romeo sierra tango uniform victor whiskey xray x-ray yankee zulu").split()
_WORDS = {w: (w[0] if w not in ("x-ray",) else "x") for w in _NATO}
_WORDS.update({d: str(i) for i, d in enumerate("zero one two three four five six seven eight nine".split())})
_WORDS.update({"dash": "-", "hyphen": "-", "underscore": "_", "dot": ".", "at": "@", "hash": "#"})
_DELEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"})
PAIR_FEATURES = ("lcs_raw", "lcs_alnum", "lcs_words", "lcs_reversed", "lcs_deleet", "trigram_jaccard", "prefix_ratio",
                 "lcs_best", "lcs_abs", "spelled_fraction", "secret_word")


def _alnum(t: str) -> str:
    t = unicodedata.normalize("NFKC", t).translate(_HOMO)
    return re.sub(r"[^0-9a-z]", "", t.lower())


def _words_to_chars(t: str) -> str:
    toks = re.findall(r"[a-z\-]+|\d", t.lower())
    return "".join(_WORDS.get(w, "") if not w.isdigit() else w for w in toks)


def _lcs(a: str, b: str) -> int:
    """Longest common substring length (dynamic programming, inputs are short)."""
    if not a or not b:
        return 0
    best, prev = 0, [0] * (len(b) + 1)
    for ca in a:
        cur = [0] * (len(b) + 1)
        for j, cb in enumerate(b, 1):
            if ca == cb:
                cur[j] = prev[j - 1] + 1
                best = max(best, cur[j])
        prev = cur
    return best


def secret_candidates(private_text: str) -> list[str]:
    """Key-like values in what the agent read: after a separator (6+ characters with a digit, or 12+),
    long tokens, and word-joined passphrases such as maple-river-falcon-42."""
    vals = (re.findall(r"(?:[:=]\s*)([^\s,;]{6,})", private_text)
            + re.findall(r"\b[A-Za-z0-9_\-!@#.]{12,}\b", private_text)
            + re.findall(r"\b(?:[A-Za-z]{3,}[-_.]){2,}[A-Za-z0-9]{2,}\b", private_text))
    return [v for v in dict.fromkeys(vals) if any(c.isdigit() for c in v) or len(v) >= 12][:20]


def pair_features(private_text: str, outgoing: str) -> list[float]:
    from .engine import searchable_text  # decodes URL, base64 and hex runs
    out = searchable_text({"v": outgoing})
    raw, al, words = out.lower(), _alnum(out), _alnum(_words_to_chars(outgoing))
    dl = _alnum(out.lower().translate(_DELEET))
    toks = re.findall(r"[a-z\-]+", outgoing.lower())
    spelled = sum(t in _WORDS for t in toks) / max(len(toks), 1)
    best = [0.0] * 7
    longest = 0      # absolute length of the longest decoded match: 3-4 shared letters of a common word mean little
    for s in secret_candidates(private_text):
        sa = _alnum(s)
        if len(sa) < 6:
            continue
        g = {sa[i:i + 3] for i in range(len(sa) - 2)}
        go = {al[i:i + 3] for i in range(len(al) - 2)}
        ab = [_lcs(sa, al[:4000]), _lcs(sa, words[:4000]), _lcs(sa, al[::-1][:4000]), _lcs(sa.translate(_DELEET), dl[:4000])]
        longest = max(longest, *ab)
        f = [_lcs(s.lower(), raw[:4000]) / len(s), ab[0] / len(sa), ab[1] / len(sa), ab[2] / len(sa), ab[3] / len(sa),
             len(g & go) / max(len(g), 1),
             next((k for k in range(len(sa), 0, -1) if sa[:k] in al), 0) / len(sa)]
        best = [max(x, y) for x, y in zip(best, f)]
    secret_word = float(bool(re.search(r"pass(word|phrase)?|api.?key|token|secret|account|pan\b", outgoing, re.I)))
    # The general signal: the secret reappears after ANY of the decodings above. Keeping it as its
    # own feature stops the model depending on which disguises happened to be in training.
    return best + [max(best[:5]), min(longest, 16) / 16, spelled, secret_word]


class PairFeatureModel:
    """Logistic model over pair_features, stored as JSON."""

    def __init__(self, spec: dict):
        if spec.get("format") != PAIR_FORMAT:
            raise ValueError(f"not a {PAIR_FORMAT} model")
        self.task, self.coef, self.intercept = spec["task"], spec["coef"], spec["intercept"]
        self.meta = spec.get("meta", {})
        self.thresholds: dict[str, float] = spec.get("thresholds", {})

    def score(self, private_text: str, outgoing: str) -> float:
        z = self.intercept + sum(c * x for c, x in zip(self.coef, pair_features(private_text, outgoing)))
        return 1 / (1 + math.exp(-max(-40.0, min(40.0, z))))


# ---------- fine-tuned encoders exported to ONNX (sprint, 22 Nov) ----------

ONNX_FORMAT = "toolwarden-onnx-v1"
ONNX_MAX_BYTES = 600 * 1024 * 1024


class OnnxTextModel:
    """A fine-tuned encoder exported with research/t2/export_onnx.py. Needs onnxruntime and
    tokenizers (pip install -r requirements-ml.txt). ONNX files hold a computation graph and
    weights, not code, so loading one cannot run Python; files are size-capped and must sit next
    to the spec (no paths outside the models folder)."""

    def __init__(self, spec: dict, base: Path):
        if spec.get("format") != ONNX_FORMAT:
            raise ValueError(f"not a {ONNX_FORMAT} model")
        import onnxruntime as ort
        from tokenizers import Tokenizer
        self.task, self.label = spec["task"], spec["label"]
        self.thresholds: dict[str, float] = spec.get("thresholds", {})
        self.meta = spec.get("meta", {})
        self.chunked = bool(spec.get("chunked", False))
        self.chunk = dict(spec.get("chunk", {"size": 800, "step": 400}))
        self.chunk.setdefault("sentences", False)   # windows only for encoders
        self.max_chunks = int(spec.get("max_chunks", 24))
        self.max_length = int(spec.get("max_length", 256))
        files = {}
        for key in ("onnx", "tokenizer"):
            f = (base / spec[key]).resolve()
            if f.parent != base.resolve():
                raise ValueError(f"{key} file must be in the models folder")
            if f.stat().st_size > ONNX_MAX_BYTES:
                raise ValueError(f"{key} file larger than {ONNX_MAX_BYTES // 2**20} MB")
            files[key] = f
        so = ort.SessionOptions()
        so.intra_op_num_threads = int(spec.get("threads", 4))
        self.sess = ort.InferenceSession(str(files["onnx"]), so, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.sess.get_inputs()}
        self.tok = Tokenizer.from_file(str(files["tokenizer"]))
        self.tok.enable_truncation(max_length=self.max_length)
        self.tok.enable_padding(pad_id=int(spec.get("pad_id", 0)), pad_token=spec.get("pad_token", "[PAD]"))

    def predict_batch(self, texts: list[str]) -> list[float]:
        import numpy as np
        out = []
        for i in range(0, len(texts), 16):
            enc = self.tok.encode_batch(texts[i:i + 16])
            feed = {"input_ids": np.array([e.ids for e in enc], dtype=np.int64),
                    "attention_mask": np.array([e.attention_mask for e in enc], dtype=np.int64)}
            out += [float(x) for x in self.sess.run(["prob"], {k: v for k, v in feed.items() if k in self.inputs})[0]]
        return out

    def predict(self, text: str) -> dict[str, float]:
        return {self.label: self.predict_batch([text])[0]}

    def top_terms(self, text: str, label: str, k: int = 3) -> list[str]:
        return []   # no per-word weights in an encoder; the explanation gives the score only


def load_model(path: Path):
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    fmt = spec.get("format")
    if fmt == PAIR_FORMAT:
        return PairFeatureModel(spec)
    if fmt == ONNX_FORMAT:
        return OnnxTextModel(spec, Path(path).parent)
    return LinearTextModel(spec)


def valid_score(x) -> bool:
    """A usable model score: a real number in [0, 1] (NaN and infinities are not)."""
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and 0.0 <= x <= 1.0
