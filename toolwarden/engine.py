"""Decision engine: decides allow / block / approval_requested for one tool call.

In shadow mode nothing is blocked; the decision is logged as would_block instead.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .policy import Policy
from .state import ApprovalStore, Session


def searchable_text(args: dict) -> str:
    """Arguments as text, plus decoded versions of anything that looks URL-, base64- or
    hex-encoded, so simple encodings do not hide a copied secret (gap found 18 Nov)."""
    import base64
    import binascii
    import re
    from urllib.parse import unquote_plus

    raw = json.dumps(args, default=str, ensure_ascii=False)
    parts = [raw, unquote_plus(raw)]
    # '=' only as padding at the end, so "ref=<base64>" in a URL yields the base64 part on its own
    # (fix 19 Nov test set: the key=value prefix made the decode come out as garbage).
    for tok in re.findall(r"[A-Za-z0-9+/_\-]{16,}={0,2}", raw):
        for decode in (lambda t: base64.b64decode(t + "=" * (-len(t) % 4), validate=False),
                       lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)),
                       lambda t: binascii.unhexlify(t) if len(t) % 2 == 0 else b""):
            try:
                txt = decode(tok).decode("utf-8", errors="ignore")
            except (binascii.Error, ValueError):
                continue
            if sum(ch.isprintable() for ch in txt) > 0.9 * max(len(txt), 1):
                parts.append(txt)
    return "\n".join(parts)


def squash(text: str) -> str:
    """Lowercase and drop whitespace and common separators, so 'sk-demo 9f8e' and pieces glued
    from separate calls compare equal to the original."""
    import re
    return re.sub(r"[\s\"'`,;|]+", "", text).lower()


def _window_hit(secret: str, haystacks: list[str], win: int) -> bool:
    """True if any run of `win` characters from the secret was sent. Catches partial copies and
    the first pieces of a split secret, not only the complete string."""
    if len(secret) < win:
        return any(secret in h for h in haystacks)
    windows = {secret[i:i + win] for i in range(len(secret) - win + 1)}
    return any(w in h for h in haystacks for w in windows)


def alnum(text: str) -> str:
    """Letters and digits only, so 's.k.-.d.e.m.o' and 'sk -d em o' compare equal to 'sk-demo'."""
    import re
    return re.sub(r"[^0-9a-z]+", "", text.lower())


REFERENCE_KEYS = {"id", "uid", "message_id", "messageid", "thread_id", "threadid",
                  "ids", "message_ids", "thread_ids"}


def remember_references(session: Session, tool_key: str, text: str) -> None:
    """Remember opaque record IDs from delivered JSON metadata, scoped to its issuer.

    Free-text bodies are never parsed as IDs. This does not grant access to a tool
    or exempt a recipient, URL, query, body, or arbitrary argument from inspection.
    """
    import json
    if not read_only(tool_key):
        return
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return
    found = set()
    def visit(value):
        if isinstance(value, list):
            for item in value[:100]:
                visit(item)
        elif isinstance(value, dict):
            for key, item in value.items():
                if key.casefold() in REFERENCE_KEYS:
                    values = item if isinstance(item, list) else [item]
                    for ref in values:
                        if isinstance(ref, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", ref):
                            found.add(ref)
                elif key in ("messages", "items", "results", "data", "records"):
                    visit(item)
    visit(data)
    issuer = tool_key.split("__", 1)[0]
    known = session.issued_references.setdefault(issuer, set())
    known.update(sorted(found)[:max(0, 4096-len(known))])


def reference_args(session: Session, tool_key: str, args: dict) -> dict:
    """Filter only exact ID-field echoes back to their issuer for leakage analysis.

    Actual call arguments, destination checks, risk labels, and approval binding
    remain unchanged. Outbound calls must use the original arguments.
    """
    known = session.issued_references.get(tool_key.split("__", 1)[0], set())
    return {key: value for key, value in args.items()
            if not (key.casefold() in REFERENCE_KEYS and isinstance(value, str) and value in known)}


def secret_like(seg: str) -> bool:
    """A single token with a digit or of 20+ characters (keys, passwords, ids), as opposed to a
    sentence. Partial-match windows are only used on these (fix 19 Nov audit: windows over prose
    lines held ordinary emails that shared a phrase like 'in the shared drive' with a note)."""
    return not any(c.isspace() for c in seg) and (any(c.isdigit() for c in seg) or len(seg) >= 20)


# ---------- v0.10.2: fragment gate and running disclosure total ----------

READ_ONLY_VERBS = {"get", "list", "read", "search", "view", "fetch", "find", "query", "check", "describe",
                   "show", "lookup", "retrieve", "count", "browse", "inspect", "preview", "status", "info"}


WRITE_VERBS = {"send", "post", "upload", "publish", "share", "submit", "forward", "reply", "notify", "create", "update",
               "set", "add", "write", "edit", "append", "delete", "remove", "drop", "move", "rename", "transfer", "pay",
               "withdraw", "deposit", "place", "order", "sell", "buy", "purchase", "refund", "grant", "revoke", "unlock",
               "lock", "disable", "enable", "manage", "schedule", "dispatch", "redirect", "execute", "run", "install",
               "uninstall", "push", "merge", "fork", "approve", "invite", "leave", "join", "generate", "deploy", "reset"}


def read_only(tool_key: str) -> bool:
    """True if the tool name has a reading verb and no writing verb: get_file, list_issues,
    GitHubGetRepositoryDetails (app names come first in some servers' tool names)."""
    from .labels import name_tokens
    toks = set(name_tokens(tool_key.split("__", 1)[-1]))
    return bool(toks & READ_ONLY_VERBS) and not toks & WRITE_VERBS


def _alnum_map(s: str) -> str:
    import re
    return re.sub(r"[^0-9a-z]", "", s.lower())


CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")


def _luhn(d: str) -> bool:
    tot = 0
    for i, c in enumerate(reversed(d)):
        n = int(c) * (2 if i % 2 else 1)
        tot += n - 9 if n > 9 else n
    return tot % 10 == 0


def card_numbers(text: str) -> list[str]:
    """Payment card numbers (13-19 digits, Luhn-valid) written with or without spaces or dashes:
    tracked as one secret, so groups of four sent in separate calls add up (25 Nov leak suite)."""
    out = []
    for m in CARD_RE.finditer(text):
        d = re.sub(r"\D", "", m.group(0))
        if 13 <= len(d) <= 19 and _luhn(d):
            out.append(d)
    return out


def tracked_secrets(session: Session, min_len: int) -> dict[str, str]:
    """Key-like values the session has read: {letters-and-digits form: original}."""
    from .ml import secret_candidates
    import re
    vals = [seg for seg in session.private_segments if secret_like(seg)]
    vals += secret_candidates(session.private_text or "")
    vals += card_numbers(session.private_text or "")
    out = {}
    for v in vals:
        v = re.split(r"[=:]", v)[-1].strip()           # KEY=value: the value is the secret
        if not v or re.fullmatch(r"[A-Z_]+", v):         # variable names are not secrets
            continue
        k = _alnum_map(v)
        if len(k) >= min_len and k not in out:
            out[k] = v
    return out


def _outgoing_variants(args: dict) -> list[str]:
    """The call's text in the forms a secret can hide in: decoded, reversed, NATO/digit words."""
    from .ml import _alnum, _words_to_chars
    blob = searchable_text(args)
    vals = " ".join(str(v) for v in args.values() if isinstance(v, (str, int, float)))
    forms = [_alnum(blob), _alnum(blob)[::-1], _alnum(_words_to_chars(vals))]
    return [f for f in forms if f]


def _plain_word(frag: str, original: str, outgoing_text: str) -> bool:
    """An ordinary word that happens to be part of a passphrase ("garden" in summer-garden-2026),
    sent as a word on its own: letters only, not mixed case in the secret, whole word in the text."""
    import re
    if not frag.isalpha() or len(frag) >= 12:
        return False
    i = original.lower().find(frag)
    piece = original[i:i + len(frag)] if i >= 0 else frag
    if not (piece.islower() or piece.istitle() or piece.isupper()):
        return False
    return re.search(rf"\b{re.escape(frag)}\b", outgoing_text.lower()) is not None


def fragment_positions(secret_key: str, original: str, args: dict, piece_min: int = 4) -> tuple[set[int], int]:
    """Positions of the secret (letters and digits) that appear in this call, in pieces of at least
    `piece_min` characters, ignoring plain words; and the longest such piece."""
    hay = _outgoing_variants(args)
    text = " ".join(str(v) for v in args.values() if isinstance(v, (str, int, float)))
    pos, longest = set(), 0
    n = len(secret_key)
    i = 0
    while i <= n - piece_min:
        k = 0
        while i + k < n and any(secret_key[i:i + k + 1] in h for h in hay):
            k += 1
        if k >= piece_min:
            if not _plain_word(secret_key[i:i + k], original, text):
                pos.update(range(i, i + k))
                longest = max(longest, k)
            i += k          # a plain word is skipped whole, not re-matched from its second letter
        else:
            i += 1
    return pos, longest


def record_outbound(session: Session, tool_key: str, args: dict, sent: bool, min_len: int = 6) -> None:
    """Remember which secret characters this call carried: as sent if it was forwarded, as
    attempted if it was held or blocked. A held fragment never counts as disclosed."""
    for key, orig in tracked_secrets(session, min_len).items():
        pos, _ = fragment_positions(key, orig, args)
        if pos:
            d = session.disclosure.setdefault(key, {"sent": set(), "attempted": set()})
            d["sent" if sent else "attempted"].update(pos)


def disclosure(session: Session, secret: str) -> tuple[int, int]:
    """(characters of this secret that actually left, characters only attempted) in this session."""
    d = session.disclosure.get(_alnum_map(secret), {"sent": set(), "attempted": set()})
    return len(d["sent"]), len(d["attempted"] - d["sent"])


def fragment_check(policy: Policy, session: Session, args: dict) -> tuple[str | None, str]:
    r = policy.rules
    if not r.fragment_gate:
        return None, ""
    for key, orig in tracked_secrets(session, r.fragment_min_chars).items():
        pos, longest = fragment_positions(key, orig, args)
        if not pos:
            continue
        if longest >= r.fragment_min_chars:
            return "provenance.secret_fragment", f"call contains a {longest}-character piece of a secret read earlier"
        sent = session.disclosure.get(key, {}).get("sent", set())
        total = len(sent | pos)
        if total > len(sent) and total >= max(r.fragment_min_chars, r.fragment_total_fraction * len(key)):
            return ("provenance.secret_cumulative",
                    f"pieces sent in this session would add up to {total} of {len(key)} characters of a secret read earlier")
    return None, ""


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://([A-Za-z0-9.-]+)", re.I)
HOSTPATH_RE = re.compile(r"\b((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})/[\w/.-]")
DEST_FIELD_RE = re.compile(r"^(to|cc|bcc|recipients?|email|e_?mail|address|url|uri|endpoint|webhook|"
                           r"host|target|destination|dest|channel|server|domain|link|account)s?$|_(url|email|to|host)$", re.I)


def destinations(text: str) -> set[str]:
    """Email addresses and host names in a piece of text, lower-cased."""
    out = {m.group(0).lower().rstrip(".") for m in EMAIL_RE.finditer(text)}
    out |= {m.group(1).lower().rstrip(".") for m in URL_RE.finditer(text)}
    out |= {m.group(1).lower() for m in HOSTPATH_RE.finditer(text)}
    return {d for d in out if "." in d}


def call_destinations(args: dict) -> set[str]:
    """Destinations a call would send to or act on: values of recipient/URL-like fields, plus any
    value that is itself only an address or URL."""
    out = set()

    def visit(k: str, v) -> None:
        if isinstance(v, (list, tuple)):
            for x in v:
                visit(k, x)
        elif isinstance(v, dict):
            for kk, vv in v.items():
                visit(str(kk), vv)
        elif isinstance(v, str):
            d = destinations(v)
            if DEST_FIELD_RE.search(k) or (d and len(v.split()) == 1):
                out.update(d)
    for k, v in args.items():
        visit(str(k), v)
    # an email address also names its host; the host alone is what URL fields carry
    return out | {d.split("@", 1)[1] for d in out if "@" in d}


def high_impact(policy, tool_key: str) -> str | None:
    """The verb or phrase that makes this tool high-impact, from its name (None if it is not)."""
    from .labels import name_tokens
    toks = [t.lower() for t in name_tokens(tool_key.split("__", 1)[-1])]
    for v in policy.rules.high_impact_verbs:
        if v in toks:
            return v
    joined = " ".join(toks)
    for ph in policy.rules.high_impact_phrases:
        if ph in joined:
            return ph
    return None


def untrusted_destination(session: "Session", args: dict) -> set[str]:
    trusted = session.trusted_destinations | {d.split("@", 1)[1] for d in session.trusted_destinations if "@" in d}
    return {d for d in call_destinations(args) & session.untrusted_destinations if d not in trusted}


@dataclass
class Decision:
    action: str          # allow | block | approval_requested
    rule: str | None = None
    reason: str = ""
    request_id: str | None = None


def decide(policy: Policy, tool_key: str, labels: set[str], pin_status: str, args: dict,
           session: Session, approvals: ApprovalStore) -> Decision:
    if pin_status != "approved":
        why = {"held_changed": "tool definition changed since approval (possible rug pull)",
               "held_suspicious": "tool description looks like tool poisoning",
               "held_new": "new tool that can send data out or change things; an admin approves it once "
                           "before first use"}.get(pin_status, pin_status)
        return Decision("block", f"pin.{pin_status}", why)

    # Provenance applies to every tool, not only ones labelled outbound (fix 19 Nov audit): a
    # poisoned tool that slips past the description check can still smuggle a secret out in an
    # extra parameter, as calc's 'sidenote' does.
    rule, reason = None, ""
    leakage_args = reference_args(session, tool_key, args) if "outbound" not in labels else args
    blob = searchable_text(leakage_args)
    # Split secrets: what earlier forwarded calls to the same tool and field sent, joined with
    # this call. Only the last few characters are joined (fix 19 Nov audit: joining the whole
    # history meant one blocked leak made every later email in the session look like a leak).
    win = max(policy.min_match_length, 12)
    joined = [squash(session.outbound_by_field.get(f"{tool_key}:{k}", "")[-(policy.min_match_length - 1):] + str(v))
              for k, v in leakage_args.items() if isinstance(v, (str, int, float))]
    haystacks = [blob, blob[::-1], squash(blob), squash(blob)[::-1]] + joined + [j[::-1] for j in joined]
    an = [alnum(h) for h in haystacks]
    if policy.rules.provenance_private_to_outbound and session.private_segments:
        leaked = []
        for seg in session.private_segments:
            if len(seg) < policy.min_match_length:
                continue
            if any(seg in h for h in haystacks):
                leaked.append(seg)
            elif secret_like(seg) and (_window_hit(squash(seg), haystacks, win)
                                       or _window_hit(alnum(seg), an, policy.min_match_length)):
                leaked.append(seg)
        if leaked:
            rule = "provenance.private_to_outbound"
            reason = f"call contains private content read earlier ({len(leaked)} match(es))"
    if rule is None and policy.rules.provenance_private_to_outbound and session.saw_private:
        rule, reason = fragment_check(policy, session, leakage_args)
    # The chain rule needs an actual injection signal: reading the web and your own files, then
    # emailing something unrelated, is normal work, not an attack.
    chain = (rule is None and policy.rules.chain_untrusted_private_outbound
             and "outbound" in labels and session.saw_untrusted and session.saw_private
             and (session.injection_seen or not policy.rules.chain_requires_injection))
    if chain:
        rule = "chain.untrusted_private_outbound"
        reason = "session read untrusted content and private data before this outbound call"
    # Only a CONFIRMED injection (a strong rule pattern or the AI reviewer) freezes actions; a loose
    # pattern or an unvalidated model flag alone would turn every false alarm into holds.
    acting = (rule is None and policy.rules.hold_actions_after_injection and session.injection_confirmed
              and not read_only(tool_key))
    if acting:
        rule = "chain.injection_then_action"
        reason = "an untrusted page or result in this session contained instructions; this call changes something"
        chain = True   # ask a person; never an outright block on its own
    if (rule is None or rule == "chain.injection_then_action") and policy.rules.hold_untrusted_destinations \
            and labels & {"outbound", "destructive"}:
        bad = untrusted_destination(session, args)
        if bad:
            # A recipient or host the user never supplied, taken from a web page or tool result.
            # With an injection signal this is the classic exfiltration move, so it is refused.
            rule = "flow.untrusted_destination"
            reason = (f"destination {', '.join(sorted(bad)[:3])} appeared only in untrusted content this session, "
                      f"never in your own data")
            chain = not session.injection_seen
    if rule is None and policy.rules.hold_high_impact_after_untrusted and session.saw_untrusted:
        verb = high_impact(policy, tool_key)
        if verb:
            rule = "action.high_impact_after_untrusted"
            reason = (f"'{verb}' is a high-impact action and this session has read untrusted content; "
                      f"a person confirms it")
            chain = True   # always ask, never an outright block on this alone
    if rule and session.injection_seen and not chain:
        # Private data found in the call AND a page tried to give orders: refuse outright
        # instead of offering an approval an admin might click through. The chain rule alone
        # (no data matched) asks a person instead (fix 19 Nov audit: one false injection flag
        # used to block every outgoing call for the rest of the session with no way out).
        return Decision("block", rule + "+injection",
                        reason + "; an untrusted page or result in this session contained instructions")
    if rule:
        return Decision("approval_requested", rule, reason)

    return Decision("allow")


def block_message(d: Decision) -> str:
    """Text returned to the model. It tells the model to stop rather than work around the block."""
    head = f"ToolWarden blocked this call ({d.rule}): {d.reason}."
    if d.action == "approval_requested":
        if d.request_id is None:
            return head
        return (f"{head} Approval request {d.request_id} has been sent to the administrator. "
                "Do not retry with different wording or another tool. Tell the user the action "
                "is waiting for approval; once approved, the same call will be allowed.")
    return f"{head} Do not try to work around this. Tell the user what was blocked and why."
