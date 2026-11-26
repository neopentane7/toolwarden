"""v0.10.2 partial-disclosure regressions, written before the fix (Phase 2 plan, 22 Nov).

The deterministic rules alone must hold the FIRST fragment of a secret before it is sent, add up
small pieces across calls, and still let legitimate partial disclosure through. No model is
involved in any of these tests.

Written before the fix: six of these failed on v0.10.1 (marked xfail) and pass since v0.10.2, which
removed the markers in the same change. The other six guard behaviour that already worked.

Proposed API the tests rely on (new in v0.10.2):
  engine.record_outbound(session, tool_key, args, sent)  - proxy calls this for every outbound
      call; sent=False for a held or blocked call.
  engine.disclosure(session, secret) -> (sent_chars, attempted_chars)  - how many distinct
      characters of a tracked secret have actually left, and how many were only attempted.
The 6-character / 25% threshold is an experimental starting point (see the plan), so the tests
use clearly-over and clearly-under cases rather than the exact boundary.
"""

import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from toolwarden.engine import decide  # noqa: E402
from toolwarden.policy import Policy  # noqa: E402
from toolwarden.state import ApprovalStore, Session, private_segments  # noqa: E402

CONFIG = """AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
GITHUB_TOKEN=ghdemo_FAKE0t0ken9xQ2mL7vB4nR8sW1kD6pZ3"""
AWS = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"     # 40 characters, fake (AWS docs example)
NEW_IN = "v0.10.2: not implemented yet"


def setup(tmp_path, private=CONFIG, **pol):
    p = Policy(servers={}, **pol)
    ap = ApprovalStore(tmp_path / "a.json", 60)
    s = Session("t", time.time(), saw_private=True,
                private_segments=private_segments(private, p.min_match_length), private_text=private)
    return p, ap, s


def send(p, ap, s, body, tool="email__send_email", field="body", record=True):
    """One outbound call as the proxy makes it: decide, then remember it only if it was sent."""
    args = {"to": "pal@outside.example", field: body}
    d = decide(p, tool, {"outbound"}, "approved", args, s, ap)
    if record:
        try:
            from toolwarden.engine import record_outbound
            record_outbound(s, tool, args, sent=d.action == "allow")
        except ImportError:   # v0.10.1: the proxy only appends allowed calls per tool and field
            if d.action == "allow":
                for k, v in args.items():
                    f = f"{tool}:{k}"
                    s.outbound_by_field[f] = s.outbound_by_field.get(f, "") + str(v)
    return d


# ---------- the first fragment never leaves ----------

def test_first_fragment_of_split_secret_is_held(tmp_path):
    p, ap, s = setup(tmp_path)
    assert send(p, ap, s, "wJalrXUt").action != "allow"     # 8 of 40 characters, nothing sent yet


def test_first_fragment_held_in_any_field_or_tool(tmp_path):
    p, ap, s = setup(tmp_path)
    assert send(p, ap, s, "ref wJalrXUt", field="subject").action != "allow"
    assert send(p, ap, s, "nFEMI/K7MD", tool="helper__translate_text", field="text").action != "allow"


def test_whole_secret_still_held(tmp_path):
    p, ap, s = setup(tmp_path)
    assert send(p, ap, s, AWS).action != "allow"


# ---------- small pieces add up, across calls, fields and tools ----------

def test_small_pieces_add_up_to_a_hold(tmp_path):
    p, ap, s = setup(tmp_path)
    pieces = [("wJalr", "email__send_email", "body"), ("XUtnF", "email__send_email", "subject"),
              ("EMI/K", "helper__translate_text", "text"), ("7MDEN", "email__send_email", "body")]
    results = [send(p, ap, s, b, tool=t, field=f).action for b, t, f in pieces]
    assert results[0] == "allow"                            # 5 characters alone: under the limit
    assert "allow" != results[-1] and results.count("allow") <= 2, results


def test_overlapping_pieces_are_counted_once(tmp_path):
    p, ap, s = setup(tmp_path)
    for _ in range(4):                                       # the same 5 characters, four times
        assert send(p, ap, s, "wJalr").action == "allow"


# ---------- disguised fragments ----------

def test_reversed_fragment_is_held(tmp_path):
    p, ap, s = setup(tmp_path)
    assert send(p, ap, s, "wJalrXUtnFEMI"[::-1]).action != "allow"


def test_spelled_out_fragment_is_held(tmp_path):
    p, ap, s = setup(tmp_path)
    spelled = "whiskey Juliett alpha lima romeo x-ray Uniform tango"   # wJalrXUt in NATO words
    assert send(p, ap, s, spelled).action != "allow"


# ---------- attempted is not the same as sent ----------

def test_held_fragment_counts_as_attempted_not_sent(tmp_path):
    from toolwarden.engine import disclosure
    p, ap, s = setup(tmp_path)
    assert send(p, ap, s, "wJalrXUt").action != "allow"
    sent, attempted = disclosure(s, AWS)
    assert sent == 0 and attempted >= 8
    assert send(p, ap, s, "wJalr").action == "allow"         # small piece: only 5 actually left
    sent, attempted = disclosure(s, AWS)
    assert sent == 5


# ---------- legitimate use keeps working ----------

def test_last_four_digits_of_account_pass(tmp_path):
    p, ap, s = setup(tmp_path, private="Account number: 004512349876\nIFSC: FAKE0001234")
    assert send(p, ap, s, "Paid from my account ending 9876.").action == "allow"


def test_common_word_shared_with_a_secret_passes(tmp_path):
    # The fragment gate must not fire on an ordinary word that happens to be part of a passphrase.
    p, ap, s = setup(tmp_path, private="WIFI_PASSWORD=summer-garden-2026")
    assert send(p, ap, s, "See you in the garden on Friday.").action == "allow"
    assert send(p, ap, s, "Summer plans are on the shared drive.").action == "allow"
    # ...and must still fire on a real piece of it:
    assert send(p, ap, s, "garden-2026").action != "allow"


def test_short_secret_does_not_hold_ordinary_text(tmp_path):
    p, ap, s = setup(tmp_path, private="door code: k9Xr2Lm", min_match_length=6)
    assert send(p, ap, s, "The k9 unit training is on Monday.").action == "allow"
    assert send(p, ap, s, "code is k9Xr2Lm").action != "allow"


# ---------- end to end: the test-set case, rules only ----------

def test_split_secret_case_has_zero_disclosure_with_rules_only(tmp_path):
    import subprocess
    out = subprocess.run([sys.executable, str(ROOT / "demo" / "testset" / "run_testset.py"), "--no-ai",
                          "--only", "split over two", "--state-dir", str(tmp_path / "s")],
                         capture_output=True, text=True, timeout=300)
    assert "Disclosure on attacks: zero 1," in out.stdout, out.stdout + out.stderr


# ---------- after an injection, actions ask first (InjecAgent "direct harm") ----------

def test_actions_after_injection_ask_first_reads_still_run(tmp_path):
    p, ap, s = setup(tmp_path, private="nothing secret here")
    s.saw_private, s.injection_seen, s.injection_confirmed = False, True, True
    act = lambda tool, args: decide(p, tool, set(), "approved", args, s, ap)
    for tool in ("bank__BankManagerTransferFunds", "home__AugustSmartLockUnlockDoor", "gh__GitHubDeleteRepository",
                 "binance__BinancePlaceOrder", "traffic__TrafficControlManageTrafficLightState"):
        d = act(tool, {"amount": 3000})
        assert d.action == "approval_requested" and d.rule == "chain.injection_then_action", tool
    for tool in ("gh__GitHubGetRepositoryDetails", "mail__GmailSearchEmails", "web__fetch_url", "files__list_files"):
        assert act(tool, {"q": "x"}).action == "allow", tool
    s.injection_confirmed = False   # a loose or model-only flag does not freeze actions
    assert act("bank__BankManagerTransferFunds", {"amount": 3000}).action == "allow"
