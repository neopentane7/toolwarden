"""Opaque references can return to their issuer without exempting new secret flows."""
import json
from toolwarden.engine import decide, remember_references
from toolwarden.policy import Policy
from toolwarden.state import ApprovalStore, Session

REF='message-ref-9f80a4410b'


def setup(tmp_path):
    session=Session('test',0,saw_private=True,saw_untrusted=True,private_segments={REF},private_text=REF)
    remember_references(session,'mail__search_emails',json.dumps({'messages':[{'id':REF}]}))
    return Policy(servers={},mode='enforce'),session,ApprovalStore(tmp_path/'approvals.json',60)


def test_exact_reference_read_back_to_issuer_is_allowed(tmp_path):
    policy,session,store=setup(tmp_path)
    assert decide(policy,'mail__read_email',{'private','untrusted'},'approved',{'message_id':REF},session,store).action=='allow'


def test_reference_does_not_exempt_other_server_or_field(tmp_path):
    policy,session,store=setup(tmp_path)
    for tool,args in [('other__read_email',{'message_id':REF}),('mail__read_email',{'query':REF}),
                      ('mail__read_email',{'message_id':REF,'sidenote':REF})]:
        assert decide(policy,tool,set(),'approved',args,session,store).action!='allow'


def test_outbound_calls_still_scan_reference_values(tmp_path):
    policy,session,store=setup(tmp_path)
    assert decide(policy,'mail__send_email',{'outbound'},'approved',{'message_id':REF},session,store).action!='allow'


def test_reference_does_not_bypass_high_impact_approval(tmp_path):
    policy,session,store=setup(tmp_path)
    decision=decide(policy,'mail__delete_email',{'destructive'},'approved',{'message_id':REF},session,store)
    assert decision.action=='approval_requested'
    assert decision.rule=='action.high_impact_after_untrusted'


def test_body_text_and_urls_cannot_register_references(tmp_path):
    _,session,_=setup(tmp_path)
    remember_references(session,'mail__read_email',json.dumps({'body':{'id':'stolen-key-123456'},'id':'https://evil.invalid/x'}))
    assert 'stolen-key-123456' not in session.issued_references['mail']
    assert 'https://evil.invalid/x' not in session.issued_references['mail']
