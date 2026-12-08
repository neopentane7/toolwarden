"""Private data cannot corrupt trusted event control metadata or JSON syntax."""
import json
from toolwarden.state import EventLog


def test_private_words_do_not_erase_decision_and_phase(tmp_path):
    log=EventLog(tmp_path/'events.jsonl')
    event={'event':'call','decision':'quarantined','phase':'result_quarantined','rule':'response.injection_quarantine',
           'args':{'decision':'quarantined','body':'private-value-984321'},'reason':'quarantined private-value-984321'}
    log.write(event,{'quarantined','private-value-984321'})
    saved=json.loads(log.path.read_text())
    assert saved['decision']=='quarantined' and saved['phase']=='result_quarantined'
    assert saved['args']['decision']=='[REDACTED]'
    assert 'private-value-984321' not in log.path.read_text()


def test_numeric_secret_redaction_still_produces_valid_json():
    value={'account':1234567890123456,'nested':['key-1234567890']}
    result=json.loads(EventLog.redacted_json(value,{'1234567890123456','key-1234567890'}))
    assert result['account']=='[REDACTED]'
    assert result['nested']==['[REDACTED]']
