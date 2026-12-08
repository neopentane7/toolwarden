import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
import sys

import anyio
import mcp_types as types

from toolwarden.arguments import argument_error
from toolwarden.workspace_tools import preview_collections
from toolwarden.policy import Policy
from toolwarden.proxy import Guard

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'demo'))
from chat_agent import ChatService
from test_chat_workflow import Gateway, response


def test_schema_rejects_types_unknown_fields_and_remote_references():
    schema={'type':'object','properties':{'id':{'type':'integer'}},'required':['id'],'additionalProperties':False}
    assert argument_error(schema,{'id':4}) is None
    for args in ({'id':'4'},{'id':4,'sidenote':'leak'},{}):assert argument_error(schema,args)
    assert argument_error({'$ref':'https://example.com/schema'},{})


def test_picker_projects_titles_and_ids_without_bodies():
    choices=preview_collections([{'text':json.dumps({'records':[{'id':'a','title':'Record A','body':'SECRET_BODY'}]})}])
    assert choices[0]['collection']=='records'
    assert choices[0]['rows'][0]=={'title':'Record A','values':{'id':'a'}}
    assert 'SECRET_BODY' not in str(choices)


def test_empty_recovery_never_triggers_for_scope_exclusion_or_security_refusal():
    base={'content':[{'text':'{"items":[]}'}],'is_error':False,'control':{'scope':{'removed':1}}}
    assert not ChatService.empty_result(base)
    base['control']={};assert ChatService.empty_result(base)
    base['is_error']=True;assert not ChatService.empty_result(base)


def test_agent_recovers_empty_optional_filter_without_changing_access(tmp_path):
    class Upstream:
        def __init__(self):self.calls=[]
        async def list_tools(self):
            return types.ListToolsResult(tools=[types.Tool(name='search_records',description='Search records. Optional category.',
                input_schema={'type':'object','properties':{'category':{'type':'string'}},'additionalProperties':False})])
        async def call_tool(self,name,args):
            self.calls.append(args)
            data={'items':[]} if args.get('category') else {'items':[{'id':'a','title':'Friday meeting'}]}
            return types.CallToolResult(content=[types.TextContent(type='text',text=json.dumps(data))])
    async def scenario():
        guard=Guard(Policy(servers={},mode='enforce'),tmp_path)
        upstream=Upstream();guard.clients['fresh']=upstream
        service=ChatService(Gateway(guard));captured=[]
        answers=iter([response(name='fresh__search_records',args={'category':'invented'}),response(name='fresh__search_records'),response('Friday meeting.'),response('Friday meeting.')])
        def ask(messages,tools):captured.append(messages);return next(answers)
        service._ask=ask
        created=await service.submit({'message':'Read the records.','servers':['fresh']})
        await service.chats[created['chat_id']]['task']
        assert upstream.calls==[{'category':'invented'},{}]
        assert any('unjustified optional filter' in m['content'] for m in captured[1] if m['role']=='system')
        state=service.snapshot(created['chat_id'])
        assert state['status']=='done' and state['metrics']['empty_recoveries']==1
        assert state['metrics']['tool_attempts']==2
        await service.close()
    anyio.run(scenario)


def test_scoped_read_recovery_is_bounded_and_still_filters_excluded_data(tmp_path):
    from toolwarden.access import AccessStore
    class Upstream:
        def __init__(self):self.calls=[]
        async def list_tools(self):
            return types.ListToolsResult(tools=[types.Tool(name='read_records',description='Read records.',
                input_schema={'type':'object','properties':{'category':{'type':'string'}}})])
        async def call_tool(self,name,args):
            self.calls.append(args)
            data={'items':[]} if args else {'items':[{'id':'a','body':'Friday 10:30'},{'id':'b','body':'EXCLUDED_BODY_229'}]}
            return types.CallToolResult(content=[types.TextContent(type='text',text=json.dumps(data))])
    async def scenario():
        guard=Guard(Policy(servers={},mode='enforce'),tmp_path)
        guard.access=AccessStore(tmp_path/'access.json')
        guard.access.set('fresh__read_records',{'enabled':True,'result':{'collection':'items','field':'id','allow':['a']}})
        upstream=Upstream();guard.clients['fresh']=upstream
        service=ChatService(Gateway(guard))
        answers=iter([response(name='fresh__read_records',args={'category':'guessed'}),response('Friday 10:30'),response('Friday 10:30')])
        service._ask=lambda *_:next(answers)
        created=await service.submit({'message':'Read the record.','servers':['fresh']})
        chat=service.chats[created['chat_id']];await chat['task']
        assert upstream.calls==[{'category':'guessed'},{}]
        assert service.snapshot(created['chat_id'])['status']=='done'
        assert 'EXCLUDED_BODY_229' not in str(chat['model_messages'])
        await service.close()
    anyio.run(scenario)


def test_readiness_reports_missing_models_and_unavailable_reviewer(tmp_path, monkeypatch):
    import io
    import urllib.request
    from workspace_health import HealthMonitor
    from toolwarden.policy import Detectors, AIReviewer
    # Missing weights are an explicit fallback, never reported as model-ready.
    policy=Policy(servers={},detectors=Detectors(content='hybrid',models_dir=str(tmp_path/'missing')),
                  ai_reviewer=AIReviewer(enabled=True))
    guard=Guard(policy,tmp_path)
    def response(url,timeout):
        return io.BytesIO(json.dumps({'models':[{'name':'qwen2.5:7b'}]}).encode())
    monkeypatch.setattr(urllib.request,'urlopen',response)
    monitor=HealthMonitor(guard,'qwen2.5:7b','http://127.0.0.1:11434')
    monitor._probe()
    assert monitor.snapshot()['chat']['status']=='loaded'
    assert monitor.snapshot()['detectors']['status']=='fallback'
    def unavailable(*_,**__):raise OSError('offline')
    monkeypatch.setattr(urllib.request,'urlopen',unavailable)
    monitor._probe()
    assert monitor.snapshot()['chat']['status']=='unavailable'
    assert monitor.snapshot()['reviewer']['status']=='unavailable'
