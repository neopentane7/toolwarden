import asyncio
import copy
import json
from pathlib import Path
import sys

import anyio
import mcp_types as types
import pytest

from toolwarden.compatibility import build_report, schema_support
from toolwarden.connections import ManagedConnection
from toolwarden.policy import Policy
from workspace_http_fixture import HTTPFixture


def tool(enabled=False, schema=None):
    return {'name':'example__read_records','server':'example','input_schema':schema or {'type':'object'},
            'definition_status':'approved','revision':'revision-1','access':{'enabled':enabled,'arguments':{},'result':None}}


def report(catalog,profile=None,proof=None):
    return build_report('example',{'status':'connected','transport':'http'},profile or {'protocol_version':'2025-11-25',
        'capabilities':{'tools':True,'resources':True,'prompts':True}},catalog,Policy(servers={},mode='enforce'),proof)


def test_report_is_explicit_about_optional_features_and_resource_only_sources():
    r=report([],{'capabilities':{'tools':False,'resources':True,'prompts':True}})
    assert r['status']=='limited' and r['counts']['ready']==0
    assert any('not imported' in w for w in r['warnings'])
    assert any('no callable tools' in w for w in r['warnings'])


def test_schema_coverage_and_reports_never_export_scope_values():
    assert schema_support({'type':'object'})=='supported'
    assert schema_support({'type':'not-a-type'})=='invalid schema'
    assert schema_support({'$ref':'https://example.com/private'})!='supported'
    t=tool(True);t['access']['arguments']={'message_id':['PRIVATE_RECORD_ID']}
    r=report([t])
    assert r['counts']['ready']==1
    assert 'PRIVATE_RECORD_ID' not in json.dumps(r)
    assert r['tools'][0]['argument_scope_fields']==['message_id']


def test_denial_evidence_expires_when_definition_or_grant_changes():
    t=tool();r=report([t]);proof={'passed':True,'catalog_digest':r['catalog_digest'],'tool':t['name']}
    assert report([t],proof=proof)['denial_probe']
    t['revision']='revision-2'
    assert report([t],proof=proof)['denial_probe'] is None
    t['revision']='revision-1';t['access']['enabled']=True
    assert report([t],proof=proof)['denial_probe'] is None


def test_tool_discovery_follows_pagination_and_rejects_cursor_cycles():
    class Client:
        def __init__(self,cycle=False):self.cycle=cycle;self.cursors=[]
        async def list_tools(self,**kwargs):
            self.cursors.append(kwargs.get('cursor'))
            return types.ListToolsResult(tools=[types.Tool(name='read_'+str(len(self.cursors)),input_schema={'type':'object'})],
                next_cursor='next' if len(self.cursors)==1 or self.cycle else None)
    async def scenario():
        connection=ManagedConnection({});connection.profile={'capabilities':{'tools':True}}
        client=Client();assert len((await connection._catalog(client)).tools)==2
        assert client.cursors==[None,'next']
        with pytest.raises(ValueError):await connection._catalog(Client(True))
    anyio.run(scenario)


def test_standard_report_and_denial_probe_execute_no_upstream_tool(tmp_path):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'demo'))
    from multi_server_frontend import GatewayClient
    async def scenario(fixture):
        gateway=GatewayClient(Policy(servers={},mode='enforce'),tmp_path)
        await gateway.start()
        try:
            await gateway._request('add',{'name':'example','transport':'http','url':fixture.endpoint})
            for _ in range(100):
                data=await gateway._request('tools',{})
                if data['servers'][0]['status']=='connected':break
                await asyncio.sleep(.03)
            discovered=await gateway._request('compatibility',{'server':'example'})
            assert discovered['protocol_version']=='2025-11-25'
            assert discovered['counts']['workspace_blocked']==1
            checked=await gateway._request('deny_probe',{'server':'example'})
            assert checked['denial_probe']['passed']
            assert checked['denial_probe']['rule']=='access.scope'
            assert fixture.calls==[]
            await gateway._request('access',{'tool':'example__read_records','rule':{'enabled':True}})
            with pytest.raises(ValueError):await gateway._request('deny_probe',{'server':'example'})
            assert fixture.calls==[]
        finally:await gateway.close()
    with HTTPFixture(oauth=False) as fixture:anyio.run(scenario,fixture)


def test_resource_only_server_connects_for_limited_discovery():
    async def scenario(fixture):
        connection=ManagedConnection({'transport':'http','url':fixture.endpoint})
        tools=await connection.start()
        assert tools.tools==[]
        assert connection.profile['capabilities']=={'tools':False,'resources':True,'prompts':False}
        assert (await connection.list_resources()).resources
        await connection.close()
    with HTTPFixture(oauth=False,tools=False) as fixture:anyio.run(scenario,fixture)
