import asyncio
import json
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlencode, urlparse
import urllib.request

import anyio
import pytest

from toolwarden.connections import ManagedConnection, MemoryTokens, OAuthBroker, checked_url
from workspace_http_fixture import HTTPFixture


@pytest.mark.parametrize('url',['http://external.example/mcp','https://user:secret@example.com/mcp','file:///tmp/token','https://example.com/mcp#secret'])
def test_bad_remote_endpoints_rejected(url):
    with pytest.raises(ValueError):checked_url(url)


def test_oauth_callback_rejects_wrong_state_expiry_and_reuse():
    async def scenario():
        broker=OAuthBroker();broker.base_url='http://127.0.0.1:9999'
        broker.create('fixture','https://example.com/mcp')
        fid,r=next(iter(broker.flows.items()));r['state']='expected'
        with pytest.raises(ValueError):broker.complete(fid,'code','wrong')
        broker.complete(fid,'code','expected')
        with pytest.raises(ValueError):broker.complete(fid,'code','expected')
        await asyncio.sleep(0)
        assert (await r['future']).code=='code'
        broker.create('other','https://example.com/mcp')
        fid,r=list(broker.flows.items())[-1];r.update(state='expected',expires=0)
        with pytest.raises(ValueError):broker.complete(fid,'code','expected')
        r['future'].cancel()
    anyio.run(scenario)


def test_real_streamable_http_and_oauth_pkce_flow(tmp_path):
    async def scenario(fixture):
        broker=OAuthBroker();broker.base_url='http://127.0.0.1:9999'
        connection=ManagedConnection({'transport':'http','url':fixture.endpoint,'auth':'oauth','scope':'records.read'},broker,'remote')
        starting=asyncio.create_task(connection.start())
        for _ in range(200):
            if broker.pending():break
            if starting.done():await starting
            await asyncio.sleep(.03)
        pending=broker.pending();assert pending and not starting.done()
        # Emulate the provider redirect, leaving real credentials and accounts out.
        request_url=pending[0]['url'];query=parse_qs(urlparse(request_url).query)
        assert query['code_challenge_method']==['S256'] and query['scope']==['records.read']
        code='test-authorization-code'
        fixture.authorizations[code]=query
        flow_id=urlparse(query['redirect_uri'][0]).path.rsplit('/',1)[-1]
        broker.complete(flow_id,code,query['state'][0],issuer=fixture.base)
        discovered=await asyncio.wait_for(starting,timeout=10)
        assert discovered.tools[0].name=='read_records'
        resources=await connection.list_resources();assert resources.resources[0].name=='Allowed fixture record'
        response=await connection.call_tool('read_records',{})
        assert not response.is_error and fixture.calls
        assert fixture.exchanges[0]['resource']==[fixture.endpoint]
        assert fixture.exchanges[0]['code_verifier']
        assert not list(tmp_path.iterdir()), 'OAuth tokens must stay memory-only'
        await connection.close()
    with HTTPFixture() as fixture:anyio.run(scenario,fixture)


def test_waiting_sign_in_does_not_block_gateway_operations(tmp_path):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'demo'))
    from multi_server_frontend import GatewayClient
    from toolwarden.policy import Policy
    async def scenario(fixture):
        gateway=GatewayClient(Policy(servers={},mode='enforce'),tmp_path)
        gateway.oauth.base_url='http://127.0.0.1:9999'
        await gateway.start()
        try:
            await gateway._request('add',{'name':'waiting','transport':'http','url':fixture.endpoint,'auth':'oauth'})
            state=await asyncio.wait_for(gateway._request('tools',{}),timeout=2)
            assert state['servers'][0]['status']=='connecting'
            assert state['tools']==[]
        finally:await gateway.close()
    with HTTPFixture() as fixture:anyio.run(scenario,fixture)


def test_disconnect_cancels_pending_sign_in_and_revokes_grants(tmp_path):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'demo'))
    from multi_server_frontend import GatewayClient
    from toolwarden.policy import Policy
    async def scenario(fixture):
        gateway=GatewayClient(Policy(servers={},mode='enforce'),tmp_path)
        gateway.oauth.base_url='http://127.0.0.1:9999'
        await gateway.start()
        try:
            gateway.guard.access.set('waiting__read_records',{'enabled':True})
            await gateway._request('add',{'name':'waiting','transport':'http','url':fixture.endpoint,'auth':'oauth'})
            state=await asyncio.wait_for(gateway._request('disconnect',{'server':'waiting'}),timeout=5)
            assert state['servers'][0]['status']=='disconnected'
            assert not gateway.guard.access.enabled('waiting__read_records')
            assert gateway.oauth.pending()==[]
        finally:await gateway.close()
    with HTTPFixture() as fixture:anyio.run(scenario,fixture)
