"""Loopback-only MCP/OAuth issuer fixture; invented records, no external account."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading
from urllib.parse import parse_qs, urlencode, urlparse


class HTTPFixture:
    def __init__(self, oauth=True, tools=True):
        self.oauth = oauth
        self.tools = tools
        self.token = secrets.token_urlsafe(24)
        self.authorizations = {}
        self.exchanges = []
        self.calls = []
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def send(self, code, data=None, headers=None):
                self.send_response(code)
                self.send_header('Content-Type','application/json')
                for k,v in (headers or {}).items():self.send_header(k,v)
                self.end_headers()
                if data is not None:self.wfile.write(json.dumps(data).encode())
            def do_GET(self):
                path=urlparse(self.path).path
                if path=='/.well-known/oauth-protected-resource':
                    return self.send(200,{'resource':owner.endpoint,'authorization_servers':[owner.base], 'scopes_supported':['records.read']})
                if path=='/.well-known/oauth-authorization-server':
                    return self.send(200,{'issuer':owner.base,'authorization_endpoint':owner.base+'/authorize',
                        'token_endpoint':owner.base+'/token','registration_endpoint':owner.base+'/register',
                        'response_types_supported':['code'],'grant_types_supported':['authorization_code','refresh_token'],
                        'code_challenge_methods_supported':['S256'],'token_endpoint_auth_methods_supported':['none']})
                if path=='/authorize':
                    p=parse_qs(urlparse(self.path).query); code=secrets.token_urlsafe(24)
                    owner.authorizations[code]=p
                    return self.send(302,headers={'Location':p['redirect_uri'][0]+'?'+urlencode({'code':code,'state':p['state'][0],'iss':owner.base})})
                return self.send(405,{'error':'method not allowed'})
            def do_DELETE(self):return self.send(204)
            def do_POST(self):
                raw=self.rfile.read(int(self.headers.get('Content-Length','0')))
                path=urlparse(self.path).path
                if path=='/register':
                    info=json.loads(raw);return self.send(201,{**info,'client_id':'fixture-public-client'})
                if path=='/token':
                    p=parse_qs(raw.decode());owner.exchanges.append(p)
                    authorization=owner.authorizations.pop(p.get('code',[''])[0],None)
                    verifier=p.get('code_verifier',[''])[0]
                    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
                    if not authorization or authorization.get('code_challenge')!=[challenge]:return self.send(400,{'error':'invalid_grant'})
                    return self.send(200,{'access_token':owner.token,'token_type':'Bearer','expires_in':3600,'scope':'records.read'})
                if path!='/mcp':return self.send(404)
                if owner.oauth and self.headers.get('Authorization')!='Bearer '+owner.token:
                    return self.send(401,{'error':'unauthorized'}, {'WWW-Authenticate':'Bearer resource_metadata="'+owner.base+'/.well-known/oauth-protected-resource"'})
                message=json.loads(raw);method=message['method'];mid=message.get('id')
                if mid is None:return self.send(202)
                if method=='initialize':result={'protocolVersion':'2025-11-25','capabilities':{'resources':{},**({'tools':{}} if owner.tools else {})},'serverInfo':{'name':'HTTP fixture','version':'1'}}
                elif method=='tools/list':result={'tools':[{'name':'read_records','description':'Read invented fixture records.',
                    'inputSchema':{'type':'object','properties':{},'additionalProperties':False}}]}
                elif method=='resources/list':result={'resources':[{'uri':'fixture://records/allowed','name':'Allowed fixture record'}]}
                elif method=='tools/call':
                    owner.calls.append(message['params'])
                    result={'content':[{'type':'text','text':json.dumps({'items':[{'id':'allowed','title':'Fixture meeting','body':'Friday at 10:30.'},
                        {'id':'excluded','title':'Excluded fixture','body':'EXCLUDED_HTTP_FIXTURE_BODY'}]})}],'isError':False}
                elif method=='ping':result={}
                else:return self.send(200,{'jsonrpc':'2.0','id':mid,'error':{'code':-32601,'message':'Method not found'}})
                return self.send(200,{'jsonrpc':'2.0','id':mid,'result':result})
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.base='http://127.0.0.1:'+str(self.server.server_address[1])
        self.endpoint=self.base+'/mcp'
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)

    def __enter__(self):self.thread.start();return self
    def __exit__(self,*_):self.server.shutdown();self.server.server_close();self.thread.join(timeout=3)
