"""HTTP presentation decisions must use the Guard outcome, not words in data."""
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import urllib.request

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'demo'))
from multi_server_frontend import make_handler


def test_inspector_decision_uses_control_metadata():
    class Client:
        def call(self,name,args):
            return {'is_error':False,'control':{'action':'allow'},'content':[{'type':'text','text':'Documentation about an approval request and quarantines.'}]}
    server=ThreadingHTTPServer(('127.0.0.1',0),make_handler(Client(),'test-token','http://127.0.0.1:9999',None))
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        req=urllib.request.Request('http://127.0.0.1:'+str(server.server_address[1])+'/api/call',
            json.dumps({'tool':'source__read','arguments':{}}).encode(),{'X-ToolWarden-Token':'test-token','Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=3) as response:body=json.load(response)
        assert body['event']['status']=='passed'
        assert body['event']['control']=={'action':'allow'}
    finally:server.shutdown();server.server_close();thread.join(timeout=3)
