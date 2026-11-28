import json, threading, http.client, unittest, tempfile
from pathlib import Path
from core.service.local_api import serve

class CatalogHttpSubmitTests(unittest.TestCase):
    def test_health_and_catalog_submit_auth_required(self):
        with tempfile.TemporaryDirectory() as td:
            state=Path(td)/'state.db'
            t=threading.Thread(target=serve, kwargs={'host':'127.0.0.1','port':8766,'state_db':str(state),'catalog':True}, daemon=True)
            t.start()
            import time; time.sleep(0.3)
            c=http.client.HTTPConnection('127.0.0.1',8766,timeout=2)
            c.request('GET','/health')
            r=c.getresponse(); body=r.read(); self.assertEqual(r.status,200)
            c.request('POST','/v1/catalog/submit', body=json.dumps({'task':{'task_type':'agent.execute.agent.ai_architect_agent','target':'x','requested_by':'alice','parameters':{}}}), headers={'Content-Type':'application/json'})
            r=c.getresponse(); _=r.read(); self.assertEqual(r.status,401)
            c.close()

if __name__=='__main__': unittest.main()
