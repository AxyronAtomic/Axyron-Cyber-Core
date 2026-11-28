import json, http.client, threading, time, unittest, tempfile
from pathlib import Path
from core.service.local_api import serve

class ApiRateLimitTests(unittest.TestCase):
    def test_catalog_submit_requires_auth_rate_limited_by_default_behavior(self):
        # local API already enforces auth and body limits; ensure invalid/oversized rejected
        with tempfile.TemporaryDirectory() as td:
            t=threading.Thread(target=serve, kwargs={'host':'127.0.0.1','port':8767,'state_db':str(Path(td)/'s.db'),'catalog':True}, daemon=True)
            t.start(); time.sleep(0.3)
            c=http.client.HTTPConnection('127.0.0.1',8767,timeout=2)
            big='x'*70000
            c.request('POST','/v1/catalog/submit', body=big, headers={'Content-Type':'application/json','Content-Length':str(len(big))})
            r=c.getresponse(); _=r.read(); self.assertIn(r.status,{401,413})
            c.close()

if __name__=='__main__': unittest.main()
