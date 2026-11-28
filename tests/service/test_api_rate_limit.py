import http.client, threading, time, unittest, tempfile
from pathlib import Path
from core.service.local_api import serve

class ApiRateLimitTests(unittest.TestCase):
    def test_rate_limit(self):
        with tempfile.TemporaryDirectory() as td:
            t=threading.Thread(target=serve, kwargs={'host':'127.0.0.1','port':8768,'state_db':str(Path(td)/'s.db'),'catalog':True}, daemon=True)
            t.start(); time.sleep(0.3)
            status=None
            for _ in range(305):
                c=http.client.HTTPConnection('127.0.0.1',8768,timeout=2)
                c.request('POST','/v1/catalog/submit', body='{}', headers={'Content-Type':'application/json'})
                r=c.getresponse(); r.read(); status=r.status; c.close()
                if status==429: break
            self.assertEqual(status,429)

if __name__=='__main__': unittest.main()
