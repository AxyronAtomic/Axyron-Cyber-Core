import http.client, socket, threading, time, unittest, tempfile
from pathlib import Path
from core.service.local_api import serve

class ApiRateLimitTests(unittest.TestCase):
    def test_rate_limit(self):
        with tempfile.TemporaryDirectory() as td:
            probe=socket.socket(); probe.bind(("127.0.0.1",0)); port=probe.getsockname()[1]; probe.close()
            t=threading.Thread(target=serve, kwargs={'host':'127.0.0.1','port':port,'state_db':str(Path(td)/'s.db'),'catalog':True}, daemon=True)
            t.start()
            deadline=time.time()+5
            while time.time()<deadline:
                try:
                    c=http.client.HTTPConnection('127.0.0.1',port,timeout=1)
                    c.request('GET','/health'); r=c.getresponse(); r.read(); c.close()
                    break
                except Exception:
                    time.sleep(0.1)
            status=None
            for _ in range(305):
                c=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
                c.request('POST','/v1/catalog/submit', body='{}', headers={'Content-Type':'application/json'})
                r=c.getresponse(); r.read(); status=r.status; c.close()
                if status==429: break
            self.assertEqual(status,429)

if __name__=='__main__': unittest.main()
