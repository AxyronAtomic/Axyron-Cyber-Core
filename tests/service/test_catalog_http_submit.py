import json, threading, http.client, unittest, tempfile
from pathlib import Path
from core.service.local_api import serve

class CatalogHttpSubmitTests(unittest.TestCase):
    def test_health_and_catalog_submit_auth_required(self):
        with tempfile.TemporaryDirectory() as td:
            import socket
            probe=socket.socket(); probe.bind(("127.0.0.1",0)); port=probe.getsockname()[1]; probe.close()
            state=Path(td)/'state.db'
            t=threading.Thread(target=serve, kwargs={'host':'127.0.0.1','port':port,'state_db':str(state),'catalog':True}, daemon=True)
            t.start()
            import time
            deadline=time.time()+5
            while time.time()<deadline:
                try:
                    probe=http.client.HTTPConnection('127.0.0.1',port,timeout=1)
                    probe.request('GET','/health'); probe.getresponse().read(); probe.close()
                    break
                except Exception:
                    time.sleep(0.1)
            c=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
            c.request('GET','/health')
            r=c.getresponse(); body=r.read(); self.assertEqual(r.status,200)
            c.request('POST','/v1/catalog/submit', body=json.dumps({'task':{'task_type':'agent.execute.agent.ai_architect_agent','target':'x','requested_by':'alice','parameters':{}}}), headers={'Content-Type':'application/json'})
            r=c.getresponse(); _=r.read(); self.assertEqual(r.status,401)
            c.close()

if __name__=='__main__': unittest.main()

class CatalogHttpSubmitSessionTests(unittest.TestCase):
    """Regression: the HTTP layer must use the LocalClientSession API surface
    (principal_id/context), not a nonexistent session.principal attribute, so a
    real authenticated submission reaches the Security Kernel."""

    def test_authenticated_catalog_submit_executes_authorized_task(self):
        import time
        import socket as socket_module
        import tempfile as tempfile_module
        with tempfile_module.TemporaryDirectory() as td:
            probe=socket_module.socket(); probe.bind(("127.0.0.1",0))
            port8767=probe.getsockname()[1]; probe.close()
            directory = Path(td)
            state = directory / "state.db"
            from core.permissions.sqlite_store import SQLiteCapabilityStore
            from core.permissions.sqlite_tool_store import SQLiteToolPermissionStore
            from core.audit.sqlite_trail import SQLiteAuditTrail
            from core.identity.sqlite_store import SQLiteIdentityStore
            from core.service.bootstrap import bootstrap_local_admin
            identity_db = directory / "identity.db"
            audit_db = directory / "audit.db"
            capability_db = directory / "cap.db"
            tool_db = directory / "tool.db"
            admin = bootstrap_local_admin(
                principal_id="testadmin",
                identity_db=identity_db, audit_db=audit_db,
                capability_db=capability_db,
            )
            from core.catalog.provision import provision_catalog_access
            provision_catalog_access(
                principal_id="testadmin",
                agent_ids=["agent.problem_solving_agent"],
                capability_db=capability_db, tool_permission_db=tool_db,
                audit_db=audit_db,
            )
            t = threading.Thread(target=serve, kwargs={
                "host": "127.0.0.1", "port": port8767, "state_db": str(state),
                "catalog": True,
                "identity_db": str(identity_db), "audit_db": str(audit_db),
                "capability_db": str(capability_db),
                "tool_permission_db": str(tool_db),
            }, daemon=True)
            t.start()
            deadline = time.time() + 5
            while time.time() < deadline:
                try:
                    probe = http.client.HTTPConnection("127.0.0.1", port8767, timeout=1)
                    probe.request("GET", "/health"); probe.getresponse().read(); probe.close()
                    break
                except Exception:
                    time.sleep(0.1)
            c = http.client.HTTPConnection("127.0.0.1", port8767, timeout=5)
            headers = {
                "Authorization": f"Bearer {admin.credential}",
                "Content-Type": "application/json",
            }
            body = json.dumps({"task": {
                "task_type": "agent.execute.agent.problem_solving_agent",
                "target": "example.com", "requested_by": "testadmin",
                "parameters": {
                    "skill_id": "skill.problem_solving.problem_decomposition",
                    "input": {"target": "example.com", "parameters": {}},
                },
            }})
            c.request("POST", "/v1/catalog/submit", body=body, headers=headers)
            r = c.getresponse()
            result = json.loads(r.read())
            self.assertEqual(r.status, 200)
            self.assertEqual(result["status"], "succeeded")
            # Principal mismatch is denied even with a valid credential.
            body_mismatch = json.dumps({"task": {
                "task_type": "agent.execute.agent.problem_solving_agent",
                "target": "example.com", "requested_by": "someone-else",
                "parameters": {},
            }})
            c.request("POST", "/v1/catalog/submit", body=body_mismatch, headers=headers)
            r2 = c.getresponse()
            denied = json.loads(r2.read())
            self.assertEqual(r2.status, 403)
            self.assertEqual(denied["status"], "failed")
            c.close()
