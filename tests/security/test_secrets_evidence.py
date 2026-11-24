import unittest
from core.evidence import InMemoryEvidenceStore
from core.secrets import InMemorySecretStore

class SecretEvidenceTests(unittest.TestCase):
    def test_secret_is_owner_scoped_and_revocable(self):
        store=InMemorySecretStore(); sid=store.put("alice","TOP-SECRET")
        self.assertIsNone(store.get("bob",sid)); self.assertEqual(store.get("alice",sid),"TOP-SECRET")
        store.revoke("alice",sid); self.assertIsNone(store.get("alice",sid))
        self.assertNotEqual(store.reference(sid),"TOP-SECRET")
    def test_evidence_is_digest_bound_to_task_and_principal(self):
        store=InMemoryEvidenceStore(); r=store.append("task-1","alice","tool.output",b"evidence")
        self.assertEqual(r.digest,r.canonical_digest()); self.assertEqual(r.task_id,"task-1"); self.assertEqual(r.principal_id,"alice"); self.assertTrue(store.verify())

if __name__=="__main__": unittest.main()
