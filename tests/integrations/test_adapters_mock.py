import unittest
from integrations.docker.adapter import DockerAdapter
from integrations.kubernetes.adapter import KubernetesAdapter
from integrations.cloud.adapter import CloudAdapter
from integrations.github.adapter import GithubAdapter
from integrations.security_tools.adapter import SecurityToolsAdapter
from integrations.siem.adapter import SiemAdapter
from integrations.threat_intel.adapter import ThreatIntelAdapter
from integrations.linux.adapter import LinuxAdapter

class AdapterMockTests(unittest.TestCase):
    def test_all_adapters_health(self):
        adapters=[DockerAdapter(),KubernetesAdapter(),CloudAdapter(),GithubAdapter(),SecurityToolsAdapter(),SiemAdapter(),ThreatIntelAdapter(),LinuxAdapter()]
        for a in adapters:
            h=a.health()
            self.assertEqual(h.name, a.name)
            self.assertIn(h.ok, {True,False}); self.assertIsInstance(h.detail,str)

if __name__=='__main__': unittest.main()
