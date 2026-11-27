from integrations.base import IntegrationHealth

class KubernetesAdapter:
    name = "kubernetes"
    def __init__(self, configured: bool = False):
        self.configured = configured
    def health(self) -> IntegrationHealth:
        return IntegrationHealth(name=self.name, ok=self.configured, detail="configured" if self.configured else "not configured")
