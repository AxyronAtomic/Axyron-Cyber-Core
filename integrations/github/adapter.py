from integrations.base import IntegrationHealth

class GithubAdapter:
    name = "github"
    def __init__(self, configured: bool = False):
        self.configured = configured
    def health(self) -> IntegrationHealth:
        return IntegrationHealth(name=self.name, ok=self.configured, detail="configured" if self.configured else "not configured")
