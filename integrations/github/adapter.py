from integrations.base import IntegrationHealth, validate_scopes

ALLOWED_SCOPES = {'repo:read', 'security_events:read'}

class GithubAdapter:
    name = "github"
    def __init__(self, configured: bool = False, scopes: tuple[str, ...] = (), credential_ref: str | None = None):
        self.configured = configured and bool(credential_ref)
        self.credential_ref = credential_ref
        self.scopes = validate_scopes(ALLOWED_SCOPES, scopes) if scopes else ()
    def health(self) -> IntegrationHealth:
        ok = self.configured and bool(self.scopes)
        detail = "configured" if ok else "missing config/scopes/credential_ref"
        return IntegrationHealth(name=self.name, ok=ok, detail=detail)
