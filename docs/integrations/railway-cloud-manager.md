# Railway cloud_manager integration

The Cyber-Core `cloud_manager` agent accesses Railway **through the authenticated AXYRON ATOMIC API**. Customers do not create, request, store, or configure Railway tokens.

## Production credential

The Railway Project Access Token is an operator-owned infrastructure credential. It belongs only in the Railway production environment of the AXYRON ATOMIC API service, under the variable name:

```text
RAILWAY_PROJECT_TOKEN
```

Use a project-scoped token restricted to the AXYRON ATOMIC project and production environment. Never place it in Cyber-Core client installations, customer settings, source code, GitHub artifacts, or agent prompts. The API reads the secret at request time and never returns it.

## Request path

1. A customer signs in to AXYRON ATOMIC using the existing Core OAuth/PKCE flow.
2. The desktop runtime provisions only the local `agent.cloud_infrastructure_agent` task capability and its `cloud_manager` tool permission. This does not create a Platform entitlement.
3. An AXYRON ATOMIC administrator explicitly grants the customer's active installation a Platform capability for an approved Cloud Infrastructure skill, `cloud_manager`, action `tool.execute`, risk `read_only`, and the intended resource scope. Grants are installation-bound, expire, and can be revoked.
4. The installed Core runtime keeps the short-lived Platform bearer token in process memory and sends installation, agent, skill, and resource context to `POST /api/cloud/railway/query`.
5. The API verifies that the authenticated user owns the active installation and that an unexpired, unrevoked capability matches the exact agent, approved skill, tool, action, risk, and resource. An ordinary customer does not need `admin:read`.
6. Only after authorization succeeds does the API use its server-held Railway token to query Railway GraphQL. The token's project/environment scope is checked before results are returned.

The legacy `POST /api/admin/cloud/railway/query` route remains available to authenticated administrators with `admin:read`. The customer route does not grant capabilities automatically; an administrator must explicitly issue the per-installation entitlement. If the Platform bridge, grant, Core license, or session is unavailable, the tool fails closed. No customer-side Railway credential fallback exists.

## Supported read-only actions

- `list`: list the scoped project's services and environments.
- `describe`: retrieve basic project, service, and environment metadata.
- `status`: retrieve up to 25 recent deployments, optionally filtered by environment and service.

Mutating actions are rejected. The integration does not deploy, restart, stop, delete, modify variables, change service configuration, or return environment-variable values.

## Validation

Unit tests cover the isolated GraphQL adapter and scope enforcement. Production readiness additionally requires a live authenticated read through the API using the Railway secret configured in the API's production environment. A missing secret must remain an explicit unavailable state; it must never be replaced with a placeholder or silently marked healthy.
