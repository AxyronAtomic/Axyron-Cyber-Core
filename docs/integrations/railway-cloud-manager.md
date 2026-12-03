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
2. The installed Core runtime keeps the short-lived Platform bearer token in process memory.
3. The authorized `cloud_manager` tool sends its bounded request to `POST /api/admin/cloud/railway/query`.
4. The API requires an authenticated administrator and `admin:read` permission.
5. The API uses its Railway-held project token to query Railway GraphQL and returns only project/service/deployment metadata.

If the Platform bridge or Core license/session is unavailable, the tool fails closed. No customer-side Railway credential fallback exists.

## Supported read-only actions

- `list`: list the scoped project's services and environments.
- `describe`: retrieve basic project, service, and environment metadata.
- `status`: retrieve up to 25 recent deployments, optionally filtered by environment and service.

Mutating actions are rejected. The integration does not deploy, restart, stop, delete, modify variables, change service configuration, or return environment-variable values.

## Validation

Unit tests cover the isolated GraphQL adapter and scope enforcement. Production readiness additionally requires a live authenticated read through the API using the Railway secret configured in the API's production environment. A missing secret must remain an explicit unavailable state; it must never be replaced with a placeholder or silently marked healthy.
