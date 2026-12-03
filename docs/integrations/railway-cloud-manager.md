# Railway cloud_manager integration

The Cyber-Core `cloud_manager` catalog tool currently supports Railway read-only queries.

## Credential setup

Create a Railway **project token** for the specific project/environment that Cyber-Core should inspect. Configure it in the local Cyber-Core runtime environment:

```bash
export RAILWAY_PROJECT_TOKEN="your-project-token"
```

For account/workspace-wide project discovery, use an account or workspace API token instead:

```bash
export RAILWAY_API_TOKEN="your-account-or-workspace-token"
```

On Windows PowerShell, use `$env:RAILWAY_PROJECT_TOKEN = "your-project-token"` or `$env:RAILWAY_API_TOKEN = "your-account-or-workspace-token"`. The adapter deliberately does not reuse the ambiguous Railway CLI `RAILWAY_TOKEN` variable.

Do not commit tokens, place them in source files, include them in logs, or expose them to agent prompts. Prefer the project token because it limits the integration to one environment. If both variables are set, `RAILWAY_PROJECT_TOKEN` takes precedence.

## Supported actions

All actions require `provider: "railway"`.

- `list`: with an account/workspace token and no `project_id`, lists accessible projects; with a project ID (or project token), lists that project's services and environments.
- `describe`: returns the selected project's basic details, services, and environments.
- `status`: returns up to 25 recent deployments, optionally filtered by environment and service.

Optional arguments: `project_id`, `environment_id`, `service_id`, and `limit` (1–25). A project token is constrained to its own project and environment; the adapter rejects a different `project_id` or `environment_id` before making the scoped query.

## Security boundary

The adapter sends GraphQL **queries only** to Railway's public API endpoint. It contains no mutation operations, does not invoke a shell or Railway CLI, does not list or return environment-variable values, and never returns the configured token. Unsupported actions are rejected. Railway's own token scopes remain the final authorization boundary.

The integration does not deploy, restart, stop, delete, modify variables, or change service configuration.
