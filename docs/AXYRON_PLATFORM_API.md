# Axyron Platform API boundary

Axyron-Core communicates with Axyron Platform over outbound HTTPS. Platform owns the authoritative inference and dataset API contracts; Core must not invent route names, model identifiers, request schemas or training semantics.

## Implemented transport boundary

```python
from core.platform import PlatformAPIClient

client = PlatformAPIClient("https://platform.example/api")
response = await client.post_json(
    "v1/inference",  # replace only with a route in the approved Platform contract
    {"input": "sanitized task context"},
    bearer_token=access_token,
)
```

The client provides HTTPS-only transport, default certificate verification, bearer authentication supplied per call, explicit relative endpoint paths, redirect refusal, finite JSON serialization, request/response byte limits, a network timeout, JSON-object response validation and sanitized transport errors. Requests run off the asyncio event loop. Automatic retries are intentionally absent because inference and dataset operations may have different idempotency semantics.

## Security and integration boundary

- Do not persist access tokens in source code, task payloads, logs or model context. Obtain them from the future OS-protected secrets provider and pass them only at call time.
- Do not send raw logs, credentials, personal data, customer evidence or unreviewed tool output. Dataset export requires its own classification, provenance, policy and human-approval workflow.
- Treat every response as untrusted data. The transport does not parse a model plan, grant capabilities, authorize a tool, or dispatch an action.
- The client deliberately does not assume a Platform route, model name, API version, streaming protocol, dataset schema or training endpoint.
- Redirects are rejected to prevent bearer credentials being forwarded to a different origin.

## Required before production integration

1. Obtain the approved, versioned Platform inference and dataset API specifications.
2. Define typed request/response contracts, model/provider selection and streaming behavior.
3. Connect token acquisition to the OS-protected local secret store and implement rotation/revocation.
4. Add contract tests against a Platform sandbox, plus outage, rate-limit and malformed-response tests.
5. Add bounded retry only for explicitly idempotent operations and approved status codes.
6. Add model-output parsing and policy validation as a separate layer; never let model output authorize execution.
