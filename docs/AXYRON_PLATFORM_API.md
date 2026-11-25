# Axyron Platform API boundary

Axyron-Core communicates with Axyron Platform over outbound HTTPS. Platform owns the authoritative inference and dataset API contracts; Core must not guess remote route names, model identifiers, request schemas or training semantics.

## Implemented transport and internal inference layer

```python
from core.platform import (
    InferenceMessage, InferenceRequest, MessageRole,
    PlatformAPIClient, PlatformInferenceProvider,
)

client = PlatformAPIClient("https://platform.example/api")
provider = PlatformInferenceProvider(
    client=client,
    endpoint="v1/inference",  # only after this route is confirmed by Platform
    token_provider=load_short_lived_token,
    request_encoder=encode_approved_platform_request,
    response_decoder=decode_approved_platform_response,
)
result = await provider.generate(InferenceRequest(
    task_id="local-task-id",
    correlation_id="trace-id",
    messages=(InferenceMessage(MessageRole.USER, "sanitized task context"),),
))
# result.content is untrusted model output; it cannot authorize a tool.
```

The transport provides HTTPS-only communication, default certificate verification, bearer authentication supplied at call time, safe base-URL and relative-endpoint validation, redirect refusal, finite JSON serialization, strict JSON response parsing (duplicate keys and NaN/Infinity are rejected), request/response byte limits, finite positive timeouts and sanitized transport errors. An optional payload-free observer receives immutable request events with the internal request ID, relative endpoint, outcome, elapsed time, byte counts and HTTP status; it never receives tokens or request/response bodies. Observer failures are isolated from request outcomes. The internal provider layer adds typed request/message/result contracts, request correlation, bounded context size, asynchronous token acquisition and injected wire encoders/decoders. Request IDs are validated as printable ASCII identifiers (1–128 characters) at the typed boundary, before credential acquisition.

The async transport delegates blocking urllib I/O to a worker thread. Cancelling the awaiting coroutine cancels the caller's wait but cannot forcibly stop an already-running worker thread; an in-flight HTTP operation may continue until its configured network timeout. Callers must not treat coroutine cancellation as proof that the remote request was cancelled or rolled back. The client performs no automatic retry, including after cancellation, to avoid duplicate side effects.

The encoder and decoder are explicit integration adapters because the authoritative Platform wire schema has not yet been supplied. No route or payload shape is assumed by Core. No automatic retries are performed. Mocked integration coverage exercises the typed-provider → injected encoder → HTTPS client → mock response decoder path and confirms model output remains untrusted.

## Security boundary

- Never persist access tokens in source code, task payloads, logs or model context. Obtain them from the future OS-protected secrets provider.
- Never send raw logs, credentials, personal data, customer evidence or unreviewed tool output. Dataset export requires its own classification, provenance, policy and human-approval workflow.
- Every generated result is marked untrusted. This layer does not parse executable plans, grant capabilities, authorize tools or dispatch actions.
- Redirects are rejected to prevent bearer credentials being forwarded to another origin.
- Character budgets are defensive bounds, not token counts. A tokenizer-aware budget remains necessary when Platform model/tokenizer contracts are known.

## Required before production integration

1. Obtain the approved, versioned Platform inference and dataset API specifications.
2. Implement and review the concrete encoder/decoder against those specifications.
3. Connect token acquisition to the OS-protected local secret store and implement rotation/revocation.
4. Add contract tests against a Platform sandbox, plus outage, rate-limit and malformed-response tests.
5. Add bounded retry only for explicitly idempotent operations and approved status codes.
6. Add model-output parsing and policy validation as a separate layer; never let model output authorize execution.


## Principal-scoped operational memory assembly

`core.platform.context.attach_memory_context()` is the explicit bridge from the
operational-memory retrieval layer to an inference request. The caller must pass
the authenticated principal ID; both the context and every entry are checked
against it before serialization. Empty memory leaves the request unchanged.
Non-empty memory is serialized as bounded JSON and appended as a USER message
with an explicit untrusted-data boundary. It is never inserted as a SYSTEM
message, never interpreted as policy, and never grants tool authority. Both the
serialized memory payload and the combined request context have independent
character limits. This remains character-based defensive budgeting, not
tokenizer-aware budgeting; the Platform tokenizer contract is still required.
