# AXYRON-CORE Platform capability enforcement

The Core runtime now accepts an authenticated Platform capability snapshot and
checks it before a catalog skill constructs a tool invocation.

Required chain:

`Platform grant -> agent -> skill -> tool -> action/resource -> local Policy Engine -> execution`

The Platform snapshot is never treated as sufficient authorization by itself.
The local license guard, identity context, Security Kernel, tool permission
set, integrity checks, and isolation controls remain independent enforcement
layers.

An empty or expired Platform capability snapshot denies execution.

Platform capability grants are installation-bound and short-lived. They are
loaded through the authenticated Platform API and are not embedded in prompts
or model output.

The Platform capability contract is documented in the AXYRON ATOMIC repository
at `docs/CORE_CAPABILITIES.md`.


## Enforced grant controls

- `max_calls` in a grant's limits is enforced at the Platform capability boundary and fails closed when exhausted.
- `approval_required=true` is enforced at the Security Kernel tool boundary. The kernel creates or validates an exact `tool.execute` approval scoped to the concrete tool resource, requires a distinct enabled approver with approval capability, consumes the decision single-use, and fails closed on missing, expired, mismatched, denied, or replayed approvals.
- `risk_level=read_only` cannot authorize a tool classified as mutating or active_external.
- `risk_level=controlled_write` cannot authorize an unknown/read-only tool.

## Platform inference boundary

Production Core inference is bound to the authenticated `CorePlatformConnection`.
The selected provider is `PlatformChatInferenceProvider`, which uses the
Platform chat/job contract so model selection, credits, provider cost and
settlement remain Platform-owned.

The catalog `llm_inference` tool is injected with that provider only during
authenticated runtime composition. Without it, the tool is explicitly
unavailable. The older environment-configured `AXYRON_PLATFORM_BASE_URL` /
`AXYRON_PLATFORM_INFERENCE_ENDPOINT` runtime is disabled and cannot provide a
second inference route.

Direct Platform inference-agent execution also requires a live Platform
capability grant scoped to the inference skill, `llm_inference` tool and
`model:nanogpt:*` resource.
