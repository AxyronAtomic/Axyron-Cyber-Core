# Network Exposure Agent

The first implementation is an authorization and orchestration boundary, not a
built-in scanner. It delegates each exact hostname/IP + TCP port pair to the
registered `network.exposure.inspect` tool.

## Scope controls

- Exact configured ASCII hostnames/IP addresses only; no URLs, CIDRs, ranges,
  scoped IPv6 identifiers, or wildcards.
- Explicit configured TCP ports only (1–65535).
- Defaults cap each task at 10 targets, 32 ports, and 128 endpoint pairs;
  hard maxima are 25 targets, 64 ports, and 256 endpoint pairs.
- Each tool result must be finite JSON data no larger than 8 KiB.
- Duplicate targets and ports are rejected.
- Every endpoint is independently authorized by the Security Kernel using
  action `inspect` and resource `hostname:port`.
- Results are observations, not proof that a service is exploitable or vulnerable.

## Bounded TCP connect-only adapter

`TCPConnectInspector` is an optional registered-tool handler. It performs
only TCP handshakes: no application payload, banner grabbing, protocol probing,
or exploitation. A hostname must have an explicit allowlist of IP addresses.
Every DNS answer must be in that allowlist; otherwise the entire resolution is
rejected. The socket connects to the checked numeric address, avoiding a
second DNS lookup.

The adapter defaults to a 1-second per-address timeout, a 4-second overall
inspection budget, and at most four resolved addresses. It returns structured
observations without raw socket errors. It is not automatically registered or
enabled: deployment must register the handler and grant its exact tool permission
through the Security Kernel. Its identity material binds the configured address
allowlist, both timeout limits, address cap, and resolver fingerprint to the
registered tool identity. Synchronous DNS resolution cannot be forcibly
interrupted and may exceed the elapsed inspection budget. A resolver implementation
failure outside the expected OS/address-validation exceptions propagates as an
operation failure rather than being converted into a network observation. Likewise,
a socket-close failure propagates instead of being reported as an ordinary
unreachable endpoint; callers must treat it as an inspection failure and investigate
resource cleanup. The current adapter therefore has an elapsed socket-work budget,
not a hard end-to-end deadline or a guarantee of forced DNS cancellation.

## Persistent endpoint inventory

An optional `SQLiteAssetInventoryStore` records each result under a distinct
endpoint key such as `example.com:443/tcp`. This prevents host-level asset
discovery observations from being compared with endpoint-level TCP observations.
Findings include a conservative change classification (`new`, `changed`,
or `unchanged`), baseline observation ID, changed field paths, and the new
observation ID/digest. Missing fields in partial results are not interpreted as
removed services. The inventory hash chain detects accidental or unauthorized
record alteration but is not externally signed or immutable against an attacker
who can rewrite the database and recompute the chain.

The agent invokes endpoints sequentially. The DNS lookup can optionally use
`ProcessIsolatedResolver`, but cancelling the agent's asyncio wrapper around its
synchronous tool thread does not immediately stop that thread. The resolver
process is bounded by its own wall-time limit; TCP connect calls remain bounded
by their socket timeouts. End-to-end cancellation and resource reclamation still
require integration tests on the target Linux distributions.

## Isolated DNS resolver adapter

`ProcessIsolatedResolver` is now implemented as an optional synchronous resolver
for Linux deployments. It invokes a fixed Python standard-library worker through
`RestrictedProcessRunner`, passes only bounded JSON on stdin, and accepts only
a strict JSON response containing canonical numeric IP addresses. The worker
performs DNS lookup only; the parent inspector still enforces the configured
hostname-to-IP allowlist and performs TCP connects itself.

Configure a dedicated runner with
`ProcessIsolatedResolver.allowed_command()` in its exact command allowlist and
`ProcessLimits.wall_time_seconds` at no more than 10 seconds and no greater than
the `TCPConnectInspector.total_timeout_seconds` budget. The adapter refuses
to initialize unless the exact command is allowlisted and input/output limits
are sufficiently large. It does not fall back to a thread-based resolver. Only permanent negative DNS name results become empty answers; temporary resolver failures and system-level errors remain execution failures. Worker
timeouts and process-launch failures are wrapped as `ResolverExecutionError`, while malformed output,
non-zero exit, stderr output, and protocol violations also propagate as inspection
failures. These failures are not converted into negative DNS answers and never
trigger a thread-based fallback. The adapter must be called outside an active
asyncio event loop; the existing network-exposure tool dispatch runs synchronous
handlers in a worker thread.

The adapter's protocol and failure paths have regression tests, but it has not yet been exercised against a real Linux resolver process. Calls through this synchronous adapter are serialized because the process runner owns asyncio primitives and each invocation creates a fresh event loop. Keep this runner dedicated to the resolver; do not share it with unrelated event loops.

The runner's process-group and resource controls are not equivalent to a network
namespace or DNS egress policy. Do not enable it in production until process
timeout, descendant cleanup, cancellation, and DNS behavior have been verified
on the target Linux distributions.
