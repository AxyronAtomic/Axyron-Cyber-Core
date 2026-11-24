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

The agent invokes endpoints sequentially. The orchestrator enforces its configured
task timeout, but cancelling an asyncio wrapper around a worker thread does not
terminate that thread or its in-flight socket call. A process-isolated worker
supervisor is still required for hard cancellation and resource reclamation.
Full test execution and platform-specific socket behavior require a real Python
test environment.

## Hard-deadline resolver integration: not yet enabled

The current synchronous resolver is not safe to treat as forcibly cancellable.
A future hard-deadline adapter must satisfy all of the following before it can
replace the current resolver:

- Run only a fixed, reviewed resolver program through
  `RestrictedProcessRunner`; do not use a shell or construct executable
  arguments from task input.
- Send only a small, schema-validated JSON request over bounded stdin
  (hostname and numeric port); cap and validate JSON output before using it.
- Enforce an independent wall-clock timeout, output limit, process-group cleanup,
  and bounded process concurrency. A timed-out resolver must not leave a worker
  or descendant behind.
- Treat timeout, malformed output, non-zero exit, and cleanup failure as
  inspection failures; never convert them into an ordinary closed/unreachable
  port observation.
- Preserve the explicit hostname-to-IP allowlist check in the parent process,
  and connect only to validated numeric addresses. The child resolver must never
  perform TCP inspection itself.
- Do not silently fall back to `asyncio.to_thread(socket.getaddrinfo)` when the
  process supervisor is unavailable. That would silently remove the hard-deadline
  guarantee.
- The current process supervisor is Linux-only and does not itself impose a
  network namespace or DNS egress policy. Any deployment that needs stronger
  network isolation must configure and verify that separately; do not describe
  the resolver worker as a network sandbox.

Until those conditions are implemented and exercised in a real Linux test
environment, `TCPConnectInspector` remains a bounded connect-only adapter with
a best-effort DNS elapsed-time check, not a hard-cancellable scanner.

## Isolated DNS resolver adapter

`ProcessIsolatedResolver` is now implemented as an optional synchronous resolver
for Linux deployments. It invokes a fixed Python standard-library worker through
`RestrictedProcessRunner`, passes only bounded JSON on stdin, and accepts only
a strict JSON response containing canonical numeric IP addresses. The worker
performs DNS lookup only; the parent inspector still enforces the configured
hostname-to-IP allowlist and performs TCP connects itself.

Configure the runner with
`ProcessIsolatedResolver.allowed_command()` in its exact command allowlist and
`ProcessLimits.wall_time_seconds` at no more than 10 seconds. The adapter refuses
to initialize unless the exact command is allowlisted and input/output limits
are sufficiently large. It does not fall back to a thread-based resolver. Worker
timeouts, malformed output, non-zero exit, stderr output, and protocol violations
propagate as inspection failures. The adapter must be called outside an active
asyncio event loop; the existing network-exposure tool dispatch runs synchronous
handlers in a worker thread.

This adapter has not yet been exercised against a real Linux resolver process.
The runner's process-group and resource controls are not equivalent to a network
namespace or DNS egress policy. Do not enable it in production until process
timeout, descendant cleanup, cancellation, and DNS behavior have been verified
on the target Linux distributions.
