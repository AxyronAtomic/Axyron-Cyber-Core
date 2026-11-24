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
