# Network Exposure Agent

The first implementation is an authorization and orchestration boundary, not a
built-in scanner. It performs no socket operations and delegates each exact
hostname/IP + TCP port pair to the registered `network.exposure.inspect` tool.

## Scope controls

- Exact configured ASCII hostnames/IP addresses only; no URLs, CIDRs, ranges, scoped IPv6 identifiers, or wildcards.
- Explicit configured TCP ports only (1–65535).
- Defaults cap each task at 10 targets, 32 ports, and 128 endpoint pairs; hard maxima are 25 targets, 64 ports, and 256 endpoint pairs.
- Each tool result must be finite JSON data no larger than 8 KiB.
- Duplicate targets and ports are rejected.
- Every endpoint is independently authorized by the Security Kernel using
  action `inspect` and resource `hostname:port`.
- Tool output must be a dictionary. Results are returned as observations, not
  proof that a service is exploitable or vulnerable.

## Operational safety

The registered tool implementation must enforce connection timeout, response
size limits, concurrency limits, DNS/IP policy, and safe protocol handling.
It must not follow redirects or resolve a hostname to an address outside the
approved scope. Those controls are not supplied by this orchestration agent.

The agent deliberately does not implement raw sockets, port scanning, banner
grabbing, or vulnerability exploitation. A future adapter must be separately
reviewed, permission-bound, and tested before deployment.

## Bounded TCP connect-only adapter

`TCPConnectInspector` provides an optional registered-tool handler. It performs
only TCP handshakes: no application payload, banner grabbing, protocol probing,
or exploitation. A hostname must have an explicit allowlist of IP addresses.
Every DNS answer must be in that allowlist; otherwise the entire resolution is
rejected. The socket connects to the checked numeric address, not the hostname,
so the connection does not trigger a second DNS lookup.

The adapter defaults to a 1-second per-address timeout and at most four resolved
addresses. It returns bounded structured observations and does not expose raw
socket errors. It is not automatically registered or enabled: deployment must
register the handler with the Tool Registry and grant the exact tool permission
through the Security Kernel. The inspector exposes canonical identity material so the tool handler digest
also binds its allowlist, timeout, address cap, and resolver implementation.
Keep the resolver and configuration under deployment change control.

The adapter does not provide a global task deadline or parallel execution.
The agent currently invokes endpoints sequentially. Keep the agent's endpoint
cap and the adapter's per-host address cap small. Full test execution and
platform-specific socket behavior still require a real Python test environment.
