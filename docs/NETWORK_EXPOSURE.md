# Network Exposure Agent

The first implementation is an authorization and orchestration boundary, not a
built-in scanner. It performs no socket operations and delegates each exact
hostname/IP + TCP port pair to the registered `network.exposure.inspect` tool.

## Scope controls

- Exact configured hostnames/IP addresses only; no URLs, CIDRs, ranges, or wildcards.
- Explicit configured TCP ports only (1–65535).
- Defaults cap each task at 10 targets and 32 ports; hard maxima are 25 and 64.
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
