# Axyron-Core GUI design

## Framework

The first desktop control surface uses Python's standard-library **Tkinter/ttk**.
This keeps the initial GUI dependency-free, supports the Python 3.12 installation
contract, and provides native keyboard/focus semantics through the platform Tk
implementation. A later platform-specific shell may replace the presentation
layer without changing the security-facing controller contract.

## Security boundary

The GUI is a presentation client only. Privileged operations must flow through
`LocalAuthorizationClient` and therefore the authenticated loopback transport.
The GUI does not execute tasks directly, does not bypass the Security Kernel,
and does not print or persist bearer credentials.

## Accessible interaction patterns

- Every editable control has a visible label.
- The primary action is reachable by keyboard focus.
- Status feedback is exposed as text instead of color-only state.
- The principal identity is read-only in the initial form.
- Authorization failures are surfaced without exposing credentials.
- The first GUI surface authorizes only; task execution remains outside the GUI transport.

## Current scope

The initial shell provides task type, target and principal context plus an
authorization action. Status, task history, approvals, evidence and settings
remain follow-up GUI surfaces and are not marked complete by this design.
