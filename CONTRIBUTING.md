# Contributing to Axyron-Core

## Scope

Axyron-Core is a security-sensitive cybersecurity engine with local and multiuser server runtimes. Contributions must preserve deny-by-default authorization, principal/task scoping, bounded resource use, explicit trust boundaries, auditability and fail-closed behavior.

## Python

- Target Python 3.12.
- Use the standard library unless a dependency is justified in the dependency manifest.
- Prefer typed interfaces, immutable dataclasses for value objects, and explicit error types.
- Keep security-sensitive validation close to the trust boundary.
- Do not silently broaden permissions, retry unsafe operations, or convert untrusted data into
  authoritative control state.
- Keep functions bounded and deterministic where practical.
- Avoid global mutable state except for narrowly scoped process coordination with explicit cleanup.

## Security

Every new execution or integration path must answer:

1. Who is the authenticated principal?
2. What action is being requested?
3. What resource is in scope?
4. What capability authorizes it?
5. What evidence or receipt proves the operation?
6. What happens if validation, storage or the external dependency fails?

Security controls must fail closed. Secrets, credentials, tokens and sensitive operational data
must not be written to logs or test fixtures.

## Persistence and audit

Durable state changes must be transactional where multiple records form one logical operation.
Append-only audit/evidence structures must not gain update/delete paths merely for convenience.
Integrity hashes and scope identifiers must be preserved when adding persistence features.

## Tests

New behavior should include regression tests for:

- successful behavior;
- malformed or hostile input;
- authorization boundaries;
- failure and recovery paths;
- concurrency/race behavior where relevant;
- persistence/restart behavior where relevant.

Tests must be deterministic and must not depend on live external services unless explicitly
classified as integration/acceptance tests.

## Pull requests

A change should explain:

- what changed;
- why it is needed;
- security impact;
- compatibility impact;
- persistence/schema impact;
- tests added and whether they were actually executed.

Do not claim tests pass unless they were executed and the result is recorded.

## Commits

Prefer small, focused commits with imperative messages. Do not rewrite shared history or mix
unrelated refactors into security changes.

## Prohibited shortcuts

Do not:

- disable authorization to make a test pass;
- accept arbitrary shell commands from model output;
- add implicit network retries to security-sensitive operations;
- expose privileged local control endpoints publicly;
- store plaintext credentials when a protected storage mechanism is required;
- mark roadmap items complete because a placeholder or interface exists.

