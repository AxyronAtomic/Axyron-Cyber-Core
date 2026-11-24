# Architecture

```
                 AXYRON CYBER CORE
                        |
              SECURITY ORCHESTRATOR
                        |
       +----------------+----------------+
       |                |                |
    SOC/BLUE         RED TEAM        INTEL/HUNT
       |                |                |
       +----------------+----------------+
                        |
                 POLICY ENGINE
                        |
              IDENTITY / PERMISSIONS
                        |
                 MCP/TOOL GATE
                        |
                    EXECUTION
                        |
              EVIDENCE + AUDIT
                        |
                   VERIFICATION
```

## Core rule
No agent receives unrestricted tool access. Actions are authenticated, authorized, policy-checked, observable and auditable.

## Module boundaries
Core owns orchestration, identity, policy, permissions, state, events and audit.
Security owns security-domain logic.
Integrations own external systems and adapters.
Tests verify contracts and security invariants.
