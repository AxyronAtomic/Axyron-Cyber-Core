# Axyron Cyber Core

Core security platform for Axyron Atomic.

## Mission
Build a modular security core that governs agents, tools, MCP servers, identities, policies, evidence, audit, detection, response and verification.

## Architecture
- core/orchestrator
- core/agent_runtime
- core/policy_engine
- core/identity
- core/permissions
- core/secrets
- core/audit
- core/evidence
- core/event_bus
- security/soc
- security/threat_hunting
- security/incident_response
- security/malware
- security/redteam
- security/blueteam
- security/devsecops
- security/mcp_security
- security/agent_security
- integrations/
- tests/

## Security principle
Every agent action must pass identity, policy, permission and tool/MCP controls, then produce evidence and an audit record.

## Status
Foundation scaffold. Implementation follows ROADMAP.md.
