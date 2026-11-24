#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

dirs=(
  core/orchestrator core/agent_runtime core/policy_engine core/identity
  core/permissions core/secrets core/audit core/evidence core/event_bus
  security/soc security/threat_hunting security/incident_response security/malware
  security/redteam security/blueteam security/devsecops security/mcp_security security/agent_security
  integrations/github integrations/docker integrations/kubernetes integrations/linux
  integrations/cloud integrations/security_tools
  tests/security tests/agents tests/permissions tests/mcp tests/resilience
  docs config
)

for dir in "${dirs[@]}"; do
  mkdir -p "$dir"
  touch "$dir/.gitkeep"
done

printf "Axyron-Core directory structure is ready.\n"
