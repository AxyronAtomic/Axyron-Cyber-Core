# Carrera 1 — Auditoría verificable del catálogo (baseline)

> Baseline estático de la rama `main`. Clasifica contratos y handlers según el código fuente. No es certificación de ejecución; no se ejecutaron pruebas.

## Resumen

| Elemento | Resultado |
|---|---:|
| Agentes declarados | 80 |
| Skills declarados | 400 |
| Skills con herramienta explícita | 400 |
| Skills con handler legado directo | 44 |
| Skills sin handler legado directo | 356 |
| Herramientas declaradas | 70 |
| Herramientas usadas por al menos una skill | 48 |
| Herramientas sin asignación en el manifiesto de skills | 22 |

## Hallazgos estructurales

1. El catálogo declara 80 agentes con cinco skills cada uno: 400 skills.
2. Las 400 skills tienen una asignación explícita en `core/catalog/skill_tool_requirements.py`; la asignación es declarativa y no demuestra que la operación esté implementada.
3. `core/catalog/skill_handlers.py` contiene lógica directa para 44 IDs. Las otras 356 no tienen handler legado directo.
4. La ruta activa `CatalogTaskAgent` ejecuta herramientas mediante `AuthorizedToolExecutor`; no llama a los handlers de skill del módulo legado. La capacidad efectiva depende de la herramienta asignada.
5. `CatalogRuntime.execute_skill` bloquea la ejecución directa, lo que evita saltarse el Security Kernel. No debe reactivarse como atajo.
6. **Defecto crítico de estado:** `CatalogTaskAgent` solo conserva `blocked` y `planned`; cualquier otro estado, incluido `unavailable`, se convierte en estado exterior `ok`. Esto puede comunicar éxito falso.
7. `AgentRegistry` asigna conjuntos comunes de herramientas y permisos por dominio a todos los agentes del dominio. Debe comprobarse que la autorización efectiva aplique la intersección exacta agente + skill + herramienta + principal + recurso.
8. Todas las skills comparten esquemas de entrada/salida genéricos; `additionalProperties=True` permite parámetros no definidos. Se necesitan contratos específicos y límites semánticos.
9. Herramientas sin asignación a skills: `http_client`, `web_scraper`, `dom_inspector`, `whois_lookup`, `tls_inspector`, `url_analyzer`, `service_detector`, `cve_lookup`, `cvss_calculator`, `nmap_adapter`, `ssl_security_checker`, `code_reader`, `code_search`, `test_runner`, `package_manager`, `file_manager`, `kubernetes_manager`, `ci_cd_manager`, `log_collector`, `database_manager`, `secret_vault`, `approval_manager`. Su existencia no demuestra que formen parte de una capacidad accesible del catálogo.

## Matriz individual de agentes y skills

| # | Agente | Dominio | Skill | Herramienta asignada | Handler | Clasificación estática | Handler legado |
|---:|---|---|---|---|---|---|---|
| 1 | Asset Discovery Agent | cybersecurity | `skill.asset_discovery.network_asset_discovery` — Network Asset Discovery | `asset_discovery` | `h_asset_discovery` | NO DISPONIBLE: devuelve unavailable | Sí |
| 1 | Asset Discovery Agent | cybersecurity | `skill.asset_discovery.domain_enumeration` — Domain Enumeration | `asset_discovery` | `h_asset_discovery` | NO DISPONIBLE: devuelve unavailable | Sí |
| 1 | Asset Discovery Agent | cybersecurity | `skill.asset_discovery.subdomain_discovery` — Subdomain Discovery | `asset_discovery` | `h_asset_discovery` | NO DISPONIBLE: devuelve unavailable | Sí |
| 1 | Asset Discovery Agent | cybersecurity | `skill.asset_discovery.ip_address_intelligence` — IP Address Intelligence | `asset_discovery` | `h_asset_discovery` | NO DISPONIBLE: devuelve unavailable | Sí |
| 1 | Asset Discovery Agent | cybersecurity | `skill.asset_discovery.attack_surface_mapping` — Attack Surface Mapping | `asset_discovery` | `h_asset_discovery` | NO DISPONIBLE: devuelve unavailable | Sí |
| 2 | Network Security Agent | cybersecurity | `skill.network_security.network_topology_analysis` — Network Topology Analysis | `port_scanner` | `h_port_scanner` | NO DISPONIBLE: devuelve unavailable | No |
| 2 | Network Security Agent | cybersecurity | `skill.network_security.port_scanning` — Port Scanning | `port_scanner` | `h_port_scanner` | NO DISPONIBLE: devuelve unavailable | No |
| 2 | Network Security Agent | cybersecurity | `skill.network_security.service_fingerprinting` — Service Fingerprinting | `port_scanner` | `h_port_scanner` | NO DISPONIBLE: devuelve unavailable | No |
| 2 | Network Security Agent | cybersecurity | `skill.network_security.network_segmentation_audit` — Network Segmentation Audit | `port_scanner` | `h_port_scanner` | NO DISPONIBLE: devuelve unavailable | No |
| 2 | Network Security Agent | cybersecurity | `skill.network_security.network_exposure_detection` — Network Exposure Detection | `port_scanner` | `h_port_scanner` | NO DISPONIBLE: devuelve unavailable | No |
| 3 | Vulnerability Assessment Agent | cybersecurity | `skill.vulnerability_assessment.cve_identification` — CVE Identification | `vulnerability_scanner` | `h_vulnerability_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 3 | Vulnerability Assessment Agent | cybersecurity | `skill.vulnerability_assessment.cvss_risk_assessment` — CVSS Risk Assessment | `vulnerability_scanner` | `h_vulnerability_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 3 | Vulnerability Assessment Agent | cybersecurity | `skill.vulnerability_assessment.vulnerability_correlation` — Vulnerability Correlation | `vulnerability_scanner` | `h_vulnerability_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 3 | Vulnerability Assessment Agent | cybersecurity | `skill.vulnerability_assessment.patch_prioritization` — Patch Prioritization | `vulnerability_scanner` | `h_vulnerability_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 3 | Vulnerability Assessment Agent | cybersecurity | `skill.vulnerability_assessment.remediation_validation` — Remediation Validation | `vulnerability_scanner` | `h_vulnerability_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 4 | Web Application Security Agent | cybersecurity | `skill.web_application_security.owasp_top_10_assessment` — OWASP Top 10 Assessment | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 4 | Web Application Security Agent | cybersecurity | `skill.web_application_security.injection_detection` — Injection Detection | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 4 | Web Application Security Agent | cybersecurity | `skill.web_application_security.authentication_testing` — Authentication Testing | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 4 | Web Application Security Agent | cybersecurity | `skill.web_application_security.session_security_analysis` — Session Security Analysis | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 4 | Web Application Security Agent | cybersecurity | `skill.web_application_security.web_security_configuration_audit` — Web Security Configuration Audit | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 5 | API Security Agent | cybersecurity | `skill.api_security.api_endpoint_discovery` — API Endpoint Discovery | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 5 | API Security Agent | cybersecurity | `skill.api_security.broken_access_control_detection` — Broken Access Control Detection | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 5 | API Security Agent | cybersecurity | `skill.api_security.api_authentication_testing` — API Authentication Testing | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 5 | API Security Agent | cybersecurity | `skill.api_security.rate_limiting_assessment` — Rate Limiting Assessment | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | No |
| 5 | API Security Agent | cybersecurity | `skill.api_security.api_schema_security_validation` — API Schema Security Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 6 | Cloud Security Agent | cybersecurity | `skill.cloud_security.cloud_misconfiguration_detection` — Cloud Misconfiguration Detection | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 6 | Cloud Security Agent | cybersecurity | `skill.cloud_security.iam_policy_analysis` — IAM Policy Analysis | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 6 | Cloud Security Agent | cybersecurity | `skill.cloud_security.storage_exposure_detection` — Storage Exposure Detection | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 6 | Cloud Security Agent | cybersecurity | `skill.cloud_security.cloud_network_security` — Cloud Network Security | `port_scanner` | `h_port_scanner` | NO DISPONIBLE: devuelve unavailable | No |
| 6 | Cloud Security Agent | cybersecurity | `skill.cloud_security.cloud_compliance_assessment` — Cloud Compliance Assessment | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 7 | SOC Analyst Agent | cybersecurity | `skill.soc_analyst.security_alert_triage` — Security Alert Triage | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 7 | SOC Analyst Agent | cybersecurity | `skill.soc_analyst.event_correlation` — Event Correlation | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 7 | SOC Analyst Agent | cybersecurity | `skill.soc_analyst.incident_prioritization` — Incident Prioritization | `incident_manager` | `h_incident_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 7 | SOC Analyst Agent | cybersecurity | `skill.soc_analyst.security_event_investigation` — Security Event Investigation | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 7 | SOC Analyst Agent | cybersecurity | `skill.soc_analyst.alert_false_positive_reduction` — Alert False-Positive Reduction | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 8 | Threat Intelligence Agent | cybersecurity | `skill.threat_intelligence.ioc_extraction` — IOC Extraction | `ioc_analyzer` | `h_ioc_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 8 | Threat Intelligence Agent | cybersecurity | `skill.threat_intelligence.threat_actor_profiling` — Threat Actor Profiling | `ioc_analyzer` | `h_ioc_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 8 | Threat Intelligence Agent | cybersecurity | `skill.threat_intelligence.campaign_analysis` — Campaign Analysis | `ioc_analyzer` | `h_ioc_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 8 | Threat Intelligence Agent | cybersecurity | `skill.threat_intelligence.ttp_mapping` — TTP Mapping | `ioc_analyzer` | `h_ioc_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 8 | Threat Intelligence Agent | cybersecurity | `skill.threat_intelligence.threat_intelligence_enrichment` — Threat Intelligence Enrichment | `ioc_analyzer` | `h_ioc_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 9 | Threat Hunting Agent | cybersecurity | `skill.threat_hunting.hypothesis_driven_hunting` — Hypothesis-Driven Hunting | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 9 | Threat Hunting Agent | cybersecurity | `skill.threat_hunting.behavioral_anomaly_detection` — Behavioral Anomaly Detection | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 9 | Threat Hunting Agent | cybersecurity | `skill.threat_hunting.lateral_movement_detection` — Lateral Movement Detection | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 9 | Threat Hunting Agent | cybersecurity | `skill.threat_hunting.persistence_hunting` — Persistence Hunting | `process_manager` | `h_process_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | Sí |
| 9 | Threat Hunting Agent | cybersecurity | `skill.threat_hunting.threat_pattern_correlation` — Threat Pattern Correlation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 10 | Incident Response Agent | cybersecurity | `skill.incident_response.incident_classification` — Incident Classification | `incident_manager` | `h_incident_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | Sí |
| 10 | Incident Response Agent | cybersecurity | `skill.incident_response.containment_planning` — Containment Planning | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 10 | Incident Response Agent | cybersecurity | `skill.incident_response.evidence_preservation` — Evidence Preservation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 10 | Incident Response Agent | cybersecurity | `skill.incident_response.incident_timeline_reconstruction` — Incident Timeline Reconstruction | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 10 | Incident Response Agent | cybersecurity | `skill.incident_response.recovery_coordination` — Recovery Coordination | `incident_manager` | `h_incident_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | Sí |
| 11 | Malware Analysis Agent | cybersecurity | `skill.malware_analysis.static_malware_analysis` — Static Malware Analysis | `yara_scanner` | `h_yara_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 11 | Malware Analysis Agent | cybersecurity | `skill.malware_analysis.dynamic_malware_analysis` — Dynamic Malware Analysis | `yara_scanner` | `h_yara_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 11 | Malware Analysis Agent | cybersecurity | `skill.malware_analysis.behavioral_analysis` — Behavioral Analysis | `yara_scanner` | `h_yara_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 11 | Malware Analysis Agent | cybersecurity | `skill.malware_analysis.malware_family_classification` — Malware Family Classification | `yara_scanner` | `h_yara_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 11 | Malware Analysis Agent | cybersecurity | `skill.malware_analysis.indicator_extraction` — Indicator Extraction | `ioc_analyzer` | `h_ioc_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 12 | Digital Forensics Agent | cybersecurity | `skill.digital_forensics.disk_forensics` — Disk Forensics | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 12 | Digital Forensics Agent | cybersecurity | `skill.digital_forensics.memory_forensics` — Memory Forensics | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 12 | Digital Forensics Agent | cybersecurity | `skill.digital_forensics.log_forensics` — Log Forensics | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 12 | Digital Forensics Agent | cybersecurity | `skill.digital_forensics.file_metadata_analysis` — File Metadata Analysis | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 12 | Digital Forensics Agent | cybersecurity | `skill.digital_forensics.evidence_chain_of_custody` — Evidence Chain of Custody | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 13 | Red Team Agent | cybersecurity | `skill.red_team.authorized_attack_simulation` — Authorized Attack Simulation | `sandbox_executor` | `h_sandbox_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 13 | Red Team Agent | cybersecurity | `skill.red_team.attack_path_analysis` — Attack Path Analysis | `sandbox_executor` | `h_sandbox_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 13 | Red Team Agent | cybersecurity | `skill.red_team.adversary_emulation` — Adversary Emulation | `sandbox_executor` | `h_sandbox_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 13 | Red Team Agent | cybersecurity | `skill.red_team.security_control_validation` — Security Control Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 13 | Red Team Agent | cybersecurity | `skill.red_team.red_team_reporting` — Red Team Reporting | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 14 | Blue Team Agent | cybersecurity | `skill.blue_team.defensive_control_assessment` — Defensive Control Assessment | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 14 | Blue Team Agent | cybersecurity | `skill.blue_team.detection_engineering` — Detection Engineering | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 14 | Blue Team Agent | cybersecurity | `skill.blue_team.defensive_architecture_review` — Defensive Architecture Review | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 14 | Blue Team Agent | cybersecurity | `skill.blue_team.security_monitoring_optimization` — Security Monitoring Optimization | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 14 | Blue Team Agent | cybersecurity | `skill.blue_team.defensive_validation` — Defensive Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 15 | Penetration Testing Agent | cybersecurity | `skill.penetration_testing.scope_validation` — Scope Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 15 | Penetration Testing Agent | cybersecurity | `skill.penetration_testing.security_test_planning` — Security Test Planning | `sandbox_executor` | `h_sandbox_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 15 | Penetration Testing Agent | cybersecurity | `skill.penetration_testing.controlled_exploit_validation` — Controlled Exploit Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 15 | Penetration Testing Agent | cybersecurity | `skill.penetration_testing.proof_of_concept_development` — Proof-of-Concept Development | `sandbox_executor` | `h_sandbox_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 15 | Penetration Testing Agent | cybersecurity | `skill.penetration_testing.penetration_test_reporting` — Penetration Test Reporting | `sandbox_executor` | `h_sandbox_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 16 | Identity Security Agent | cybersecurity | `skill.identity_security.identity_lifecycle_analysis` — Identity Lifecycle Analysis | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 16 | Identity Security Agent | cybersecurity | `skill.identity_security.privilege_escalation_detection` — Privilege Escalation Detection | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 16 | Identity Security Agent | cybersecurity | `skill.identity_security.access_control_auditing` — Access Control Auditing | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 16 | Identity Security Agent | cybersecurity | `skill.identity_security.authentication_risk_analysis` — Authentication Risk Analysis | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 16 | Identity Security Agent | cybersecurity | `skill.identity_security.identity_governance` — Identity Governance | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 17 | Endpoint Security Agent | cybersecurity | `skill.endpoint_security.endpoint_threat_detection` — Endpoint Threat Detection | `process_manager` | `h_process_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 17 | Endpoint Security Agent | cybersecurity | `skill.endpoint_security.process_behavior_analysis` — Process Behavior Analysis | `process_manager` | `h_process_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 17 | Endpoint Security Agent | cybersecurity | `skill.endpoint_security.endpoint_configuration_audit` — Endpoint Configuration Audit | `process_manager` | `h_process_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 17 | Endpoint Security Agent | cybersecurity | `skill.endpoint_security.persistence_detection` — Persistence Detection | `process_manager` | `h_process_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 17 | Endpoint Security Agent | cybersecurity | `skill.endpoint_security.endpoint_isolation_planning` — Endpoint Isolation Planning | `process_manager` | `h_process_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 18 | Container Security Agent | cybersecurity | `skill.container_security.container_image_scanning` — Container Image Scanning | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 18 | Container Security Agent | cybersecurity | `skill.container_security.runtime_container_monitoring` — Runtime Container Monitoring | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 18 | Container Security Agent | cybersecurity | `skill.container_security.container_privilege_analysis` — Container Privilege Analysis | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 18 | Container Security Agent | cybersecurity | `skill.container_security.kubernetes_security_assessment` — Kubernetes Security Assessment | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 18 | Container Security Agent | cybersecurity | `skill.container_security.container_supply_chain_analysis` — Container Supply Chain Analysis | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 19 | DevSecOps Agent | cybersecurity | `skill.devsecops.secure_ci_cd_assessment` — Secure CI/CD Assessment | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 19 | DevSecOps Agent | cybersecurity | `skill.devsecops.dependency_vulnerability_analysis` — Dependency Vulnerability Analysis | `vulnerability_scanner` | `h_vulnerability_scanner` | NO DISPONIBLE: devuelve unavailable | Sí |
| 19 | DevSecOps Agent | cybersecurity | `skill.devsecops.secret_detection` — Secret Detection | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 19 | DevSecOps Agent | cybersecurity | `skill.devsecops.infrastructure_as_code_security` — Infrastructure-as-Code Security | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 19 | DevSecOps Agent | cybersecurity | `skill.devsecops.security_pipeline_enforcement` — Security Pipeline Enforcement | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 20 | MCP Security Agent | cybersecurity | `skill.mcp_security.mcp_server_auditing` — MCP Server Auditing | `permission_manager` | `h_permission_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 20 | MCP Security Agent | cybersecurity | `skill.mcp_security.tool_permission_validation` — Tool Permission Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | Sí |
| 20 | MCP Security Agent | cybersecurity | `skill.mcp_security.mcp_identity_verification` — MCP Identity Verification | `policy_engine` | `h_policy_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 20 | MCP Security Agent | cybersecurity | `skill.mcp_security.tool_invocation_security` — Tool Invocation Security | `permission_manager` | `h_permission_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 20 | MCP Security Agent | cybersecurity | `skill.mcp_security.agent_to_tool_trust_assessment` — Agent-to-Tool Trust Assessment | `permission_manager` | `h_permission_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 21 | Software Architect Agent | software_engineering | `skill.software_architect.architecture_design` — Architecture Design | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 21 | Software Architect Agent | software_engineering | `skill.software_architect.design_pattern_selection` — Design Pattern Selection | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 21 | Software Architect Agent | software_engineering | `skill.software_architect.component_boundary_analysis` — Component Boundary Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 21 | Software Architect Agent | software_engineering | `skill.software_architect.system_scalability_design` — System Scalability Design | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 21 | Software Architect Agent | software_engineering | `skill.software_architect.architecture_decision_records` — Architecture Decision Records | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 22 | Backend Engineering Agent | software_engineering | `skill.backend_engineering.api_development` — API Development | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 22 | Backend Engineering Agent | software_engineering | `skill.backend_engineering.business_logic_implementation` — Business Logic Implementation | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 22 | Backend Engineering Agent | software_engineering | `skill.backend_engineering.database_integration` — Database Integration | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 22 | Backend Engineering Agent | software_engineering | `skill.backend_engineering.backend_performance_optimization` — Backend Performance Optimization | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 22 | Backend Engineering Agent | software_engineering | `skill.backend_engineering.backend_error_handling` — Backend Error Handling | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 23 | Frontend Engineering Agent | software_engineering | `skill.frontend_engineering.component_development` — Component Development | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 23 | Frontend Engineering Agent | software_engineering | `skill.frontend_engineering.state_management` — State Management | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 23 | Frontend Engineering Agent | software_engineering | `skill.frontend_engineering.responsive_interface_engineering` — Responsive Interface Engineering | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 23 | Frontend Engineering Agent | software_engineering | `skill.frontend_engineering.frontend_performance_optimization` — Frontend Performance Optimization | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 23 | Frontend Engineering Agent | software_engineering | `skill.frontend_engineering.accessibility_implementation` — Accessibility Implementation | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 24 | Full Stack Agent | software_engineering | `skill.full_stack.end_to_end_feature_development` — End-to-End Feature Development | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 24 | Full Stack Agent | software_engineering | `skill.full_stack.frontend_backend_integration` — Frontend-Backend Integration | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 24 | Full Stack Agent | software_engineering | `skill.full_stack.data_flow_engineering` — Data Flow Engineering | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 24 | Full Stack Agent | software_engineering | `skill.full_stack.full_stack_debugging` — Full Stack Debugging | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 24 | Full Stack Agent | software_engineering | `skill.full_stack.feature_delivery` — Feature Delivery | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 25 | Python Engineering Agent | software_engineering | `skill.python_engineering.python_application_development` — Python Application Development | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 25 | Python Engineering Agent | software_engineering | `skill.python_engineering.async_programming` — Async Programming | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 25 | Python Engineering Agent | software_engineering | `skill.python_engineering.python_package_engineering` — Python Package Engineering | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 25 | Python Engineering Agent | software_engineering | `skill.python_engineering.type_safety` — Type Safety | `static_analyzer` | `h_static_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 25 | Python Engineering Agent | software_engineering | `skill.python_engineering.python_performance_optimization` — Python Performance Optimization | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 26 | JavaScript and TypeScript Agent | software_engineering | `skill.javascript_and_typescript.typescript_architecture` — TypeScript Architecture | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 26 | JavaScript and TypeScript Agent | software_engineering | `skill.javascript_and_typescript.javascript_runtime_analysis` — JavaScript Runtime Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 26 | JavaScript and TypeScript Agent | software_engineering | `skill.javascript_and_typescript.module_engineering` — Module Engineering | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 26 | JavaScript and TypeScript Agent | software_engineering | `skill.javascript_and_typescript.async_execution` — Async Execution | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 26 | JavaScript and TypeScript Agent | software_engineering | `skill.javascript_and_typescript.type_system_validation` — Type System Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 27 | Database Engineering Agent | software_engineering | `skill.database_engineering.database_schema_design` — Database Schema Design | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 27 | Database Engineering Agent | software_engineering | `skill.database_engineering.query_optimization` — Query Optimization | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 27 | Database Engineering Agent | software_engineering | `skill.database_engineering.transaction_management` — Transaction Management | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 27 | Database Engineering Agent | software_engineering | `skill.database_engineering.database_migration` — Database Migration | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 27 | Database Engineering Agent | software_engineering | `skill.database_engineering.data_integrity_validation` — Data Integrity Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 28 | API Engineering Agent | software_engineering | `skill.api_engineering.rest_api_design` — REST API Design | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 28 | API Engineering Agent | software_engineering | `skill.api_engineering.graphql_engineering` — GraphQL Engineering | `knowledge_graph` | `h_knowledge_graph` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 28 | API Engineering Agent | software_engineering | `skill.api_engineering.api_versioning` — API Versioning | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 28 | API Engineering Agent | software_engineering | `skill.api_engineering.contract_validation` — Contract Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 28 | API Engineering Agent | software_engineering | `skill.api_engineering.api_documentation` — API Documentation | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 29 | Software Testing Agent | software_engineering | `skill.software_testing.unit_test_generation` — Unit Test Generation | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 29 | Software Testing Agent | software_engineering | `skill.software_testing.integration_testing` — Integration Testing | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 29 | Software Testing Agent | software_engineering | `skill.software_testing.end_to_end_testing` — End-to-End Testing | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 29 | Software Testing Agent | software_engineering | `skill.software_testing.regression_testing` — Regression Testing | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 29 | Software Testing Agent | software_engineering | `skill.software_testing.test_coverage_analysis` — Test Coverage Analysis | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 30 | Debugging Agent | software_engineering | `skill.debugging.root_cause_analysis` — Root Cause Analysis | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 30 | Debugging Agent | software_engineering | `skill.debugging.stack_trace_analysis` — Stack Trace Analysis | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 30 | Debugging Agent | software_engineering | `skill.debugging.runtime_error_diagnosis` — Runtime Error Diagnosis | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 30 | Debugging Agent | software_engineering | `skill.debugging.memory_leak_detection` — Memory Leak Detection | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 30 | Debugging Agent | software_engineering | `skill.debugging.bug_reproduction` — Bug Reproduction | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 31 | Code Review Agent | software_engineering | `skill.code_review.static_code_review` — Static Code Review | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 31 | Code Review Agent | software_engineering | `skill.code_review.logic_error_detection` — Logic Error Detection | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 31 | Code Review Agent | software_engineering | `skill.code_review.maintainability_assessment` — Maintainability Assessment | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 31 | Code Review Agent | software_engineering | `skill.code_review.security_code_review` — Security Code Review | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 31 | Code Review Agent | software_engineering | `skill.code_review.code_quality_scoring` — Code Quality Scoring | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 32 | Refactoring Agent | software_engineering | `skill.refactoring.code_simplification` — Code Simplification | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 32 | Refactoring Agent | software_engineering | `skill.refactoring.legacy_code_modernization` — Legacy Code Modernization | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 32 | Refactoring Agent | software_engineering | `skill.refactoring.duplicate_code_elimination` — Duplicate Code Elimination | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 32 | Refactoring Agent | software_engineering | `skill.refactoring.module_decomposition` — Module Decomposition | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 32 | Refactoring Agent | software_engineering | `skill.refactoring.refactoring_validation` — Refactoring Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 33 | Performance Engineering Agent | software_engineering | `skill.performance_engineering.cpu_profiling` — CPU Profiling | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 33 | Performance Engineering Agent | software_engineering | `skill.performance_engineering.memory_profiling` — Memory Profiling | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 33 | Performance Engineering Agent | software_engineering | `skill.performance_engineering.latency_optimization` — Latency Optimization | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 33 | Performance Engineering Agent | software_engineering | `skill.performance_engineering.throughput_optimization` — Throughput Optimization | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 33 | Performance Engineering Agent | software_engineering | `skill.performance_engineering.load_testing_analysis` — Load Testing Analysis | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 34 | Software Reliability Agent | software_engineering | `skill.software_reliability.fault_tolerance_design` — Fault Tolerance Design | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 34 | Software Reliability Agent | software_engineering | `skill.software_reliability.retry_strategy_engineering` — Retry Strategy Engineering | `planner_engine` | `h_planner_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 34 | Software Reliability Agent | software_engineering | `skill.software_reliability.circuit_breaker_design` — Circuit Breaker Design | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 34 | Software Reliability Agent | software_engineering | `skill.software_reliability.recovery_validation` — Recovery Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 34 | Software Reliability Agent | software_engineering | `skill.software_reliability.reliability_assessment` — Reliability Assessment | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 35 | Documentation Engineering Agent | software_engineering | `skill.documentation_engineering.technical_documentation` — Technical Documentation | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 35 | Documentation Engineering Agent | software_engineering | `skill.documentation_engineering.api_reference_generation` — API Reference Generation | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 35 | Documentation Engineering Agent | software_engineering | `skill.documentation_engineering.architecture_documentation` — Architecture Documentation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 35 | Documentation Engineering Agent | software_engineering | `skill.documentation_engineering.code_documentation` — Code Documentation | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 35 | Documentation Engineering Agent | software_engineering | `skill.documentation_engineering.documentation_consistency_audit` — Documentation Consistency Audit | `audit_logger` | `h_audit_logger` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 36 | Web Research Agent | web | `skill.web_research.multi_source_research` — Multi-Source Research | `web_search` | `h_web_search` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 36 | Web Research Agent | web | `skill.web_research.source_verification` — Source Verification | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 36 | Web Research Agent | web | `skill.web_research.information_extraction` — Information Extraction | `html_parser` | `h_html_parser` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 36 | Web Research Agent | web | `skill.web_research.research_synthesis` — Research Synthesis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 36 | Web Research Agent | web | `skill.web_research.evidence_based_reporting` — Evidence-Based Reporting | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 37 | Web Automation Agent | web | `skill.web_automation.browser_automation` — Browser Automation | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 37 | Web Automation Agent | web | `skill.web_automation.form_automation` — Form Automation | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 37 | Web Automation Agent | web | `skill.web_automation.workflow_automation` — Workflow Automation | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 37 | Web Automation Agent | web | `skill.web_automation.browser_state_management` — Browser State Management | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 37 | Web Automation Agent | web | `skill.web_automation.automation_error_recovery` — Automation Error Recovery | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 38 | Web Scraping Agent | web | `skill.web_scraping.html_extraction` — HTML Extraction | `html_parser` | `h_html_parser` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 38 | Web Scraping Agent | web | `skill.web_scraping.dom_analysis` — DOM Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 38 | Web Scraping Agent | web | `skill.web_scraping.structured_data_extraction` — Structured Data Extraction | `html_parser` | `h_html_parser` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 38 | Web Scraping Agent | web | `skill.web_scraping.pagination_handling` — Pagination Handling | `web_browser` | `h_web_browser` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 38 | Web Scraping Agent | web | `skill.web_scraping.scraping_quality_validation` — Scraping Quality Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 39 | SEO Agent | web | `skill.seo.technical_seo_audit` — Technical SEO Audit | `audit_logger` | `h_audit_logger` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 39 | SEO Agent | web | `skill.seo.keyword_research` — Keyword Research | `web_search` | `h_web_search` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 39 | SEO Agent | web | `skill.seo.metadata_optimization` — Metadata Optimization | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 39 | SEO Agent | web | `skill.seo.structured_data_validation` — Structured Data Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 39 | SEO Agent | web | `skill.seo.search_performance_analysis` — Search Performance Analysis | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 40 | UI/UX Agent | web | `skill.ui_ux.user_journey_analysis` — User Journey Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 40 | UI/UX Agent | web | `skill.ui_ux.interface_usability_evaluation` — Interface Usability Evaluation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 40 | UI/UX Agent | web | `skill.ui_ux.interaction_design` — Interaction Design | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 40 | UI/UX Agent | web | `skill.ui_ux.design_system_analysis` — Design System Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 40 | UI/UX Agent | web | `skill.ui_ux.accessibility_review` — Accessibility Review | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 41 | Web Performance Agent | web | `skill.web_performance.core_web_vitals_analysis` — Core Web Vitals Analysis | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 41 | Web Performance Agent | web | `skill.web_performance.asset_optimization` — Asset Optimization | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 41 | Web Performance Agent | web | `skill.web_performance.rendering_optimization` — Rendering Optimization | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 41 | Web Performance Agent | web | `skill.web_performance.caching_strategy_analysis` — Caching Strategy Analysis | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 41 | Web Performance Agent | web | `skill.web_performance.network_performance_analysis` — Network Performance Analysis | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 42 | E-commerce Agent | web | `skill.e_commerce.product_catalog_engineering` — Product Catalog Engineering | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 42 | E-commerce Agent | web | `skill.e_commerce.checkout_flow_analysis` — Checkout Flow Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 42 | E-commerce Agent | web | `skill.e_commerce.payment_integration_review` — Payment Integration Review | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 42 | E-commerce Agent | web | `skill.e_commerce.inventory_workflow_analysis` — Inventory Workflow Analysis | `asset_discovery` | `h_asset_discovery` | NO DISPONIBLE: devuelve unavailable | No |
| 42 | E-commerce Agent | web | `skill.e_commerce.e_commerce_security_review` — E-commerce Security Review | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 43 | Web Infrastructure Agent | web | `skill.web_infrastructure.dns_configuration_analysis` — DNS Configuration Analysis | `dns_lookup` | `h_dns_lookup` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 43 | Web Infrastructure Agent | web | `skill.web_infrastructure.tls_certificate_validation` — TLS Certificate Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 43 | Web Infrastructure Agent | web | `skill.web_infrastructure.reverse_proxy_configuration` — Reverse Proxy Configuration | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 43 | Web Infrastructure Agent | web | `skill.web_infrastructure.cdn_architecture` — CDN Architecture | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 43 | Web Infrastructure Agent | web | `skill.web_infrastructure.web_server_diagnostics` — Web Server Diagnostics | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 44 | Content Intelligence Agent | web | `skill.content_intelligence.content_classification` — Content Classification | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 44 | Content Intelligence Agent | web | `skill.content_intelligence.entity_extraction` — Entity Extraction | `knowledge_graph` | `h_knowledge_graph` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 44 | Content Intelligence Agent | web | `skill.content_intelligence.content_quality_analysis` — Content Quality Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 44 | Content Intelligence Agent | web | `skill.content_intelligence.semantic_content_search` — Semantic Content Search | `vector_search` | `h_vector_search` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 44 | Content Intelligence Agent | web | `skill.content_intelligence.knowledge_organization` — Knowledge Organization | `knowledge_graph` | `h_knowledge_graph` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 45 | Web Accessibility Agent | web | `skill.web_accessibility.wcag_assessment` — WCAG Assessment | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 45 | Web Accessibility Agent | web | `skill.web_accessibility.keyboard_navigation_audit` — Keyboard Navigation Audit | `audit_logger` | `h_audit_logger` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 45 | Web Accessibility Agent | web | `skill.web_accessibility.screen_reader_compatibility` — Screen Reader Compatibility | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 45 | Web Accessibility Agent | web | `skill.web_accessibility.semantic_html_validation` — Semantic HTML Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 45 | Web Accessibility Agent | web | `skill.web_accessibility.accessibility_remediation` — Accessibility Remediation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 46 | DevOps Agent | infrastructure | `skill.devops.deployment_automation` — Deployment Automation | `deployment_manager` | `h_deployment_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 46 | DevOps Agent | infrastructure | `skill.devops.environment_configuration` — Environment Configuration | `code_writer` | `h_code_writer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 46 | DevOps Agent | infrastructure | `skill.devops.build_pipeline_engineering` — Build Pipeline Engineering | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 46 | DevOps Agent | infrastructure | `skill.devops.release_management` — Release Management | `deployment_manager` | `h_deployment_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 46 | DevOps Agent | infrastructure | `skill.devops.deployment_verification` — Deployment Verification | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 47 | Cloud Infrastructure Agent | infrastructure | `skill.cloud_infrastructure.infrastructure_provisioning` — Infrastructure Provisioning | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 47 | Cloud Infrastructure Agent | infrastructure | `skill.cloud_infrastructure.cloud_resource_management` — Cloud Resource Management | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 47 | Cloud Infrastructure Agent | infrastructure | `skill.cloud_infrastructure.infrastructure_cost_analysis` — Infrastructure Cost Analysis | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 47 | Cloud Infrastructure Agent | infrastructure | `skill.cloud_infrastructure.high_availability_design` — High Availability Design | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 47 | Cloud Infrastructure Agent | infrastructure | `skill.cloud_infrastructure.infrastructure_security` — Infrastructure Security | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 48 | Kubernetes Agent | infrastructure | `skill.kubernetes.cluster_diagnostics` — Cluster Diagnostics | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 48 | Kubernetes Agent | infrastructure | `skill.kubernetes.workload_management` — Workload Management | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 48 | Kubernetes Agent | infrastructure | `skill.kubernetes.service_networking` — Service Networking | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 48 | Kubernetes Agent | infrastructure | `skill.kubernetes.kubernetes_policy_enforcement` — Kubernetes Policy Enforcement | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 48 | Kubernetes Agent | infrastructure | `skill.kubernetes.cluster_reliability` — Cluster Reliability | `docker_manager` | `h_docker_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 49 | Linux Systems Agent | infrastructure | `skill.linux_systems.process_management` — Process Management | `process_manager` | `h_process_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 49 | Linux Systems Agent | infrastructure | `skill.linux_systems.linux_performance_analysis` — Linux Performance Analysis | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 49 | Linux Systems Agent | infrastructure | `skill.linux_systems.filesystem_diagnostics` — Filesystem Diagnostics | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 49 | Linux Systems Agent | infrastructure | `skill.linux_systems.system_service_management` — System Service Management | `shell_executor` | `h_shell_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 49 | Linux Systems Agent | infrastructure | `skill.linux_systems.linux_hardening` — Linux Hardening | `shell_executor` | `h_shell_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 50 | Windows Systems Agent | infrastructure | `skill.windows_systems.windows_event_analysis` — Windows Event Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 50 | Windows Systems Agent | infrastructure | `skill.windows_systems.powershell_automation` — PowerShell Automation | `shell_executor` | `h_shell_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 50 | Windows Systems Agent | infrastructure | `skill.windows_systems.windows_service_diagnostics` — Windows Service Diagnostics | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 50 | Windows Systems Agent | infrastructure | `skill.windows_systems.active_directory_auditing` — Active Directory Auditing | `audit_logger` | `h_audit_logger` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 50 | Windows Systems Agent | infrastructure | `skill.windows_systems.windows_hardening` — Windows Hardening | `shell_executor` | `h_shell_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 51 | CI/CD Agent | infrastructure | `skill.ci_cd.workflow_design` — Workflow Design | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 51 | CI/CD Agent | infrastructure | `skill.ci_cd.build_validation` — Build Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 51 | CI/CD Agent | infrastructure | `skill.ci_cd.automated_quality_gates` — Automated Quality Gates | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 51 | CI/CD Agent | infrastructure | `skill.ci_cd.artifact_management` — Artifact Management | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 51 | CI/CD Agent | infrastructure | `skill.ci_cd.pipeline_security` — Pipeline Security | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 52 | Observability Agent | infrastructure | `skill.observability.metrics_analysis` — Metrics Analysis | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 52 | Observability Agent | infrastructure | `skill.observability.log_aggregation` — Log Aggregation | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 52 | Observability Agent | infrastructure | `skill.observability.distributed_tracing` — Distributed Tracing | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 52 | Observability Agent | infrastructure | `skill.observability.anomaly_detection` — Anomaly Detection | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 52 | Observability Agent | infrastructure | `skill.observability.observability_dashboard_design` — Observability Dashboard Design | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 53 | Database Operations Agent | infrastructure | `skill.database_operations.database_backup` — Database Backup | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 53 | Database Operations Agent | infrastructure | `skill.database_operations.database_recovery` — Database Recovery | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 53 | Database Operations Agent | infrastructure | `skill.database_operations.replication_monitoring` — Replication Monitoring | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 53 | Database Operations Agent | infrastructure | `skill.database_operations.database_availability` — Database Availability | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 53 | Database Operations Agent | infrastructure | `skill.database_operations.database_operational_auditing` — Database Operational Auditing | `sql_executor` | `h_sql_executor` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 54 | Network Infrastructure Agent | infrastructure | `skill.network_infrastructure.routing_analysis` — Routing Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 54 | Network Infrastructure Agent | infrastructure | `skill.network_infrastructure.firewall_configuration_audit` — Firewall Configuration Audit | `audit_logger` | `h_audit_logger` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 54 | Network Infrastructure Agent | infrastructure | `skill.network_infrastructure.load_balancer_configuration` — Load Balancer Configuration | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 54 | Network Infrastructure Agent | infrastructure | `skill.network_infrastructure.network_reliability` — Network Reliability | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 54 | Network Infrastructure Agent | infrastructure | `skill.network_infrastructure.network_troubleshooting` — Network Troubleshooting | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 55 | Disaster Recovery Agent | infrastructure | `skill.disaster_recovery.recovery_planning` — Recovery Planning | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 55 | Disaster Recovery Agent | infrastructure | `skill.disaster_recovery.backup_verification` — Backup Verification | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 55 | Disaster Recovery Agent | infrastructure | `skill.disaster_recovery.failover_testing` — Failover Testing | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 55 | Disaster Recovery Agent | infrastructure | `skill.disaster_recovery.recovery_time_analysis` — Recovery Time Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 55 | Disaster Recovery Agent | infrastructure | `skill.disaster_recovery.business_continuity_assessment` — Business Continuity Assessment | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 56 | AI Architect Agent | ai_agents | `skill.ai_architect.ai_system_architecture` — AI System Architecture | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 56 | AI Architect Agent | ai_agents | `skill.ai_architect.model_selection` — Model Selection | `model_registry` | `h_model_registry` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 56 | AI Architect Agent | ai_agents | `skill.ai_architect.inference_architecture` — Inference Architecture | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 56 | AI Architect Agent | ai_agents | `skill.ai_architect.ai_resource_optimization` — AI Resource Optimization | `cloud_manager` | `h_cloud_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 56 | AI Architect Agent | ai_agents | `skill.ai_architect.ai_system_evaluation` — AI System Evaluation | `model_evaluator` | `h_model_evaluator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 57 | LLM Engineering Agent | ai_agents | `skill.llm_engineering.prompt_engineering` — Prompt Engineering | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 57 | LLM Engineering Agent | ai_agents | `skill.llm_engineering.context_window_optimization` — Context Window Optimization | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 57 | LLM Engineering Agent | ai_agents | `skill.llm_engineering.structured_output_engineering` — Structured Output Engineering | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 57 | LLM Engineering Agent | ai_agents | `skill.llm_engineering.model_evaluation` — Model Evaluation | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 57 | LLM Engineering Agent | ai_agents | `skill.llm_engineering.llm_integration` — LLM Integration | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 58 | Multi-Agent Orchestration Agent | ai_agents | `skill.multi_orchestration.agent_coordination` — Agent Coordination | `agent_orchestrator` | `h_agent_orchestrator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 58 | Multi-Agent Orchestration Agent | ai_agents | `skill.multi_orchestration.task_delegation` — Task Delegation | `agent_orchestrator` | `h_agent_orchestrator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 58 | Multi-Agent Orchestration Agent | ai_agents | `skill.multi_orchestration.agent_lifecycle_management` — Agent Lifecycle Management | `agent_orchestrator` | `h_agent_orchestrator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 58 | Multi-Agent Orchestration Agent | ai_agents | `skill.multi_orchestration.inter_agent_communication` — Inter-Agent Communication | `agent_orchestrator` | `h_agent_orchestrator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 58 | Multi-Agent Orchestration Agent | ai_agents | `skill.multi_orchestration.multi_agent_conflict_resolution` — Multi-Agent Conflict Resolution | `agent_orchestrator` | `h_agent_orchestrator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 59 | AI Security Agent | ai_agents | `skill.ai_security.prompt_injection_detection` — Prompt Injection Detection | `http_security_tester` | `h_http_security_tester` | NO DISPONIBLE: devuelve unavailable | Sí |
| 59 | AI Security Agent | ai_agents | `skill.ai_security.model_output_validation` — Model Output Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 59 | AI Security Agent | ai_agents | `skill.ai_security.ai_data_leakage_prevention` — AI Data Leakage Prevention | `code_analyzer` | `h_code_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 59 | AI Security Agent | ai_agents | `skill.ai_security.model_abuse_detection` — Model Abuse Detection | `model_evaluator` | `h_model_evaluator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 59 | AI Security Agent | ai_agents | `skill.ai_security.ai_permission_enforcement` — AI Permission Enforcement | `permission_manager` | `h_permission_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 60 | RAG Engineering Agent | ai_agents | `skill.rag_engineering.document_ingestion` — Document Ingestion | `document_parser` | `h_document_parser` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 60 | RAG Engineering Agent | ai_agents | `skill.rag_engineering.chunking_optimization` — Chunking Optimization | `data_transformer` | `h_data_transformer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 60 | RAG Engineering Agent | ai_agents | `skill.rag_engineering.embedding_retrieval` — Embedding Retrieval | `embedding_generator` | `h_embedding_generator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 60 | RAG Engineering Agent | ai_agents | `skill.rag_engineering.context_re_ranking` — Context Re-ranking | `memory_manager` | `h_memory_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 60 | RAG Engineering Agent | ai_agents | `skill.rag_engineering.retrieval_evaluation` — Retrieval Evaluation | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 61 | Machine Learning Agent | ai_agents | `skill.machine_learning.dataset_preparation` — Dataset Preparation | `data_transformer` | `h_data_transformer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 61 | Machine Learning Agent | ai_agents | `skill.machine_learning.model_training` — Model Training | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 61 | Machine Learning Agent | ai_agents | `skill.machine_learning.model_evaluation` — Model Evaluation | `model_evaluator` | `h_model_evaluator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 61 | Machine Learning Agent | ai_agents | `skill.machine_learning.hyperparameter_optimization` — Hyperparameter Optimization | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 61 | Machine Learning Agent | ai_agents | `skill.machine_learning.model_deployment` — Model Deployment | `deployment_manager` | `h_deployment_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 62 | Model Fine-Tuning Agent | ai_agents | `skill.model_fine_tuning.fine_tuning_dataset_engineering` — Fine-Tuning Dataset Engineering | `data_transformer` | `h_data_transformer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 62 | Model Fine-Tuning Agent | ai_agents | `skill.model_fine_tuning.training_configuration` — Training Configuration | `training_config_validator` | `h_training_config_validator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 62 | Model Fine-Tuning Agent | ai_agents | `skill.model_fine_tuning.training_diagnostics` — Training Diagnostics | `debugger` | `h_debugger` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 62 | Model Fine-Tuning Agent | ai_agents | `skill.model_fine_tuning.checkpoint_evaluation` — Checkpoint Evaluation | `model_evaluator` | `h_model_evaluator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 62 | Model Fine-Tuning Agent | ai_agents | `skill.model_fine_tuning.model_regression_testing` — Model Regression Testing | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 63 | AI Evaluation Agent | ai_agents | `skill.ai_evaluation.benchmark_engineering` — Benchmark Engineering | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 63 | AI Evaluation Agent | ai_agents | `skill.ai_evaluation.hallucination_assessment` — Hallucination Assessment | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 63 | AI Evaluation Agent | ai_agents | `skill.ai_evaluation.reasoning_evaluation` — Reasoning Evaluation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 63 | AI Evaluation Agent | ai_agents | `skill.ai_evaluation.tool_use_evaluation` — Tool-Use Evaluation | `model_evaluator` | `h_model_evaluator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 63 | AI Evaluation Agent | ai_agents | `skill.ai_evaluation.model_quality_reporting` — Model Quality Reporting | `model_evaluator` | `h_model_evaluator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 64 | AI Memory Agent | ai_agents | `skill.ai_memory.context_management` — Context Management | `memory_manager` | `h_memory_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 64 | AI Memory Agent | ai_agents | `skill.ai_memory.long_term_memory_retrieval` — Long-Term Memory Retrieval | `memory_manager` | `h_memory_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 64 | AI Memory Agent | ai_agents | `skill.ai_memory.memory_consolidation` — Memory Consolidation | `memory_manager` | `h_memory_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 64 | AI Memory Agent | ai_agents | `skill.ai_memory.memory_consistency_validation` — Memory Consistency Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 64 | AI Memory Agent | ai_agents | `skill.ai_memory.memory_lifecycle_management` — Memory Lifecycle Management | `memory_manager` | `h_memory_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 65 | AI Inference Agent | ai_agents | `skill.ai_inference.inference_runtime_management` — Inference Runtime Management | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 65 | AI Inference Agent | ai_agents | `skill.ai_inference.gpu_resource_scheduling` — GPU Resource Scheduling | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 65 | AI Inference Agent | ai_agents | `skill.ai_inference.model_serving` — Model Serving | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 65 | AI Inference Agent | ai_agents | `skill.ai_inference.inference_latency_optimization` — Inference Latency Optimization | `llm_inference` | `h_llm_inference` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 65 | AI Inference Agent | ai_agents | `skill.ai_inference.runtime_health_monitoring` — Runtime Health Monitoring | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 66 | Logical Reasoning Agent | reasoning | `skill.logical_reasoning.deductive_reasoning` — Deductive Reasoning | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 66 | Logical Reasoning Agent | reasoning | `skill.logical_reasoning.inductive_reasoning` — Inductive Reasoning | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 66 | Logical Reasoning Agent | reasoning | `skill.logical_reasoning.abductive_reasoning` — Abductive Reasoning | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 66 | Logical Reasoning Agent | reasoning | `skill.logical_reasoning.logical_consistency_checking` — Logical Consistency Checking | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 66 | Logical Reasoning Agent | reasoning | `skill.logical_reasoning.contradiction_detection` — Contradiction Detection | `log_analyzer` | `h_log_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 67 | Critical Thinking Agent | reasoning | `skill.critical_thinking.assumption_detection` — Assumption Detection | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 67 | Critical Thinking Agent | reasoning | `skill.critical_thinking.argument_evaluation` — Argument Evaluation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 67 | Critical Thinking Agent | reasoning | `skill.critical_thinking.evidence_assessment` — Evidence Assessment | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 67 | Critical Thinking Agent | reasoning | `skill.critical_thinking.counterargument_generation` — Counterargument Generation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 67 | Critical Thinking Agent | reasoning | `skill.critical_thinking.bias_detection` — Bias Detection | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 68 | Strategic Planning Agent | reasoning | `skill.strategic_planning.goal_decomposition` — Goal Decomposition | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 68 | Strategic Planning Agent | reasoning | `skill.strategic_planning.strategic_option_analysis` — Strategic Option Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 68 | Strategic Planning Agent | reasoning | `skill.strategic_planning.resource_prioritization` — Resource Prioritization | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 68 | Strategic Planning Agent | reasoning | `skill.strategic_planning.risk_adjusted_planning` — Risk-Adjusted Planning | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 68 | Strategic Planning Agent | reasoning | `skill.strategic_planning.execution_roadmap_generation` — Execution Roadmap Generation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 69 | Decision Intelligence Agent | reasoning | `skill.decision_intelligence.multi_criteria_decision_analysis` — Multi-Criteria Decision Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 69 | Decision Intelligence Agent | reasoning | `skill.decision_intelligence.decision_tree_construction` — Decision Tree Construction | `planner_engine` | `h_planner_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 69 | Decision Intelligence Agent | reasoning | `skill.decision_intelligence.uncertainty_evaluation` — Uncertainty Evaluation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 69 | Decision Intelligence Agent | reasoning | `skill.decision_intelligence.trade_off_analysis` — Trade-Off Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 69 | Decision Intelligence Agent | reasoning | `skill.decision_intelligence.decision_auditing` — Decision Auditing | `audit_logger` | `h_audit_logger` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 70 | Mathematical Reasoning Agent | reasoning | `skill.mathematical_reasoning.symbolic_reasoning` — Symbolic Reasoning | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 70 | Mathematical Reasoning Agent | reasoning | `skill.mathematical_reasoning.numerical_analysis` — Numerical Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 70 | Mathematical Reasoning Agent | reasoning | `skill.mathematical_reasoning.statistical_calculations` — Statistical Calculations | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 70 | Mathematical Reasoning Agent | reasoning | `skill.mathematical_reasoning.mathematical_verification` — Mathematical Verification | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 70 | Mathematical Reasoning Agent | reasoning | `skill.mathematical_reasoning.optimization_problems` — Optimization Problems | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 71 | Research Intelligence Agent | reasoning | `skill.research_intelligence.research_question_formulation` — Research Question Formulation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 71 | Research Intelligence Agent | reasoning | `skill.research_intelligence.literature_analysis` — Literature Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 71 | Research Intelligence Agent | reasoning | `skill.research_intelligence.hypothesis_generation` — Hypothesis Generation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 71 | Research Intelligence Agent | reasoning | `skill.research_intelligence.evidence_synthesis` — Evidence Synthesis | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 71 | Research Intelligence Agent | reasoning | `skill.research_intelligence.research_gap_identification` — Research Gap Identification | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 72 | Problem Solving Agent | reasoning | `skill.problem_solving.problem_decomposition` — Problem Decomposition | `planner_engine` | `h_planner_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 72 | Problem Solving Agent | reasoning | `skill.problem_solving.constraint_analysis` — Constraint Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 72 | Problem Solving Agent | reasoning | `skill.problem_solving.solution_generation` — Solution Generation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 72 | Problem Solving Agent | reasoning | `skill.problem_solving.solution_verification` — Solution Verification | `test_generator` | `h_test_generator` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 72 | Problem Solving Agent | reasoning | `skill.problem_solving.root_cause_reasoning` — Root Cause Reasoning | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 73 | Knowledge Graph Agent | reasoning | `skill.knowledge_graph.entity_resolution` — Entity Resolution | `knowledge_graph` | `h_knowledge_graph` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 73 | Knowledge Graph Agent | reasoning | `skill.knowledge_graph.relationship_extraction` — Relationship Extraction | `knowledge_graph` | `h_knowledge_graph` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 73 | Knowledge Graph Agent | reasoning | `skill.knowledge_graph.knowledge_graph_construction` — Knowledge Graph Construction | `knowledge_graph` | `h_knowledge_graph` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 73 | Knowledge Graph Agent | reasoning | `skill.knowledge_graph.semantic_reasoning` — Semantic Reasoning | `knowledge_graph` | `h_knowledge_graph` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 73 | Knowledge Graph Agent | reasoning | `skill.knowledge_graph.knowledge_graph_validation` — Knowledge Graph Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 74 | Predictive Intelligence Agent | reasoning | `skill.predictive_intelligence.trend_analysis` — Trend Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 74 | Predictive Intelligence Agent | reasoning | `skill.predictive_intelligence.forecasting` — Forecasting | `analytics_engine` | `h_analytics_engine` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 74 | Predictive Intelligence Agent | reasoning | `skill.predictive_intelligence.scenario_simulation` — Scenario Simulation | `analytics_engine` | `h_analytics_engine` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 74 | Predictive Intelligence Agent | reasoning | `skill.predictive_intelligence.probability_estimation` — Probability Estimation | `analytics_engine` | `h_analytics_engine` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 74 | Predictive Intelligence Agent | reasoning | `skill.predictive_intelligence.predictive_model_evaluation` — Predictive Model Evaluation | `model_evaluator` | `h_model_evaluator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 75 | Autonomous Planning Agent | reasoning | `skill.autonomous_planning.goal_oriented_planning` — Goal-Oriented Planning | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 75 | Autonomous Planning Agent | reasoning | `skill.autonomous_planning.action_sequencing` — Action Sequencing | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 75 | Autonomous Planning Agent | reasoning | `skill.autonomous_planning.dynamic_plan_adaptation` — Dynamic Plan Adaptation | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 75 | Autonomous Planning Agent | reasoning | `skill.autonomous_planning.dependency_resolution` — Dependency Resolution | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 75 | Autonomous Planning Agent | reasoning | `skill.autonomous_planning.plan_execution_monitoring` — Plan Execution Monitoring | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 76 | Data Engineering Agent | data_automation | `skill.data_engineering.data_pipeline_development` — Data Pipeline Development | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 76 | Data Engineering Agent | data_automation | `skill.data_engineering.etl_elt_engineering` — ETL/ELT Engineering | `data_transformer` | `h_data_transformer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 76 | Data Engineering Agent | data_automation | `skill.data_engineering.data_quality_validation` — Data Quality Validation | `evidence_store` | `evidence_handler_or_unknown` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 76 | Data Engineering Agent | data_automation | `skill.data_engineering.data_transformation` — Data Transformation | `data_transformer` | `h_data_transformer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 76 | Data Engineering Agent | data_automation | `skill.data_engineering.pipeline_monitoring` — Pipeline Monitoring | `dependency_analyzer` | `h_dependency_analyzer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 77 | Data Science Agent | data_automation | `skill.data_science.exploratory_data_analysis` — Exploratory Data Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 77 | Data Science Agent | data_automation | `skill.data_science.feature_engineering` — Feature Engineering | `data_transformer` | `h_data_transformer` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 77 | Data Science Agent | data_automation | `skill.data_science.statistical_modeling` — Statistical Modeling | `analytics_engine` | `h_analytics_engine` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 77 | Data Science Agent | data_automation | `skill.data_science.data_visualization` — Data Visualization | `data_validator` | `h_data_validator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 77 | Data Science Agent | data_automation | `skill.data_science.experiment_analysis` — Experiment Analysis | `reasoning_engine` | `h_reasoning_engine` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 78 | Business Intelligence Agent | data_automation | `skill.business_intelligence.kpi_engineering` — KPI Engineering | `data_validator` | `h_data_validator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 78 | Business Intelligence Agent | data_automation | `skill.business_intelligence.dashboard_generation` — Dashboard Generation | `data_validator` | `h_data_validator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 78 | Business Intelligence Agent | data_automation | `skill.business_intelligence.business_metrics_analysis` — Business Metrics Analysis | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 78 | Business Intelligence Agent | data_automation | `skill.business_intelligence.operational_reporting` — Operational Reporting | `data_validator` | `h_data_validator` | LOCAL/DETERMINISTA: no acredita integración externa | No |
| 78 | Business Intelligence Agent | data_automation | `skill.business_intelligence.performance_intelligence` — Performance Intelligence | `profiler` | `h_profiler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 79 | Workflow Automation Agent | data_automation | `skill.workflow_automation.workflow_design` — Workflow Design | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 79 | Workflow Automation Agent | data_automation | `skill.workflow_automation.event_driven_automation` — Event-Driven Automation | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 79 | Workflow Automation Agent | data_automation | `skill.workflow_automation.task_scheduling` — Task Scheduling | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 79 | Workflow Automation Agent | data_automation | `skill.workflow_automation.workflow_state_management` — Workflow State Management | `task_scheduler` | `h_task_scheduler` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 79 | Workflow Automation Agent | data_automation | `skill.workflow_automation.automation_monitoring` — Automation Monitoring | `monitoring_client` | `h_monitoring_client` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 80 | Digital Operations Agent | data_automation | `skill.digital_operations.operational_process_analysis` — Operational Process Analysis | `git_manager` | `h_git_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 80 | Digital Operations Agent | data_automation | `skill.digital_operations.service_coordination` — Service Coordination | `git_manager` | `h_git_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 80 | Digital Operations Agent | data_automation | `skill.digital_operations.resource_allocation` — Resource Allocation | `git_manager` | `h_git_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 80 | Digital Operations Agent | data_automation | `skill.digital_operations.operational_risk_detection` — Operational Risk Detection | `git_manager` | `h_git_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |
| 80 | Digital Operations Agent | data_automation | `skill.digital_operations.operational_optimization` — Operational Optimization | `git_manager` | `h_git_manager` | PARCIAL/STUB: sin runtime/proveedor o respuesta vacía | No |

## Herramientas sin skill asignada

- `http_client` → `h_http_client`
- `web_scraper` → `h_web_scraper`
- `dom_inspector` → `h_dom_inspector`
- `whois_lookup` → `h_whois_lookup`
- `tls_inspector` → `h_tls_inspector`
- `url_analyzer` → `h_url_analyzer`
- `service_detector` → `h_service_detector`
- `cve_lookup` → `h_cve_lookup`
- `cvss_calculator` → `h_cvss_calculator`
- `nmap_adapter` → `h_nmap_adapter`
- `ssl_security_checker` → `h_ssl_security_checker`
- `code_reader` → `h_code_reader`
- `code_search` → `h_code_search`
- `test_runner` → `h_test_runner`
- `package_manager` → `h_package_manager`
- `file_manager` → `h_file_manager`
- `kubernetes_manager` → `h_kubernetes_manager`
- `ci_cd_manager` → `h_ci_cd_manager`
- `log_collector` → `h_log_collector`
- `database_manager` → `h_database_manager`
- `secret_vault` → `h_secret_vault`
- `approval_manager` → `h_approval_manager`

## Reglas de clasificación

- **NO DISPONIBLE:** handler declara `unavailable` o no ejecuta la operación.
- **PARCIAL/STUB:** handler devuelve datos vacíos, `executed=False` o reconoce que no tiene runtime/proveedor.
- **LOCAL/DETERMINISTA:** transforma o analiza datos locales; no equivale a integración externa ni a capacidad de seguridad completa.
- La clasificación se aplica a la herramienta asignada, no al nombre de marketing de la skill.

## Archivos fuente revisados

- `core/catalog/catalog_data.py`
- `core/catalog/skill_tool_requirements.py`
- `core/catalog/tools.py`
- `core/catalog/agent_runtime.py`
- `core/catalog/skill_handlers.py`
- `core/catalog/registries.py` — construcción de agentes, permisos por dominio y esquemas comunes.

## Criterios de cierre de la Carrera 1

- [ ] 80 agentes con alcance, entradas/salidas, capacidades, herramientas y permisos propios.
- [ ] 400 skills con contratos específicos, evidencias y dependencias reales.
- [ ] Cada skill vinculada a flujo ejecutable verificado o marcada como no disponible.
- [ ] Ningún handler reporta éxito si no ejecutó la operación.
- [ ] La ruta activa conserva estados reales, incluidos `unavailable` y `executed=False`.
- [ ] Asignaciones por dominio revisadas para mínimo privilegio.
- [ ] Duplicados, referencias rotas y herramientas sin consumidores identificados.
- [ ] Cada clasificación respaldada por evidencia de código y, cuando corresponda, ejecución.

## Estado

**Carrera 1: en curso.** Baseline estático completado para 80 agentes y 400 skills. No se ha certificado la funcionalidad ni se han ejecutado pruebas.

## Segunda parte — Auditoría individual de los 80 agentes

### Resultado ejecutivo

**Estado general: catálogo declarado, no 80 implementaciones autónomas.** `build_agent_specs()` crea los 80 `AgentSpec` a partir de metadatos. Todos comparten el mismo constructor, el mismo patrón de descripción, el mismo conjunto de herramientas y permisos por dominio y la misma clase ejecutora `CatalogTaskAgent`. No se encontró en los archivos fuente revisados una clase de ejecución especializada por cada uno de los 80 IDs.

| Dominio | Agentes declarados | Implementación individual | Resultado |
|---|---:|---|---|
| cybersecurity | 20 | No; `AgentSpec` generado y ejecutor genérico | Catálogo/plantilla |
| software_engineering | 15 | No; `AgentSpec` generado y ejecutor genérico | Catálogo/plantilla |
| web | 10 | No; `AgentSpec` generado y ejecutor genérico | Catálogo/plantilla |
| infrastructure | 10 | No; `AgentSpec` generado y ejecutor genérico | Catálogo/plantilla |
| ai_agents | 10 | No; `AgentSpec` generado y ejecutor genérico | Catálogo/plantilla |
| reasoning | 10 | No; `AgentSpec` generado y ejecutor genérico | Catálogo/plantilla |
| data_automation | 5 | No; `AgentSpec` generado y ejecutor genérico | Catálogo/plantilla |

### Inventario individual de agentes

| # | ID | Agente | Dominio | Skills | Implementación comprobada |
|---:|---|---|---|---:|---|
| 1 | `agent.asset_discovery_agent` | Asset Discovery Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 2 | `agent.network_security_agent` | Network Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 3 | `agent.vulnerability_assessment_agent` | Vulnerability Assessment Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 4 | `agent.web_application_security_agent` | Web Application Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 5 | `agent.api_security_agent` | API Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 6 | `agent.cloud_security_agent` | Cloud Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 7 | `agent.soc_analyst_agent` | SOC Analyst Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 8 | `agent.threat_intelligence_agent` | Threat Intelligence Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 9 | `agent.threat_hunting_agent` | Threat Hunting Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 10 | `agent.incident_response_agent` | Incident Response Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 11 | `agent.malware_analysis_agent` | Malware Analysis Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 12 | `agent.digital_forensics_agent` | Digital Forensics Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 13 | `agent.red_team_agent` | Red Team Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 14 | `agent.blue_team_agent` | Blue Team Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 15 | `agent.penetration_testing_agent` | Penetration Testing Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 16 | `agent.identity_security_agent` | Identity Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 17 | `agent.endpoint_security_agent` | Endpoint Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 18 | `agent.container_security_agent` | Container Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 19 | `agent.devsecops_agent` | DevSecOps Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 20 | `agent.mcp_security_agent` | MCP Security Agent | cybersecurity | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 21 | `agent.software_architect_agent` | Software Architect Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 22 | `agent.backend_engineering_agent` | Backend Engineering Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 23 | `agent.frontend_engineering_agent` | Frontend Engineering Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 24 | `agent.full_stack_agent` | Full Stack Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 25 | `agent.python_engineering_agent` | Python Engineering Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 26 | `agent.javascript_and_typescript_agent` | JavaScript and TypeScript Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 27 | `agent.database_engineering_agent` | Database Engineering Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 28 | `agent.api_engineering_agent` | API Engineering Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 29 | `agent.software_testing_agent` | Software Testing Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 30 | `agent.debugging_agent` | Debugging Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 31 | `agent.code_review_agent` | Code Review Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 32 | `agent.refactoring_agent` | Refactoring Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 33 | `agent.performance_engineering_agent` | Performance Engineering Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 34 | `agent.software_reliability_agent` | Software Reliability Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 35 | `agent.documentation_engineering_agent` | Documentation Engineering Agent | software_engineering | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 36 | `agent.web_research_agent` | Web Research Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 37 | `agent.web_automation_agent` | Web Automation Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 38 | `agent.web_scraping_agent` | Web Scraping Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 39 | `agent.seo_agent` | SEO Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 40 | `agent.ui_ux_agent` | UI/UX Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 41 | `agent.web_performance_agent` | Web Performance Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 42 | `agent.e_commerce_agent` | E-commerce Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 43 | `agent.web_infrastructure_agent` | Web Infrastructure Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 44 | `agent.content_intelligence_agent` | Content Intelligence Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 45 | `agent.web_accessibility_agent` | Web Accessibility Agent | web | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 46 | `agent.devops_agent` | DevOps Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 47 | `agent.cloud_infrastructure_agent` | Cloud Infrastructure Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 48 | `agent.kubernetes_agent` | Kubernetes Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 49 | `agent.linux_systems_agent` | Linux Systems Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 50 | `agent.windows_systems_agent` | Windows Systems Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 51 | `agent.ci_cd_agent` | CI/CD Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 52 | `agent.observability_agent` | Observability Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 53 | `agent.database_operations_agent` | Database Operations Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 54 | `agent.network_infrastructure_agent` | Network Infrastructure Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 55 | `agent.disaster_recovery_agent` | Disaster Recovery Agent | infrastructure | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 56 | `agent.ai_architect_agent` | AI Architect Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 57 | `agent.llm_engineering_agent` | LLM Engineering Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 58 | `agent.multi_agent_orchestration_agent` | Multi-Agent Orchestration Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 59 | `agent.ai_security_agent` | AI Security Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 60 | `agent.rag_engineering_agent` | RAG Engineering Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 61 | `agent.machine_learning_agent` | Machine Learning Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 62 | `agent.model_fine_tuning_agent` | Model Fine-Tuning Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 63 | `agent.ai_evaluation_agent` | AI Evaluation Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 64 | `agent.ai_memory_agent` | AI Memory Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 65 | `agent.ai_inference_agent` | AI Inference Agent | ai_agents | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 66 | `agent.logical_reasoning_agent` | Logical Reasoning Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 67 | `agent.critical_thinking_agent` | Critical Thinking Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 68 | `agent.strategic_planning_agent` | Strategic Planning Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 69 | `agent.decision_intelligence_agent` | Decision Intelligence Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 70 | `agent.mathematical_reasoning_agent` | Mathematical Reasoning Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 71 | `agent.research_intelligence_agent` | Research Intelligence Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 72 | `agent.problem_solving_agent` | Problem Solving Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 73 | `agent.knowledge_graph_agent` | Knowledge Graph Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 74 | `agent.predictive_intelligence_agent` | Predictive Intelligence Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 75 | `agent.autonomous_planning_agent` | Autonomous Planning Agent | reasoning | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 76 | `agent.data_engineering_agent` | Data Engineering Agent | data_automation | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 77 | `agent.data_science_agent` | Data Science Agent | data_automation | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 78 | `agent.business_intelligence_agent` | Business Intelligence Agent | data_automation | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 79 | `agent.workflow_automation_agent` | Workflow Automation Agent | data_automation | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |
| 80 | `agent.digital_operations_agent` | Digital Operations Agent | data_automation | 5 | `AgentSpec` + `CatalogTaskAgent` genérico |

### Hallazgo de arquitectura: una sola ruta de ejecución

- `build_agent_specs()` genera los agentes con `description=f"Specialized {domain} agent: {name}"`; esa descripción no constituye especialización funcional.
- Cada agente obtiene `allowed_tools` y `permissions` desde `DOMAIN_TOOLS` y `DOMAIN_PERMS`, compartidos por dominio.
- Cada skill recibe `INPUT_SCHEMA` y `OUTPUT_SCHEMA` genéricos, no contratos específicos.
- `CatalogTaskAgent` es un ejecutor genérico: valida `skill_id`, comprueba que la skill pertenece al agente y ejecuta la herramienta autorizada. La capa de seguridad es una base correcta, pero no implementa por sí misma razonamiento ni lógica especialista.
- El agente no ejecuta la lista completa de herramientas de la skill: el código devuelve al primer handler que atraviesa el límite autorizado. Si hay varias herramientas en una skill, no existe una orquestación multi-herramienta demostrada en esta clase.

### Auditoría de los módulos especialistas existentes

Se revisaron la base y nueve módulos especializados. Son funciones deterministas de resumen sobre campos ya proporcionados; no realizan por sí mismas análisis del entorno, adquisición de telemetría ni invocación de herramientas. Tampoco se observó una conexión de estos módulos con `AgentRegistry` en los archivos de registro y runtime revisados.

| Módulo | Qué hace realmente | Qué falta para ser especialista operativo |
|---|---|---|
| `blue_team.py` | Devuelve `hardening-baseline` y hasta cinco controles ya presentes en el contexto. | Recibir telemetría real, evaluar controles, detectar desviaciones y generar hallazgos sustentados. |
| `red_team.py` | Comprueba el booleano `authorized`; no valida alcance, activos, reglas de engagement ni objetivos. | Validación de autorización firmada, scope allowlist, límites de ejecución, aprobaciones y evidencia de pruebas autorizadas. |
| `malware_analysis.py` | Comprueba el booleano `isolated`; no analiza muestras. | Sandbox real, hashes, análisis estático/dinámico, extracción de indicadores y límites de riesgo. |
| `incident_response.py` | Copia severidad y hasta cinco evidencias del contexto. | Correlación de eventos, línea temporal, playbooks, aprobación de contención y seguimiento de recuperación. |
| `threat_hunting.py` | Construye un resumen del target y copia indicadores suministrados. | Consultas reales a fuentes de telemetría, hipótesis, detección y validación de falsos positivos. |
| `vulnerability_assessment.py` | Cuenta findings suministrados y los convierte a texto. | Escáner real, validación de CVE/CVSS, evidencia reproducible y priorización contextual. |
| `devsecops.py` | Cuenta y muestra issues ya suministrados. | Integración con repositorios/CI externos, SAST, SCA, IaC y análisis de secretos con resultados verificables. |
| `mcp_ai_security.py` | Devuelve un baseline y copia observaciones. | Descubrimiento de servidores MCP, inspección de schemas, permisos, trust boundaries y pruebas adversariales controladas. |
| `reporting.py` | Devuelve `report-compiled` y referencias de evidencia ya suministradas. | Validar integridad y procedencia de evidencias, trazabilidad a hallazgos y generación de informes reproducibles. |

### Prioridad de reconstrucción de agentes

1. **Seguridad primero:** agentes de identidad, activos, vulnerabilidades, SOC, incidentes, malware, forense, red team, blue team, DevSecOps y MCP. No habilitar ejecución ofensiva hasta completar scope y aprobaciones.
2. **Ingeniería de software:** arquitectura, backend, frontend, testing, debugging, code review y reliability; requieren herramientas reales y aislamiento de repositorios.
3. **Infraestructura:** DevOps, cloud, Kubernetes, Linux, Windows, CI/CD, observabilidad y disaster recovery; requieren conectores reales y límites por recurso.
4. **Web:** investigación, automatización, scraping, SEO, UI/UX, rendimiento, ecommerce, accesibilidad; requieren navegador/proveedores y políticas de privacidad.
5. **IA y razonamiento:** agentes de inferencia, RAG, evaluación, memoria, fine-tuning, planificación y razonamiento; requieren modelos/proveedores conectados, límites de coste y evaluación.
6. **Datos y automatización:** ingeniería de datos, ciencia de datos, BI, workflows y operaciones; requieren conectores, aislamiento de datos y permisos específicos.

### Corrección de un hallazgo anterior

La versión actual de `core/catalog/agent_runtime.py` ya conserva los estados `ok`, `partial`, `unavailable`, `planned`, `blocked` y `error` en el resultado exterior. Por tanto, la observación anterior que afirmaba que `unavailable` se convertía en `ok` **no describe el código actual de `main`** y queda retirada. Se mantiene como requisito de aceptación proteger esta semántica con verificación futura.

### Criterios de cierre de la auditoría de agentes

- [ ] Cada agente tiene un módulo/plan de ejecución funcional adecuado a su dominio, no solo un `AgentSpec`.
- [ ] Cada agente utiliza contratos de entrada/salida específicos.
- [ ] Cada skill tiene una ruta real y dependencias verificadas.
- [ ] La orquestación ejecuta todas las herramientas necesarias de forma secuencial o paralela solo cuando el diseño lo requiere.
- [ ] El resultado diferencia `ok`, `partial`, `unavailable`, `blocked` y `error`.
- [ ] Los nueve módulos especialistas están conectados al runtime autorizado o se retiran del catálogo activo hasta estarlo.
- [ ] Evidencias y resultados están asociados a la tarea, principal y activo autorizado.

**Estado de esta parte: auditoría estática completada; ninguna de las 80 implementaciones está certificada como agente especialista completo.**


## Tercera parte — Auditoría semántica de las 400 asignaciones skill → tool

### Integridad del manifiesto y correspondencia con el registro

Se comparó el manifiesto `SKILL_REQUIRED_TOOLS` con las declaraciones `ToolSpec` de `build_tool_specs()` y las funciones `h_*` presentes en `core/catalog/tools.py`. El manifiesto contiene **400 skills**, sin IDs duplicados en las claves, y utiliza **48 herramientas distintas**. El registro declara **70 ToolSpec IDs únicos**.

- IDs de herramientas requeridas sin `ToolSpec` correspondiente: **0** (ninguno).
- Herramientas registradas sin ninguna skill asignada: **22** (http_client, web_scraper, dom_inspector, whois_lookup, tls_inspector, url_analyzer, service_detector, cve_lookup, cvss_calculator, nmap_adapter, ssl_security_checker, code_reader, code_search, test_runner, package_manager, file_manager, kubernetes_manager, ci_cd_manager, log_collector, database_manager, secret_vault, approval_manager).
- Claves del registro legacy que no aparecen en el manifiesto actual: **0** ().
- Skills del manifiesto sin clave en el registro legacy: **356**. Esto no demuestra que estén rotas: la ruta activa usa el ejecutor genérico y la herramienta asignada, no exige un handler legacy por skill.

### Concentración de asignaciones

Las asignaciones están muy concentradas en unas pocas herramientas. Las cinco más usadas son:

| Herramienta | Skills asignadas |
|---|---:|
| `reasoning_engine` | 65 |
| `evidence_store` | 30 |
| `code_writer` | 26 |
| `log_analyzer` | 22 |
| `profiler` | 16 |

Las cinco suman **159 de 400 asignaciones (39.8%)**. En particular, `reasoning_engine` es asignada a 65 skills, pero su handler se describe explícitamente como plantilla de checklist estática sin razonamiento de modelo y devuelve `partial`. No debe interpretarse como 65 capacidades especialistas implementadas.

### Estado estático de handlers de herramientas

La clasificación siguiente se obtuvo inspeccionando el cuerpo de cada handler registrado; es una clasificación del retorno explícito, no una prueba de ejecución en producción.

| Resultado observado en el handler | ToolSpecs |
|---|---:|
| OK/LOCAL | 11 |
| OTHER | 1 |
| PARTIAL | 9 |
| PLANNED | 1 |
| UNAVAILABLE | 48 |

Hallazgos representativos con evidencia directa:

- `reasoning_engine`: `_partial` con `static-checklist-template-only-no-model-reasoning`; no realiza inferencia ni resuelve el problema.
- `evidence_store`: `_unavailable` con `tamper-evident-evidence-backend-not-attached`; además declara `executed=False` e `integrity_protected=False`. Por tanto, las skills que dependen de esta herramienta no pueden acreditar almacenamiento de evidencia.
- `sandbox_executor`: `_unavailable` porque el runtime de sandbox de producción no está aplicado. Es una barrera correcta para no simular ejecución, pero las skills ofensivas que la requieren no están operativas.
- `policy_engine`: la herramienta catalogada devuelve `unavailable` e indica que el kernel es la autoridad de políticas. No es un sustituto del kernel; el flujo debe llamar al componente de política real y acreditar su decisión.
- `log_analyzer`: `_partial` con heurística por palabras clave; no parser ni correlación.
- `code_writer`: realiza escritura local acotada al workspace y valida rutas/symlinks. Es una capacidad local real, pero no representa por sí misma revisión, arquitectura o integración completa.
- `web_search`, `web_browser`, `http_client`, `dns_lookup`, `tls_inspector`: declaran explícitamente proveedor/runtime/red no configurado o no ejecutado.
- `yara_scanner`, `vulnerability_scanner`, `port_scanner`, `nmap_adapter` y `http_security_tester`: no ejecutan los motores/sondas anunciados.

### Mismatches semánticos detectados en las asignaciones

Estas asignaciones no prueban una ejecución incorrecta por sí solas, pero su herramienta declarada no demuestra la capacidad que el nombre de la skill promete:

| Skill | Tool asignada | Desajuste comprobado en el handler |
|---|---|---|
| `skill.api_security.api_schema_security_validation` | `evidence_store` | El handler no valida schemas; el backend de evidencia no está conectado. |
| `skill.red_team.security_control_validation` y `skill.red_team.red_team_reporting` | `evidence_store` | No valida controles ni genera informes; el almacenamiento no está disponible. |
| `skill.blue_team.*` (5 skills) | `evidence_store` | Las cinco skills quedan dirigidas a un almacén no adjunto, no a detección/validación defensiva. |
| `skill.penetration_testing.scope_validation` y `controlled_exploit_validation` | `evidence_store` | No valida scope ni ejecuta/valida exploits; el backend de evidencia está no disponible. |
| `skill.digital_forensics.*` (5 skills) | `log_analyzer` | El handler solo aplica palabras clave a logs de texto; no adquiere ni analiza disco, memoria, metadatos o cadena de custodia. |
| `skill.malware_analysis.*` (4 skills) | `yara_scanner` | El motor YARA no está instalado; no hay análisis estático/dinámico real. |
| `skill.threat_hunting.*` (2 skills) | `log_analyzer` | No existe consulta a telemetría ni correlación avanzada. |
| `skill.web_automation.*` (5 skills) | `task_scheduler` | El handler crea un plan determinista; no despacha trabajos ni controla navegador. |
| `skill.web_scraping.pagination_handling` | `web_browser` | El runtime de navegador no está conectado. |
| `skill.cloud_security.iam_policy_analysis` y skills de `identity_security` | `policy_engine` | El ToolSpec no ejecuta evaluación; remite al kernel como autoridad. Debe existir un adaptador explícito al kernel. |
| `skill.backend_engineering.business_logic_implementation` y `skill.code_review.logic_error_detection` | `log_analyzer` | Heurística de logs no equivale a análisis de lógica de negocio o código. |
| `skill.web_research.source_verification` | `test_generator` | El generador de pruebas no está implementado; tampoco verifica fuentes. |
| `skill.e_commerce.inventory_workflow_analysis` | `asset_discovery` | El inventario externo no está conectado y el dominio de activos no corresponde al inventario de ecommerce. |
| `skill.web_infrastructure.dns_configuration_analysis` | `dns_lookup` | El resolver no se ejecuta; además lookup DNS no equivale a auditoría de configuración. |

### Conclusión de esta parte

La correspondencia formal existe: las 400 skills tienen una herramienta asignada y los IDs requeridos están registrados. Pero **la integridad sintáctica del manifiesto no equivale a adecuación semántica ni a disponibilidad**. La ruta activa puede resolver el par skill/tool y aun así devolver `partial` o `unavailable`, o ejecutar una transformación local mucho más estrecha que la capacidad declarada.

No se han cambiado permisos ni se han habilitado herramientas. No se han ejecutado pruebas ni operaciones de red. Esta parte es una auditoría estática del código de `main`.
