"""Deterministic risk classification for catalog tools."""
from __future__ import annotations

# First-party inspection tools shipped by the product's security agents. They
# only observe configured, in-scope targets and never mutate remote state.
PRODUCT_INSPECTION_TOOLS=frozenset({
    'asset.inspect','network.exposure.inspect','vulnerability.scan',
    'vulnerability.assessment.scan','assessment.persist','vulnerability.assessment.persist',
})

READ_ONLY_TOOLS=frozenset({
    'web_search','web_scraper','html_parser','dom_inspector','url_analyzer','whois_lookup',
    'cve_lookup','cvss_calculator','ioc_analyzer','log_analyzer','yara_scanner',
    'code_reader','code_search','code_analyzer','static_analyzer','test_generator','debugger','profiler','dependency_analyzer',
    'git_manager','file_manager','process_manager','monitoring_client','log_collector',
    'sql_executor','database_manager','vector_search','embedding_generator','document_parser','data_transformer','knowledge_graph','data_validator',
    'training_config_validator','analytics_engine',
    'llm_inference','model_registry','model_evaluator','reasoning_engine','planner_engine','memory_manager','agent_orchestrator','task_scheduler',
    'policy_engine','permission_manager','audit_logger','approval_manager','incident_manager'
})
MUTATING_TOOLS=frozenset({'code_writer','package_manager','evidence_store'})
ACTIVE_EXTERNAL_TOOLS=frozenset({'web_browser','http_client','dns_lookup','tls_inspector','asset_discovery','port_scanner','service_detector','vulnerability_scanner','nmap_adapter','http_security_tester','ssl_security_checker','shell_executor','docker_manager','kubernetes_manager','cloud_manager','deployment_manager','ci_cd_manager','test_runner','secret_vault','sandbox_executor'})

def tool_risk(tool_id:str)->str:
    if tool_id in PRODUCT_INSPECTION_TOOLS or tool_id in READ_ONLY_TOOLS: return 'read_only'
    if tool_id in MUTATING_TOOLS: return 'mutating'
    if tool_id in ACTIVE_EXTERNAL_TOOLS: return 'active_external'
    return 'unknown'
