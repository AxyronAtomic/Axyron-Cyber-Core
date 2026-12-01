"""70 operational tools with schema-validated handlers."""
from __future__ import annotations
import hashlib, json, os, re, socket, urllib.parse
from pathlib import Path
from typing import Any
from core.catalog.model import ToolSpec

def _ok(tool_id:str, **data:Any)->dict[str,Any]:
    return {"tool_id":tool_id,"status":"ok",**data}

def _unavailable(tool_id:str, reason:str, **data:Any)->dict[str,Any]:
    return {"tool_id":tool_id,"status":"unavailable","executed":False,"reason":reason,**data}

def _partial(tool_id:str, reason:str, **data:Any)->dict[str,Any]:
    return {"tool_id":tool_id,"status":"partial","executed":True,"reason":reason,**data}

def _planned(tool_id:str, **data:Any)->dict[str,Any]:
    return {"tool_id":tool_id,"status":"planned","executed":False,**data}

def _require(args:dict[str,Any], *keys:str)->None:
    for k in keys:
        if k not in args: raise ValueError(f"missing arg: {k}")

def _text(v:Any,name:str)->str:
    if not isinstance(v,str) or not v.strip(): raise ValueError(f"{name} must be non-empty string")
    return v

# --- handlers ---
def h_web_search(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    q=_text(args.get("query"),"query")
    if len(q)>512: raise ValueError("query too long")
    return _unavailable("web_search","search-provider-not-configured",query=q,results=[])

def h_web_browser(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    url=_text(args.get("url"),"url"); p=urllib.parse.urlsplit(url)
    if p.scheme not in {"http","https"} or not p.netloc: raise ValueError("unsupported url")
    action=_text(args.get("action","navigate"),"action")
    if action not in {"navigate","snapshot"}: raise PermissionError("unsupported browser action")
    return _unavailable("web_browser","live-browser-runtime-not-attached",url=url,action=action)

def h_http_client(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    url=_text(args.get("url"),"url"); m=_text(args.get("method","GET"),"method").upper()
    if m not in {"GET","HEAD","POST","PUT","DELETE","PATCH"}: raise ValueError("invalid method")
    p=urllib.parse.urlsplit(url)
    if p.scheme not in {"http","https"} or not p.netloc: raise ValueError("unsupported url")
    if len(url)>2048: raise ValueError("url too long")
    return _unavailable("http_client","external-network-runtime-not-enabled",url=url,method=m)

def h_web_scraper(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    html=_text(args.get("html","<html></html>"),"html")
    title=re.search(r"<title>(.*?)</title>",html,re.I|re.S)
    return _partial("web_scraper","provided-html-title-extraction-only",title=title.group(1).strip() if title else "",chars=len(html))

def h_html_parser(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    html=_text(args.get("html"),"html")
    tags=re.findall(r"<([a-zA-Z0-9]+)",html)
    return _partial("html_parser","regex-tag-extraction-only-not-a-complete-html-parser",tag_count=len(tags),unique_tags=sorted(set(t.lower() for t in tags))[:100])

def h_dom_inspector(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    html=_text(args.get("html"),"html"); sel=_text(args.get("selector"),"selector")
    found=sel.lower() in html.lower()
    return _partial("dom_inspector","substring-match-only-not-dom-selector-evaluation",selector=sel,found=found)

def h_dns_lookup(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    host=_text(args.get("host"),"host")
    if len(host)>253 or any(c.isspace() for c in host): raise ValueError("invalid host")
    return _unavailable("dns_lookup","resolver-not-executed",host=host,records=[])

def h_whois_lookup(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    q=_text(args.get("query"),"query"); return _unavailable("whois_lookup","whois-provider-not-configured",query=q,record=None)

def h_tls_inspector(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    host=_text(args.get("host"),"host"); port=int(args.get("port",443))
    if len(host)>253 or any(c.isspace() for c in host): raise ValueError("invalid host")
    if not 1<=port<=65535: raise ValueError("invalid port")
    return _unavailable("tls_inspector","network-probe-not-enabled",host=host,port=port,certificate=None)

def h_url_analyzer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    url=_text(args.get("url"),"url"); p=urllib.parse.urlsplit(url)
    return _ok("url_analyzer",scheme=p.scheme,netloc=p.netloc,path=p.path,query=urllib.parse.parse_qs(p.query),fragment=p.fragment)

# cyber (safe/authorized-only)
def _auth_target(args):
    t=_text(args.get("target"),"target")
    if len(t)>512: raise ValueError("target too long")
    if args.get("authorized") is not True: raise PermissionError("authorized=true required")
    return t

def h_asset_discovery(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    t=_auth_target(args); return _unavailable("asset_discovery","inventory-provider-not-attached",target=t,assets=[],mode="inventory-interface")

def h_port_scanner(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    t=_auth_target(args); ports=args.get("ports",[])
    if not isinstance(ports,list): raise ValueError("ports must be list")
    return _unavailable("port_scanner","active-scan-disabled",target=t,ports=[],requested_ports=ports[:1024],mode="active-scan-disabled")

def h_service_detector(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    t=_auth_target(args); return _unavailable("service_detector","active-scan-disabled",target=t,services=[],mode="active-scan-disabled")

def h_vulnerability_scanner(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    t=_auth_target(args); return _unavailable("vulnerability_scanner","scanner-engine-not-attached",target=t,findings=[],mode="scanner-engine-not-attached")

def h_cve_lookup(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    cve=_text(args.get("cve_id"),"cve_id")
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}",cve.upper()): raise ValueError("invalid cve_id")
    return _unavailable("cve_lookup","local-cve-cache-empty",cve_id=cve.upper(),found=False,source="local-cache-empty")

def h_cvss_calculator(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    vec=_text(args.get("vector"),"vector")
    # deterministic minimal parser for CVSS:3.1/3.0 base vector presence
    m=re.findall(r"([A-Z]{1,2}):([A-Z])",vec.upper())
    if not m: raise ValueError("invalid vector")
    return _unavailable("cvss_calculator","cvss-score-calculation-not-implemented",vector=vec.upper(),metrics=dict(m),score=None)

def h_nmap_adapter(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    _auth_target(args); return _unavailable("nmap_adapter","external-binary-not-invoked")

def h_http_security_tester(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    _auth_target(args); return _unavailable("http_security_tester","active-test-disabled")

def h_ssl_security_checker(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    _auth_target(args); return _unavailable("ssl_security_checker","network-disabled")

def h_ioc_analyzer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    iocs=args.get("iocs",[])
    if not isinstance(iocs,list): raise ValueError("iocs must be list")
    norm=[str(i).strip() for i in iocs if str(i).strip()]
    return _partial("ioc_analyzer","normalization-only-no-threat-intelligence-enrichment",count=len(norm),iocs=norm[:500],matches=[])

def h_log_analyzer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    logs=_text(args.get("logs"),"logs")
    lines=[l for l in logs.splitlines() if l.strip()]
    errs=[l for l in lines if re.search(r"error|fail|denied|critical",l,re.I)]
    return _partial("log_analyzer","keyword-heuristic-only-no-parser-or-correlation",line_count=len(lines),error_count=len(errs),errors=errs[:50])

def h_yara_scanner(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    content=_text(args.get("content",""),"content"); rules=_text(args.get("rules",""),"rules")
    return _unavailable("yara_scanner","yara-engine-not-installed",matches=[],engine="builtin-unavailable",rules_len=len(rules),content_len=len(content))

# software
def _safe_workspace_path(path:str)->Path:
    root=Path.cwd().resolve()
    candidate=Path(os.path.abspath(Path(path).expanduser()))
    try:
        relative=candidate.relative_to(root)
    except ValueError as exc:
        raise PermissionError("path outside workspace") from exc
    current=root
    for part in relative.parts:
        current=current/part
        if current.is_symlink():
            raise PermissionError("symbolic links are not allowed in workspace paths")
    if any(part==".git" for part in relative.parts):
        raise ValueError("unsafe path")
    resolved=candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PermissionError("path outside workspace") from exc
    return resolved

def h_code_reader(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    path=_text(args.get("path"),"path"); p=_safe_workspace_path(path)
    if not p.exists() or not p.is_file(): raise ValueError("file not found")
    data=p.read_text(encoding="utf-8", errors="replace")
    return _ok("code_reader",path=str(p),content=data[:200000],truncated=len(data)>200000)

def h_code_writer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    path=_text(args.get("path"),"path"); content=args.get("content")
    if not isinstance(content,str): raise ValueError("content must be string")
    if len(content.encode('utf-8')) > 200000: raise ValueError("content too large")
    p=_safe_workspace_path(path)
    if p.exists() and p.is_dir(): raise ValueError("path is directory")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return _ok("code_writer",path=str(p),bytes=len(content.encode("utf-8")))

def h_code_search(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    root=_safe_workspace_path(_text(args.get("root","."),"root"))
    pat=_text(args.get("pattern"),"pattern")
    if len(pat)>512: raise ValueError("pattern too long")
    rx=re.compile(pat)
    if not root.exists() or not root.is_dir(): raise ValueError("search root must be an existing directory")
    hits=[]; scanned=0; truncated=False
    for candidate in root.rglob("*"):
        try:
            p=candidate.resolve(strict=True)
            p.relative_to(Path.cwd().resolve())
            p.relative_to(root)
        except (OSError, ValueError):
            continue
        if ".git" in p.relative_to(Path.cwd().resolve()).parts or not p.is_file():
            continue
        scanned+=1
        if scanned>10000:
            truncated=True
            break
        try:
            if p.stat().st_size>512000: continue
            t=p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i,line in enumerate(t.splitlines(),1):
            if rx.search(line):
                hits.append({"path":str(p),"line":i,"text":line[:300]})
                if len(hits)>=200:
                    truncated=True
                    break
        if truncated: break
    return _ok("code_search",hits=hits,truncated=truncated,files_scanned=min(scanned,10000))

def h_code_analyzer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    code=_text(args.get("code"),"code")
    return _partial("code_analyzer","basic-size-and-todo-count-only",lines=len(code.splitlines()),chars=len(code),todos=len(re.findall(r"TODO|FIXME",code)))

def h_static_analyzer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    path=_text(args.get("path"),"path"); p=_safe_workspace_path(path)
    if not p.exists(): raise ValueError("path not found")
    return _unavailable("static_analyzer","static-analysis-engine-not-attached",path=str(p),issues=[])

def h_test_runner(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    cmd=args.get("command","python3 -m unittest discover -s tests -t . -p 'test_*.py'")
    if not isinstance(cmd,str) or not cmd.strip(): raise ValueError("command must be string")
    return _unavailable("test_runner","test-execution-must-use-authorized-process-runtime",command=cmd)

def h_test_generator(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    target=_text(args.get("target"),"target")
    return _unavailable("test_generator","test-generation-engine-not-implemented",target=target,tests=[])

def h_debugger(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    sym=_text(args.get("symptom"),"symptom"); return _unavailable("debugger","debugger-engine-not-attached",symptom=sym,hypotheses=[],checks=[])

def h_profiler(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    target=_text(args.get("target"),"target"); return _unavailable("profiler","profiler-runtime-not-attached",target=target,profile=None)

def h_dependency_analyzer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    path=_text(args.get("path","."),"path")
    p=_safe_workspace_path(path)
    if not p.exists() or not p.is_dir(): raise ValueError("dependency path must be an existing directory")
    py=_safe_workspace_path(str(p/"pyproject.toml"))
    deps=[]
    if py.exists() and py.is_file():
        t=py.read_text(encoding="utf-8", errors="ignore")
        deps=re.findall(r'"([A-Za-z0-9_.-]+(?:[><=!~].*)?)"',t)
    return _ok("dependency_analyzer",path=str(p),dependencies=deps[:200])

def h_package_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); pkg=args.get("package")
    if action not in {"list","inspect"}: raise PermissionError("only list/inspect allowed by default")
    return _unavailable("package_manager","package-manager-adapter-not-attached",action=action,package=pkg)

def h_git_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"status","log","branch","diff"}: raise PermissionError("read-only git actions allowed")
    return _unavailable("git_manager","git-read-adapter-not-attached",action=action)

# infra/devops
def h_shell_executor(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    cmd=_text(args.get("command"),"command")
    if len(cmd)>4000: raise ValueError("command too long")
    return _unavailable("shell_executor","process-runtime-not-attached",command=cmd)

def h_file_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); path=_text(args.get("path"),"path")
    if action not in {"exists","stat","list"}: raise PermissionError("read-only file actions")
    p=_safe_workspace_path(path)
    if action=="exists": return _ok("file_manager",action=action,path=str(p),exists=p.exists())
    if action=="stat": return _ok("file_manager",action=action,path=str(p),exists=p.exists(),is_file=p.is_file(),is_dir=p.is_dir(),size=p.stat().st_size if p.exists() else None)
    items=[x.name for x in p.iterdir()] if p.is_dir() else []
    return _ok("file_manager",action=action,path=str(p),items=items[:500])

def h_process_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"list"}: raise PermissionError("process control disabled")
    return _unavailable("process_manager","process-enumeration-adapter-not-attached",action=action,processes=[])

def h_docker_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"ps","inspect","version"}: raise PermissionError("mutating docker actions disabled")
    return _unavailable("docker_manager","container-runtime-not-attached",action=action)

def h_kubernetes_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"get","describe","version"}: raise PermissionError("mutating kubernetes actions disabled")
    return _unavailable("kubernetes_manager","kubernetes-client-not-attached",action=action)

def h_cloud_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    provider=_text(args.get("provider"),"provider"); action=_text(args.get("action"),"action")
    if action not in {"list","describe","status"}: raise PermissionError("mutating cloud actions disabled")
    return _unavailable("cloud_manager","cloud-provider-client-not-attached",provider=provider,action=action)

def h_deployment_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("deployment_manager","deployment-adapter-not-attached",action=action)

def h_ci_cd_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("ci_cd_manager","ci-cd-adapter-not-attached",action=action)

def h_monitoring_client(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    q=_text(args.get("query","status"),"query"); return _unavailable("monitoring_client","metrics-provider-not-attached",query=q,metrics=[])

def h_log_collector(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    src=_text(args.get("source"),"source"); return _unavailable("log_collector","log-source-not-attached",source=src,logs=[])

# data/knowledge
def h_sql_executor(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    query=_text(args.get("query"),"query")
    if len(query)>4000: raise ValueError("query too long")
    if re.search(r"\b(drop|delete|insert|update|alter|create|grant|revoke|truncate)\b",query,re.I): raise PermissionError("read-only SQL by default")
    return _unavailable("sql_executor","database-connection-not-configured",query=query,rows=[])

def h_database_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("database_manager","database-adapter-not-attached",action=action)

def h_vector_search(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    q=_text(args.get("query"),"query"); return _unavailable("vector_search","vector-index-not-attached",query=q,results=[])

def h_embedding_generator(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    text=_text(args.get("text"),"text")
    # deterministic fake embedding for testable local mode
    h=hashlib.sha256(text.encode("utf-8")).digest()
    vec=[b/255.0 for b in h[:16]]
    return _unavailable("embedding_generator","real-embedding-model-not-configured",dimensions=len(vec),vector=None,mode="fake-deterministic-hash-placeholder")

def h_document_parser(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    content=_text(args.get("content"),"content"); return _partial("document_parser","plain-text-prefix-only-no-format-aware-parser",chars=len(content),sections=[content[:500]])

def h_data_transformer(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    data=args.get("data"); op=_text(args.get("operation"),"operation")
    if op=="keys" and isinstance(data,dict): return _ok("data_transformer",operation=op,result=sorted(data.keys()))
    if op=="count" and isinstance(data,(list,dict,str)): return _ok("data_transformer",operation=op,result=len(data))
    raise ValueError("unsupported transform")



def h_training_config_validator(args=None, **kwargs):
    """Validate a bounded training configuration; never starts training."""
    if not isinstance(args, dict): args = kwargs
    cfg=args.get("config")
    if not isinstance(cfg,dict): raise ValueError("config must be an object")
    allowed={"framework","epochs","batch_size","learning_rate","optimizer","precision","checkpoint_every","dataset_ref"}
    unknown=set(cfg)-allowed
    if unknown: raise ValueError(f"unsupported config fields: {sorted(unknown)}")
    framework=_text(cfg.get("framework"),"framework").lower()
    if framework not in {"pytorch","tensorflow","jax"}: raise ValueError("unsupported framework")
    epochs=cfg.get("epochs"); batch=cfg.get("batch_size")
    if type(epochs) is not int or not 1<=epochs<=100000: raise ValueError("epochs must be an integer from 1 to 100000")
    if type(batch) is not int or not 1<=batch<=65536: raise ValueError("batch_size must be an integer from 1 to 65536")
    try: lr=float(cfg.get("learning_rate"))
    except (TypeError,ValueError) as exc: raise ValueError("learning_rate must be numeric") from exc
    if not 0<lr<=1: raise ValueError("learning_rate must be greater than 0 and at most 1")
    optimizer=_text(cfg.get("optimizer"),"optimizer").lower()
    if optimizer not in {"adam","adamw","sgd","rmsprop","adagrad"}: raise ValueError("unsupported optimizer")
    precision=_text(cfg.get("precision","fp32"),"precision").lower()
    if precision not in {"fp32","fp16","bf16"}: raise ValueError("unsupported precision")
    checkpoint_every=cfg.get("checkpoint_every",1)
    if type(checkpoint_every) is not int or not 1<=checkpoint_every<=epochs: raise ValueError("checkpoint_every must be between 1 and epochs")
    dataset_ref=_text(cfg.get("dataset_ref"),"dataset_ref")
    if len(dataset_ref)>256: raise ValueError("dataset_ref too long")
    return _ok("training_config_validator",valid=True,normalized={"framework":framework,"epochs":epochs,"batch_size":batch,"learning_rate":lr,"optimizer":optimizer,"precision":precision,"checkpoint_every":checkpoint_every,"dataset_ref":dataset_ref},execution_started=False,mode="validation-only")


def h_analytics_engine(args=None, **kwargs):
    """Deterministic local analytics for bounded numeric datasets."""
    if not isinstance(args, dict): args = kwargs
    operation=_text(args.get("operation"),"operation")
    values=args.get("values")
    if not isinstance(values,list) or not values: raise ValueError("values must be a non-empty list")
    try: xs=[float(v) for v in values]
    except (TypeError,ValueError) as exc: raise ValueError("values must contain numbers") from exc
    import math
    if any(not math.isfinite(v) for v in xs): raise ValueError("values must be finite")
    n=len(xs); mean=sum(xs)/n
    if operation=="summary":
        ordered=sorted(xs); mid=n//2
        median=ordered[mid] if n%2 else (ordered[mid-1]+ordered[mid])/2
        variance=sum((v-mean)**2 for v in xs)/(n-1) if n>1 else 0.0
        return _ok("analytics_engine",operation=operation,count=n,mean=mean,median=median,min=min(xs),max=max(xs),sample_stddev=math.sqrt(variance))
    if operation=="linear_regression":
        x_arg=args.get("x")
        if x_arg is None: x=[float(i) for i in range(n)]
        elif isinstance(x_arg,list) and len(x_arg)==n:
            try: x=[float(v) for v in x_arg]
            except (TypeError,ValueError) as exc: raise ValueError("x must contain numbers") from exc
        else: raise ValueError("x must be omitted or match values length")
        x_mean=sum(x)/n; den=sum((v-x_mean)**2 for v in x)
        if den==0: raise ValueError("x values must not be constant")
        slope=sum((x[i]-x_mean)*(xs[i]-mean) for i in range(n))/den; intercept=mean-slope*x_mean
        ss_tot=sum((v-mean)**2 for v in xs); ss_res=sum((xs[i]-(slope*x[i]+intercept))**2 for i in range(n))
        r2=1.0-(ss_res/ss_tot) if ss_tot else 1.0
        return _ok("analytics_engine",operation=operation,slope=slope,intercept=intercept,r2=r2,count=n)
    if operation=="forecast":
        horizon=args.get("horizon",1)
        if not isinstance(horizon,int) or not 1<=horizon<=1000: raise ValueError("horizon must be an integer from 1 to 1000")
        x=[float(i) for i in range(n)]; x_mean=sum(x)/n; den=sum((v-x_mean)**2 for v in x)
        slope=sum((x[i]-x_mean)*(xs[i]-mean) for i in range(n))/den if den else 0.0; intercept=mean-slope*x_mean
        return _ok("analytics_engine",operation=operation,method="linear_trend",forecast=[slope*(n+i)+intercept for i in range(horizon)])
    if operation=="scenario_simulation":
        scenarios=args.get("scenarios")
        if not isinstance(scenarios,list) or not scenarios or len(scenarios)>50:
            raise ValueError("scenarios must be a non-empty list with at most 50 items")
        results=[]
        for scenario in scenarios:
            if not isinstance(scenario,dict): raise ValueError("each scenario must be an object")
            name=_text(scenario.get("name"),"scenario.name")
            try:
                multiplier=float(scenario.get("multiplier",1.0))
                additive=float(scenario.get("additive",0.0))
            except (TypeError,ValueError) as exc:
                raise ValueError("scenario multiplier/additive must be numeric") from exc
            if not math.isfinite(multiplier) or not math.isfinite(additive):
                raise ValueError("scenario multiplier/additive must be finite")
            projected=[v*multiplier+additive for v in xs]
            results.append({"name":name,"mean":sum(projected)/n,"min":min(projected),"max":max(projected)})
        return _ok("analytics_engine",operation=operation,scenarios=results)
    if operation=="probability_estimation":
        threshold=args.get("threshold")
        if threshold is None: raise ValueError("threshold required")
        try: threshold=float(threshold)
        except (TypeError,ValueError) as exc: raise ValueError("threshold must be numeric") from exc
        count=sum(1 for v in xs if v>=threshold)
        return _ok("analytics_engine",operation=operation,threshold=threshold,successes=count,trials=n,probability=count/n)
    raise ValueError("unsupported analytics operation")

def h_knowledge_graph(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("knowledge_graph","knowledge-graph-backend-not-implemented",action=action,result={})

def h_data_validator(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    schema=args.get("schema"); data=args.get("data")
    if not isinstance(schema,dict): raise ValueError("schema must be dict")
    missing=[k for k in schema.get("required",[]) if isinstance(data,dict) and k not in data]
    return _partial("data_validator","required-key-check-only-not-full-schema-validation",valid=len(missing)==0,missing=missing)

# AI/reasoning
def build_platform_llm_inference_handler(provider):
    """Bind the catalog LLM tool to the authenticated Platform provider.

    The handler is intentionally synchronous because catalog tools use the
    existing synchronous ToolRegistry contract. If the caller already runs an
    event loop, the provider call is isolated to a short-lived worker thread;
    no second event loop is nested into the caller.
    """
    if not callable(getattr(provider, "generate", None)):
        raise TypeError("Platform inference provider must implement generate()")

    def _run(coro_factory):
        import asyncio
        import threading
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro_factory())

        result = []
        error = []
        def worker():
            try:
                result.append(asyncio.run(coro_factory()))
            except BaseException as exc:
                error.append(exc)
        thread = threading.Thread(target=worker, name="axyron-core-platform-inference", daemon=True)
        thread.start()
        thread.join()
        if error:
            raise error[0]
        return result[0]

    def handler(args=None, **kwargs):
        if not isinstance(args, dict):
            args = kwargs
        prompt = _text(args.get("prompt"), "prompt")
        from core.platform.inference import InferenceMessage, InferenceRequest, MessageRole
        request = InferenceRequest(
            task_id=str(args.get("task_id", "catalog-llm-inference")),
            correlation_id=str(args.get("correlation_id", args.get("task_id", "catalog-llm-inference"))),
            messages=(InferenceMessage(MessageRole.USER, prompt),),
            max_output_tokens=int(args.get("max_output_tokens", 2048)),
        )
        result = _run(lambda: provider.generate(request))
        return _ok(
            "llm_inference",
            prompt_chars=len(prompt),
            output=result.content,
            mode="platform",
            provider_request_id=result.provider_request_id,
            untrusted=True,
        )

    return handler


def h_llm_inference(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    prompt=_text(args.get("prompt"),"prompt")
    # No environment-configured provider is accepted here. Production catalog
    # wiring must replace this handler with build_platform_llm_inference_handler()
    # using the authenticated CorePlatformConnection provider.
    return {"tool_id":"llm_inference","status":"unavailable","prompt_chars":len(prompt),"output":"","mode":"platform-provider-not-attached","reason":"authenticated Platform provider required"}

def h_model_registry(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("model_registry","model-catalog-provider-not-attached",action=action,models=[])

def h_model_evaluator(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    model=_text(args.get("model"),"model"); return _unavailable("model_evaluator","evaluation-dataset-and-engine-not-configured",model=model,metrics={})

def h_reasoning_engine(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    problem=_text(args.get("problem"),"problem")
    steps=["identify facts","separate assumptions","propose checks","return bounded conclusion"]
    return _partial("reasoning_engine","static-checklist-template-only-no-model-reasoning",problem=problem,steps=steps,conclusion="not-verified")

def h_planner_engine(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    goal=_text(args.get("goal"),"goal")
    steps_in=args.get("steps")
    from core.orchestrator.planning import TaskPlanner, PlanStep
    planner=TaskPlanner(max_steps=16)
    if isinstance(steps_in,list) and steps_in:
        steps=[]
        for i,st in enumerate(steps_in[:16],1):
            if not isinstance(st,dict):
                raise ValueError("each step must be dict")
            steps.append(PlanStep(
                step_id=_text(st.get("step_id",f"s{i}"),"step_id"),
                task_type=_text(st.get("task_type","analysis"),"task_type"),
                target=_text(st.get("target",goal[:120]),"target"),
                agent_id=_text(st.get("agent_id","agent.ai_architect_agent"),"agent_id"),
                parameters=st.get("parameters") if isinstance(st.get("parameters"),dict) else {},
                depends_on=tuple(st.get("depends_on",[])) if isinstance(st.get("depends_on",[]),list) else (),
                handoff_required=bool(st.get("handoff_required",True)),
            ))
    else:
        steps=[
            PlanStep(step_id="s1",task_type="analysis",target=goal[:120],agent_id="agent.ai_architect_agent",parameters={"goal":goal},depends_on=(),handoff_required=False),
            PlanStep(step_id="s2",task_type="execution",target=goal[:120],agent_id="agent.backend_engineer_agent",parameters={"goal":goal},depends_on=("s1",),handoff_required=True),
            PlanStep(step_id="s3",task_type="verification",target=goal[:120],agent_id="agent.testing_agent",parameters={"goal":goal},depends_on=("s2",),handoff_required=True),
        ]
    plan=planner.create(task_id=_text(args.get("task_id","catalog-task"),"task_id"), principal_id=_text(args.get("principal_id","catalog-principal"),"principal_id"), steps=steps)
    return _ok("planner_engine",goal=goal,plan_id=plan.plan_id,plan_digest=plan.digest,steps=[{"step_id":s.step_id,"task_type":s.task_type,"target":s.target,"agent_id":s.agent_id,"depends_on":list(s.depends_on),"handoff_required":s.handoff_required} for s in plan.steps])

def h_memory_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action").lower()
    if action not in {"stats","verify","search"}:
        return _ok("memory_manager",action=action,executed=False,mode="read-only-bounded",reason="unsupported or mutating action")
    db=args.get("db_path")
    if not isinstance(db,str) or not db.strip():
        return _unavailable("memory_manager","operational-memory-store-not-configured",action=action,reason="db_path required")
    p=_safe_workspace_path(db)
    if not p.exists():
        return _unavailable("memory_manager","operational-memory-database-not-found",action=action,db_path=str(p))
    from core.memory.store import SQLiteOperationalMemoryStore
    import json
    store=SQLiteOperationalMemoryStore(p)
    try:
        if action=="verify":
            return _ok("memory_manager",action=action,executed=True,mode="local-store",result={"verified": store._verify_sync()})
        if action=="stats":
            return _ok("memory_manager",action=action,executed=True,mode="local-store",result={"verified": store._verify_sync(), "db_path": str(p)})
        q=_text(args.get("query"),"query")
        principal=_text(args.get("principal_id"),"principal_id")
        limit=min(max(int(args.get("limit",10)),1),20)
        rows=store._search_sync(q, principal, args.get("case_id"), args.get("task_id"), limit)
        records=[{"memory_id":r[0],"task_id":r[2],"source":r[4]} for r in rows]
        return _ok("memory_manager",action=action,executed=True,mode="local-store",result={"count":len(records),"records":records})
    finally:
        store._close_sync()

def h_agent_orchestrator(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    task=_text(args.get("task"),"task")
    from core.catalog.registries import AgentRegistry
    agent_id=args.get("agent_id")
    spec=AgentRegistry().get_agent(agent_id) if isinstance(agent_id,str) and agent_id else None
    return _unavailable("agent_orchestrator","kernel-authorized-agent-submission-not-connected",task=task,target_agent=spec.agent_id if spec else None,authorized_execution=False)

def h_task_scheduler(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action").lower()
    if action not in {"plan","validate"}:
        return _ok("task_scheduler",action=action,executed=False,mode="control-plane-only",reason="mutating scheduler actions require kernel runtime")
    goal=_text(args.get("goal",args.get("task","scheduled-task")),"goal")
    plan=h_planner_engine({"goal":goal,"task_id":args.get("task_id","catalog-task"),"principal_id":args.get("principal_id","catalog-principal"),"steps":args.get("steps")})
    return _planned("task_scheduler",action=action,mode="deterministic-plan",plan=plan,reason="plan-created-no-scheduled-job-or-worker-dispatch")

# security ops/control
def h_policy_engine(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("policy_engine","security-kernel-is-the-authoritative-policy-engine",action=action,decision="deny-by-default")

def h_permission_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("permission_manager","permission-management-api-not-attached",action=action)

def h_secret_vault(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"status"}: raise PermissionError("secret values not exposed")
    return _ok("secret_vault",action=action,available=False)

def h_audit_logger(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    event=_text(args.get("event"),"event"); return _unavailable("audit_logger","use-core-audit-trail",event=event,logged=False)

def h_evidence_store(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    return _unavailable(
        "evidence_store",
        "tamper-evident-evidence-backend-not-attached",
        action=action,
        executed=False,
        integrity_protected=False,
        note="no evidence is stored by this handler",
    )

def h_approval_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("approval_manager","approval-store-runtime-not-attached",action=action)

def h_sandbox_executor(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    cmd=_text(args.get("command"),"command"); return _unavailable("sandbox_executor","production-sandbox-runtime-not-enforced",command=cmd)

def h_incident_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("incident_manager","soc-incident-runtime-not-attached",action=action)


def build_tool_specs(*, evidence_handler=None) -> list[ToolSpec]:
    S=ToolSpec; obj={"type":"object"}; anyobj={"type":"object","additionalProperties":True}
    specs=[
S("web_search","Web Search","Search web/index",{"type":"object","required":["query"],"properties":{"query":{"type":"string"}},"additionalProperties":False},anyobj,("web.research",),handler=h_web_search),
S("web_browser","Web Browser","Browse web",{"type":"object","required":["url"],"properties":{"url":{"type":"string"},"action":{"type":"string"}},"additionalProperties":False},anyobj,("web.browse",),handler=h_web_browser),
S("http_client","HTTP Client","HTTP request",{"type":"object","required":["url"],"properties":{"url":{"type":"string"},"method":{"type":"string"}},"additionalProperties":True},anyobj,("network.http",),handler=h_http_client),
S("web_scraper","Web Scraper","Extract from HTML",{"type":"object","properties":{"html":{"type":"string"}},"additionalProperties":True},anyobj,("web.scrape",),handler=h_web_scraper),
S("html_parser","HTML Parser","Parse HTML",{"type":"object","required":["html"],"properties":{"html":{"type":"string"}},"additionalProperties":False},anyobj,("web.parse",),handler=h_html_parser),
S("dom_inspector","DOM Inspector","Inspect DOM",{"type":"object","required":["html","selector"],"properties":{"html":{"type":"string"},"selector":{"type":"string"}},"additionalProperties":False},anyobj,("web.dom",),handler=h_dom_inspector),
S("dns_lookup","DNS Lookup","DNS query",{"type":"object","required":["host"],"properties":{"host":{"type":"string"}},"additionalProperties":False},anyobj,("network.dns",),handler=h_dns_lookup),
S("whois_lookup","WHOIS Lookup","WHOIS query",{"type":"object","required":["query"],"properties":{"query":{"type":"string"}},"additionalProperties":False},anyobj,("network.whois",),handler=h_whois_lookup),
S("tls_inspector","TLS Inspector","Inspect TLS",{"type":"object","required":["host"],"properties":{"host":{"type":"string"},"port":{"type":"integer"}},"additionalProperties":False},anyobj,("network.tls",),handler=h_tls_inspector),
S("url_analyzer","URL Analyzer","Analyze URL",{"type":"object","required":["url"],"properties":{"url":{"type":"string"}},"additionalProperties":False},anyobj,("web.url",),handler=h_url_analyzer),
S("asset_discovery","Asset Discovery","Authorized asset inventory",{"type":"object","required":["target","authorized"],"properties":{"target":{"type":"string"},"authorized":{"type":"boolean"}},"additionalProperties":False},anyobj,("security.asset",),handler=h_asset_discovery),
S("port_scanner","Port Scanner","Authorized port scan",{"type":"object","required":["target","authorized"],"properties":{"target":{"type":"string"},"authorized":{"type":"boolean"},"ports":{"type":"array"}},"additionalProperties":True},anyobj,("security.scan",),handler=h_port_scanner),
S("service_detector","Service Detector","Detect services",{"type":"object","required":["target","authorized"],"properties":{"target":{"type":"string"},"authorized":{"type":"boolean"}},"additionalProperties":False},anyobj,("security.scan",),handler=h_service_detector),
S("vulnerability_scanner","Vulnerability Scanner","Scan vulns",{"type":"object","required":["target","authorized"],"properties":{"target":{"type":"string"},"authorized":{"type":"boolean"}},"additionalProperties":False},anyobj,("security.vuln",),handler=h_vulnerability_scanner),
S("cve_lookup","CVE Lookup","Lookup CVE",{"type":"object","required":["cve_id"],"properties":{"cve_id":{"type":"string"}},"additionalProperties":False},anyobj,("security.cve",),handler=h_cve_lookup),
S("cvss_calculator","CVSS Calculator","Calculate CVSS",{"type":"object","required":["vector"],"properties":{"vector":{"type":"string"}},"additionalProperties":False},anyobj,("security.cvss",),handler=h_cvss_calculator),
S("nmap_adapter","Nmap Adapter","Nmap adapter",{"type":"object","required":["target","authorized"],"properties":{"target":{"type":"string"},"authorized":{"type":"boolean"}},"additionalProperties":True},anyobj,("security.scan",),handler=h_nmap_adapter),
S("http_security_tester","HTTP Security Tester","HTTP security tests",{"type":"object","required":["target","authorized"],"properties":{"target":{"type":"string"},"authorized":{"type":"boolean"}},"additionalProperties":True},anyobj,("security.web",),handler=h_http_security_tester),
S("ssl_security_checker","SSL Security Checker","TLS checks",{"type":"object","required":["target","authorized"],"properties":{"target":{"type":"string"},"authorized":{"type":"boolean"}},"additionalProperties":True},anyobj,("security.tls",),handler=h_ssl_security_checker),
S("ioc_analyzer","IOC Analyzer","Analyze IOC",{"type":"object","properties":{"iocs":{"type":"array"}},"additionalProperties":True},anyobj,("security.ioc",),handler=h_ioc_analyzer),
S("log_analyzer","Log Analyzer","Analyze logs",{"type":"object","required":["logs"],"properties":{"logs":{"type":"string"}},"additionalProperties":False},anyobj,("security.logs",),handler=h_log_analyzer),
S("yara_scanner","YARA Scanner","Scan with rules",{"type":"object","required":["content","rules"],"properties":{"content":{"type":"string"},"rules":{"type":"string"}},"additionalProperties":False},anyobj,("security.malware",),handler=h_yara_scanner),
S("code_reader","Code Reader","Read code",{"type":"object","required":["path"],"properties":{"path":{"type":"string"}},"additionalProperties":False},anyobj,("code.read",),handler=h_code_reader),
S("code_writer","Code Writer","Write code",{"type":"object","required":["path","content"],"properties":{"path":{"type":"string"},"content":{"type":"string"}},"additionalProperties":False},anyobj,("code.write",),handler=h_code_writer),
S("code_search","Code Search","Search code",{"type":"object","required":["pattern"],"properties":{"pattern":{"type":"string"},"root":{"type":"string"}},"additionalProperties":False},anyobj,("code.search",),handler=h_code_search),
S("code_analyzer","Code Analyzer","Analyze code",{"type":"object","required":["code"],"properties":{"code":{"type":"string"}},"additionalProperties":False},anyobj,("code.analyze",),handler=h_code_analyzer),
S("static_analyzer","Static Analyzer","Static analysis",{"type":"object","required":["path"],"properties":{"path":{"type":"string"}},"additionalProperties":False},anyobj,("code.static",),handler=h_static_analyzer),
S("test_runner","Test Runner","Run tests",{"type":"object","properties":{"command":{"type":"string"}},"additionalProperties":False},anyobj,("code.test",),handler=h_test_runner),
S("test_generator","Test Generator","Generate tests",{"type":"object","required":["target"],"properties":{"target":{"type":"string"}},"additionalProperties":False},anyobj,("code.test",),handler=h_test_generator),
S("debugger","Debugger","Debug",{"type":"object","required":["symptom"],"properties":{"symptom":{"type":"string"}},"additionalProperties":False},anyobj,("code.debug",),handler=h_debugger),
S("profiler","Profiler","Profile",{"type":"object","required":["target"],"properties":{"target":{"type":"string"}},"additionalProperties":False},anyobj,("code.profile",),handler=h_profiler),
S("dependency_analyzer","Dependency Analyzer","Analyze deps",{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":False},anyobj,("code.deps",),handler=h_dependency_analyzer),
S("package_manager","Package Manager","Manage packages",{"type":"object","required":["action"],"properties":{"action":{"type":"string"},"package":{"type":"string"}},"additionalProperties":False},anyobj,("code.pkg",),handler=h_package_manager),
S("git_manager","Git Manager","Git ops",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":False},anyobj,("code.git",),handler=h_git_manager),
S("shell_executor","Shell Executor","Controlled shell",{"type":"object","required":["command"],"properties":{"command":{"type":"string"}},"additionalProperties":False},anyobj,("infra.shell",),sandboxed=True,handler=h_shell_executor),
S("file_manager","File Manager","File operations",{"type":"object","required":["action","path"],"properties":{"action":{"type":"string"},"path":{"type":"string"}},"additionalProperties":False},anyobj,("infra.file",),handler=h_file_manager),
S("process_manager","Process Manager","Process ops",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":False},anyobj,("infra.process",),handler=h_process_manager),
S("docker_manager","Docker Manager","Docker ops",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("infra.docker",),handler=h_docker_manager),
S("kubernetes_manager","Kubernetes Manager","K8s ops",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("infra.k8s",),handler=h_kubernetes_manager),
S("cloud_manager","Cloud Manager","Cloud ops",{"type":"object","required":["provider","action"],"properties":{"provider":{"type":"string"},"action":{"type":"string"}},"additionalProperties":True},anyobj,("infra.cloud",),handler=h_cloud_manager),
S("deployment_manager","Deployment Manager","Deployments",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("infra.deploy",),handler=h_deployment_manager),
S("ci_cd_manager","CI/CD Manager","CI/CD",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("infra.cicd",),handler=h_ci_cd_manager),
S("monitoring_client","Monitoring Client","Monitoring",{"type":"object","properties":{"query":{"type":"string"}},"additionalProperties":False},anyobj,("infra.monitor",),handler=h_monitoring_client),
S("log_collector","Log Collector","Collect logs",{"type":"object","required":["source"],"properties":{"source":{"type":"string"}},"additionalProperties":False},anyobj,("infra.logs",),handler=h_log_collector),
S("sql_executor","SQL Executor","Execute SQL",{"type":"object","required":["query"],"properties":{"query":{"type":"string"}},"additionalProperties":False},anyobj,("data.sql",),handler=h_sql_executor),
S("database_manager","Database Manager","DB admin",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("data.db",),handler=h_database_manager),
S("vector_search","Vector Search","Vector search",{"type":"object","required":["query"],"properties":{"query":{"type":"string"}},"additionalProperties":True},anyobj,("data.vector",),handler=h_vector_search),
S("embedding_generator","Embedding Generator","Embeddings",{"type":"object","required":["text"],"properties":{"text":{"type":"string"}},"additionalProperties":False},anyobj,("data.embed",),handler=h_embedding_generator),
S("document_parser","Document Parser","Parse docs",{"type":"object","required":["content"],"properties":{"content":{"type":"string"}},"additionalProperties":False},anyobj,("data.doc",),handler=h_document_parser),
S("data_transformer","Data Transformer","Transform data",{"type":"object","required":["data","operation"],"properties":{"data":{},"operation":{"type":"string"}},"additionalProperties":False},anyobj,("data.transform",),handler=h_data_transformer),
S("knowledge_graph","Knowledge Graph","KG ops",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("data.kg",),handler=h_knowledge_graph),
S("data_validator","Data Validator","Validate data",{"type":"object","required":["schema","data"],"properties":{"schema":{"type":"object"},"data":{}},"additionalProperties":False},anyobj,("data.validate",),handler=h_data_validator),
S("training_config_validator","Training Config Validator","Validate training configuration without executing it",{"type":"object","required":["config"],"properties":{"config":{"type":"object"}},"additionalProperties":False},anyobj,("ai.training.config",),handler=h_training_config_validator),
S("analytics_engine","Analytics Engine","Deterministic numeric analytics",{"type":"object","required":["operation","values"],"properties":{"operation":{"type":"string"},"values":{"type":"array"},"x":{"type":"array"},"horizon":{"type":"integer"},"threshold":{"type":"number"},"scenarios":{"type":"array"}}, "additionalProperties":False},anyobj,("data.analytics",),handler=h_analytics_engine),
S("llm_inference","LLM Inference","LLM inference",{"type":"object","required":["prompt"],"properties":{"prompt":{"type":"string"}},"additionalProperties":True},anyobj,("ai.infer",),handler=h_llm_inference),
S("model_registry","Model Registry","Models",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("ai.model",),handler=h_model_registry),
S("model_evaluator","Model Evaluator","Evaluate model",{"type":"object","required":["model"],"properties":{"model":{"type":"string"}},"additionalProperties":True},anyobj,("ai.eval",),handler=h_model_evaluator),
S("reasoning_engine","Reasoning Engine","Reason",{"type":"object","required":["problem"],"properties":{"problem":{"type":"string"}},"additionalProperties":False},anyobj,("ai.reason",),handler=h_reasoning_engine),
S("planner_engine","Planner Engine","Plan",{"type":"object","required":["goal"],"properties":{"goal":{"type":"string"}},"additionalProperties":False},anyobj,("ai.plan",),handler=h_planner_engine),
S("memory_manager","Memory Manager","Memory ops",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("ai.memory",),handler=h_memory_manager),
S("agent_orchestrator","Agent Orchestrator","Orchestrate agents",{"type":"object","required":["task"],"properties":{"task":{"type":"string"}},"additionalProperties":True},anyobj,("ai.orchestrate",),handler=h_agent_orchestrator),
S("task_scheduler","Task Scheduler","Schedule tasks",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("ai.schedule",),handler=h_task_scheduler),
S("policy_engine","Policy Engine","Policy decisions",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("control.policy",),handler=h_policy_engine),
S("permission_manager","Permission Manager","Permissions",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("control.permission",),handler=h_permission_manager),
S("secret_vault","Secret Vault","Secrets",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("control.secret",),handler=h_secret_vault),
S("audit_logger","Audit Logger","Audit log",{"type":"object","required":["event"],"properties":{"event":{"type":"string"}},"additionalProperties":True},anyobj,("control.audit",),handler=h_audit_logger),
S("evidence_store","Evidence Store","Task- and principal-scoped case evidence",{"type":"object","required":["action","case_id"],"properties":{"action":{"type":"string","enum":["store","get","list"]},"case_id":{"type":"string"},"evidence_id":{"type":"string"},"content_base64":{"type":"string"},"kind":{"type":"string"},"classification":{"type":"string","enum":["unclassified","public","internal","confidential","restricted"]},"media_type":{"type":"string"},"offset":{"type":"integer","minimum":0,"maximum":10000000}},"additionalProperties":False},anyobj,("control.evidence",),handler=evidence_handler or h_evidence_store),
S("approval_manager","Approval Manager","Approvals",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("control.approval",),handler=h_approval_manager),
S("sandbox_executor","Sandbox Executor","Sandbox exec",{"type":"object","required":["command"],"properties":{"command":{"type":"string"}},"additionalProperties":True},anyobj,("control.sandbox",),sandboxed=True,handler=h_sandbox_executor),
S("incident_manager","Incident Manager","Incidents",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("control.incident",),handler=h_incident_manager),
    ]
    if len(specs)!=70:
        raise RuntimeError(f"expected 70 tool specs, got {len(specs)}")
    ids=[s.tool_id for s in specs]
    if len(ids)!=len(set(ids)): raise RuntimeError("duplicate tool ids")
    return specs
