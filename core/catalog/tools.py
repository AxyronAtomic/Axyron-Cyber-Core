"""70 operational tools with schema-validated handlers."""
from __future__ import annotations
import ast
import json, os, re, socket, urllib.parse, shutil, subprocess, sys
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
    """Extract bounded text structure from caller-provided HTML.

    Deterministic stdlib parsing: title, headings, paragraphs, link texts and
    visible text. No network fetching happens here (fetching belongs to an
    explicitly authorized http_client/browser runtime).
    """
    if not isinstance(args, dict): args = kwargs
    html=_text(args.get("html","<html></html>"),"html")
    if len(html)>1_000_000: raise ValueError("html too large")
    from html.parser import HTMLParser
    class Extractor(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.title=""; self._in_title=0
            self.headings=[]; self._cur_heading=None
            self.paragraphs=[]; self._in_p=0; self._p_buf=[]
            self.links=[]; self.text=[]
        def handle_starttag(self, tag, attrs):
            t=tag.lower()
            if t=="title": self._in_title+=1
            elif t in {"h1","h2","h3","h4","h5","h6"}:
                self._cur_heading=[t,""]
            elif t=="p": self._in_p+=1; self._p_buf.append("")
            elif t=="a":
                attr=dict(attrs)
                if attr.get("href"): self.links.append({"href":attr["href"][:512],"text":""})
        def handle_endtag(self, tag):
            t=tag.lower()
            if t=="title" and self._in_title: self._in_title-=1
            elif t in {"h1","h2","h3","h4","h5","h6"} and self._cur_heading:
                self.headings.append({"tag":self._cur_heading[0],"text":self._cur_heading[1].strip()[:300]})
                self._cur_heading=None
            elif t=="p" and self._in_p:
                self._in_p-=1
                para=" ".join("".join(self._p_buf).split())[:2000]
                if para: self.paragraphs.append(para)
                self._p_buf=[]
        def handle_data(self, data):
            if self._in_title and not self.title:
                self.title=data.strip()[:300]
            if self._cur_heading is not None:
                self._cur_heading[1]+=data
            if self._in_p and self._p_buf:
                self._p_buf[-1]+=data
            self.text.append(data)
    ext=Extractor()
    try:
        ext.feed(html)
    except Exception as exc:
        return _partial("web_scraper","parse-recovered-with-errors",error=str(exc)[:120],title="")
    visible=" ".join("".join(ext.text).split())
    return _ok("web_scraper",title=ext.title,headings=ext.headings[:50],
               paragraphs=ext.paragraphs[:50],links=ext.links[:100],
               visible_text=visible[:5000],visible_chars=len(visible),
               source="caller-provided-html")

def h_html_parser(args=None, **kwargs):
    """Parse HTML with the stdlib HTMLParser: element counts, links, scripts,
    forms and embedded event handlers. Structural read-only analysis."""
    if not isinstance(args, dict): args = kwargs
    html=_text(args.get("html"),"html")
    if len(html)>1_000_000: raise ValueError("html too large")
    from html.parser import HTMLParser
    class Inventory(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.tags={}; self.links=[]; self.scripts=0; self.forms=0
            self.event_handlers=[]; self.images=0; self.iframes=0
            self.title=None; self._in_title=False
        def handle_starttag(self, tag, attrs):
            t=tag.lower()
            self.tags[t]=self.tags.get(t,0)+1
            attr=dict(attrs)
            if t=="a" and attr.get("href"):
                self.links.append(attr["href"][:512])
            if t=="script": self.scripts+=1
            if t=="form": self.forms+=1
            if t=="img": self.images+=1
            if t=="iframe": self.iframes+=1
            if self._in_title and self.title is None:
                pass
            for k in attr:
                if str(k).lower().startswith("on"):
                    self.event_handlers.append({"tag":t,"attr":str(k)})
        def handle_endtag(self, tag):
            pass
        def handle_data(self, data):
            if self._in_title and self.title is None:
                self.title=data.strip()[:300]
        def handle_startendtag(self, tag, attrs):
            self.handle_starttag(tag, attrs)
    inv=Inventory()
    try:
        inv.feed(html)
    except Exception as exc:
        return _partial("html_parser","parse-recovered-with-errors",error=str(exc)[:120],tag_count=0)
    return _ok("html_parser", tag_count=sum(inv.tags.values()), unique_tags=sorted(inv.tags)[:100],
               links=inv.links[:100], external_scripts=inv.scripts, forms=inv.forms,
               images=inv.images, iframes=inv.iframes,
               inline_event_handlers=inv.event_handlers[:50], title=inv.title)

def h_dom_inspector(args=None, **kwargs):
    """Bounded DOM inspection over the stdlib HTML parser.

    Supports simple selectors: tag, .class, #id, tag.class and
    ancestor-descendant chains such as 'div .item'. Not a full CSS engine.
    """
    if not isinstance(args, dict): args = kwargs
    html=_text(args.get("html"),"html")
    if len(html)>1_000_000: raise ValueError("html too large")
    sel=_text(args.get("selector"),"selector")
    from html.parser import HTMLParser
    open_stack=[]; matches=[]; depth_hit=0
    parts=sel.strip().split()
    def tag_match(tag, part):
        if "." in part:
            base, _, cls = part.partition(".")
        else:
            base, cls = part, None
        return tag.lower()==base.lower() and (cls is None or cls in tag.lower())
    class Walker(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
        def handle_starttag(self, tag, attrs):
            attr=dict(attrs)
            classes=(attr.get("class") or "").split()
            ids=attr.get("id")
            open_stack.append({"tag":tag.lower(),"classes":classes,"id":ids,"attrs":attr})
            if len(open_stack)>500:
                raise ValueError("html nesting too deep")
            # Evaluate last selector part against the current element and
            # ancestors against the leading parts.
            last=parts[-1]
            cur=open_stack[-1]
            base,_,cls=last.partition(".")
            ok_last=(not base or cur["tag"]==base.lower()) and (not cls or cls in cur["classes"])
            if "#" in last:
                head,_,rest=last.partition("#")
                bid=rest.partition(".")[0]
                ok_last=(not head or cur["tag"]==head.lower()) and cur["id"]==bid
                cls=rest.partition(".")[2]
                ok_last=ok_last and (not cls or cls in cur["classes"])
            if ok_last:
                ancestors=open_stack[:-1]
                leading_ok=True
                for idx, part in enumerate(reversed(parts[:-1])):
                    base2,_,cls2=part.partition(".")
                    want=base2.lower()
                    want_id=None
                    if "#" in part:
                        head2,_,rest2=part.partition("#")
                        want=head2.lower()
                        want_id=rest2.partition(".")[0]
                        cls2=rest2.partition(".")[2]
                    found_any=False
                    for anc in reversed(ancestors):
                        if (not want or anc["tag"]==want) and (not cls2 or cls2 in anc["classes"]) and (want_id is None or anc["id"]==want_id):
                            found_any=True; break
                    if not found_any:
                        leading_ok=False; break
                if leading_ok:
                    matches.append({"tag":cur["tag"],"id":cur["id"],
                                    "classes":cur["classes"],
                                    "attributes":{k:str(v)[:120] for k,v in cur["attrs"].items()}})
        def handle_endtag(self, tag):
            for idx in range(len(open_stack)-1,-1,-1):
                if open_stack[idx]["tag"]==tag.lower():
                    del open_stack[idx:]
                    break
    walker=Walker()
    try:
        walker.feed(html)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    return _ok("dom_inspector", selector=sel, found=bool(matches),
               match_count=len(matches), matches=matches[:50])

def h_dns_lookup(args=None, **kwargs):
    """Resolve a hostname with the local resolver (bounded, no external service).

    Returns A/AAAA records only; this is a read-only lookup of one host the
    caller explicitly asked about, not an enumeration or scan primitive.
    """
    if not isinstance(args, dict): args = kwargs
    host=_text(args.get("host"),"host")
    if len(host)>253 or any(c.isspace() for c in host): raise ValueError("invalid host")
    records=[]; error=None
    try:
        infos=socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        seen=set()
        for info in infos:
            ip=info[4][0]
            if ip not in seen:
                seen.add(ip)
                records.append({"type":"AAAA" if ":" in ip else "A","address":ip})
    except socket.gaierror as exc:
        error=str(exc)[:120]
    return _ok("dns_lookup",host=host,records=records[:16],error=error,
               resolved=bool(records))

def h_whois_lookup(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    q=_text(args.get("query"),"query"); return _unavailable("whois_lookup","whois-provider-not-configured",query=q,record=None)

def h_tls_inspector(args=None, **kwargs):
    """Inspect the certificate presented by one explicitly requested host:port.

    Bounded one-shot TLS connection (5s timeout) using the system trust store.
    Read-only observation of a service the operator asked about; not a scan.
    """
    if not isinstance(args, dict): args = kwargs
    host=_text(args.get("host"),"host"); port=int(args.get("port",443))
    if len(host)>253 or any(c.isspace() for c in host): raise ValueError("invalid host")
    if not 1<=port<=65535: raise ValueError("invalid port")
    import ssl
    context=ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert=tls.getpeercert()
        if not cert:
            return _ok("tls_inspector",host=host,port=port,certificate=None,note="no certificate exposed")
        not_after=cert.get("notAfter")
        from datetime import datetime, timezone
        expires_at=None; days_left=None
        if not_after:
            expires_at=datetime.strptime(not_after,"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left=(expires_at-datetime.now(timezone.utc)).days
        return _ok("tls_inspector",host=host,port=port,
            subject=cert.get("subject"),issuer=cert.get("issuer"),
            not_before=cert.get("notBefore"),not_after=not_after,
            expires_in_days=days_left,
            subject_alt_names=[v for _,v in cert.get("subjectAltNames",[])][:32],
            protocol_version=tls.version(),
            error=None)
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        return _ok("tls_inspector",host=host,port=port,certificate=None,
                   error=f"{type(exc).__name__}: {str(exc)[:150]}")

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
    """Look up a CVE in the built-in high-impact reference set.

    This is a deterministic local cache: a miss is reported honestly as
    not-found rather than guessed, and live feed enrichment remains an
    external, provider-attached concern.
    """
    if not isinstance(args, dict): args = kwargs
    cve=_text(args.get("cve_id"),"cve_id")
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}",cve.upper()): raise ValueError("invalid cve_id")
    record=_KNOWN_CVE_RECORDS.get(cve.upper())
    if record is None:
        return _ok("cve_lookup", cve_id=cve.upper(), found=False,
                   source="local[redacted]-cache",
                   note="not in built-in high-impact set; attach a live CVE feed provider for full coverage")
    return _ok("cve_lookup", cve_id=cve.upper(), found=True, source="local[redacted]-cache",
               title=record["title"], cvss_score=record["cvss"], severity=record["severity"],
               affected=record["affected"], fixed_in=record["fixed"], reference=record["reference"])

_CVSS_WEIGHTS = {
    # CVSS v3.1 specification, Table 16 (metric value constants)
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 0.0},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def _cvss_roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest 1-decimal number >= input."""
    import math
    rounded = math.ceil(value * 10) / 10
    return rounded if rounded > 0 else 0.0


def h_cvss_calculator(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    vec=_text(args.get("vector"),"vector")
    raw = vec.upper().replace("CVSS:3.1/", "").replace("CVSS:3.0/", "")
    metrics = {}
    for part in raw.split("/"):
        if ":" not in part:
            raise ValueError("invalid vector")
        key, _, value = part.partition(":")
        if key not in _CVSS_WEIGHTS or value not in _CVSS_WEIGHTS[key]:
            raise ValueError(f"invalid metric {part}")
        if key in metrics:
            raise ValueError("duplicate metric")
        metrics[key] = value
    missing = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"} - set(metrics)
    if missing:
        raise ValueError(f"missing metrics: {sorted(missing)}")
    scope_changed = metrics["S"] == "C"
    pr_weight = (_CVSS_PR_CHANGED if scope_changed else _CVSS_WEIGHTS["PR"])[metrics["PR"]]
    # CVSS v3.1 §7.1 equations
    iss = 1 - ((1 - _CVSS_WEIGHTS["C"][metrics["C"]])
               * (1 - _CVSS_WEIGHTS["I"][metrics["I"]])
               * (1 - _CVSS_WEIGHTS["A"][metrics["A"]]))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = (8.22 * _CVSS_WEIGHTS["AV"][metrics["AV"]]
                      * _CVSS_WEIGHTS["AC"][metrics["AC"]] * pr_weight
                      * _CVSS_WEIGHTS["UI"][metrics["UI"]])
    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        score = _cvss_roundup(min(impact + exploitability, 10.0))
    if score == 0.0: severity = "NONE"
    elif score < 4.0: severity = "LOW"
    elif score < 7.0: severity = "MEDIUM"
    elif score < 9.0: severity = "HIGH"
    else: severity = "CRITICAL"
    return _ok("cvss_calculator", vector=vec.upper(), metrics=metrics, score=score,
               severity=severity, scope_changed=scope_changed)

def h_nmap_adapter(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    _auth_target(args); return _unavailable("nmap_adapter","external-binary-not-invoked")

def h_http_security_tester(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    _auth_target(args); return _unavailable("http_security_tester","active-test-disabled")

def h_ssl_security_checker(args=None, **kwargs):
    """Evaluate the TLS posture of one authorized host against baseline checks.

    Requires explicit authorization (authorized=true) because it opens a
    connection. Checks: certificate validity window, chain trust, protocol
    version, and whether weak TLS versions are accepted.
    """
    if not isinstance(args, dict): args = kwargs
    target=_auth_target(args)
    host, _, port_s = target.partition(":")
    port=int(port_s) if port_s.isdigit() else 443
    if len(host)>253 or any(c.isspace() for c in host): raise ValueError("invalid host")
    import ssl
    from datetime import datetime, timezone
    checks=[]; certificate=None
    try:
        context=ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert=tls.getpeercert()
                protocol=tls.version()
        certificate=cert is not None
        if cert and cert.get("notAfter"):
            expires_at=datetime.strptime(cert["notAfter"],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left=(expires_at-datetime.now(timezone.utc)).days
            checks.append({"check":"certificate-not-expired","ok":days_left>=0,"detail":f"{days_left} days left"})
            checks.append({"check":"certificate-renewal-margin","ok":days_left>30,"detail":f"{days_left} days left"})
        checks.append({"check":"modern-tls-version","ok":protocol in {"TLSv1.2","TLSv1.3"},"detail":protocol})
        # Probe whether deprecated TLS versions are still accepted by the peer.
        weak_accepted=[]
        for min_version in (ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1):
            probe=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            probe.minimum_version=min_version
            probe.maximum_version=min_version
            probe.check_hostname=False
            probe.verify_mode=ssl.CERT_NONE
            try:
                with socket.create_connection((host, port), timeout=3) as s2:
                    with probe.wrap_socket(s2, server_hostname=host):
                        weak_accepted.append(str(min_version))
            except (ssl.SSLError, socket.timeout, OSError):
                pass
        checks.append({"check":"deprecated-protocols-rejected",
                       "ok":not weak_accepted,
                       "detail":"accepted: "+",".join(weak_accepted) if weak_accepted else "none accepted"})
        ok_all=all(c["ok"] for c in checks)
        return _ok("ssl_security_checker",target=target,checks=checks,
                   certificate_present=certificate, tls_version=protocol,
                   posture="pass" if ok_all else "findings")
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        return _ok("ssl_security_checker",target=target,checks=[],
                   certificate_present=False,error=f"{type(exc).__name__}: {str(exc)[:150]}",
                   posture="unreachable")

def h_ioc_analyzer(args=None, **kwargs):
    """Classify and structurally validate indicators of compromise locally.

    Recognizes IPv4/IPv6, domains, URLs, e-mail, MD5/SHA-1/SHA-256 hashes and
    MITRE ATT&CK technique IDs. Classification is deterministic syntax work —
    enrichment/reputation stays an external, provider-attached concern and is
    never fabricated here.
    """
    if not isinstance(args, dict): args = kwargs
    iocs=args.get("iocs",[])
    if not isinstance(iocs,list): raise ValueError("iocs must be list")
    norm=[str(i).strip() for i in iocs if str(i).strip()]
    if len(norm)>1000: raise ValueError("too many indicators (max 1000)")
    classified=[]
    counts={"ipv4":0,"ipv6":0,"domain":0,"url":0,"email":0,"md5":0,"sha1":0,"sha256":0,"attack_technique":0,"other":0}
    for ioc in norm:
        kind="other"
        if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?", ioc):
            kind="ipv4"
        elif re.fullmatch(r"[0-9a-fA-F:]{6,45}", ioc) and "::" in ioc or re.fullmatch(r"([0-9a-fA-F]{0,4}:){5,7}[0-9a-fA-F]{0,4}", ioc):
            kind="ipv6"
        elif re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]+://[^\s]{1,2000}", ioc):
            kind="url"
        elif re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", ioc):
            kind="email"
        elif re.fullmatch(r"[0-9a-fA-F]{64}", ioc):
            kind="sha256"
        elif re.fullmatch(r"[0-9a-fA-F]{40}", ioc):
            kind="sha1"
        elif re.fullmatch(r"[0-9a-fA-F]{32}", ioc):
            kind="md5"
        elif re.fullmatch(r"T\d{4}(\.\d{3})?", ioc):
            kind="attack_technique"
        elif re.fullmatch(r"(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+", ioc):
            kind="domain"
        counts[kind]+=1
        classified.append({"value":ioc[:512],"type":kind})
    duplicates=len(norm)-len(set(norm))
    return _ok("ioc_analyzer", count=len(norm), iocs=[c["value"] for c in classified[:500]],
               classified=classified[:500], type_counts=counts,
               unique=len(set(norm)), duplicates=duplicates,
               enrichment="external-provider-not-attached")

def h_log_analyzer(args=None, **kwargs):
    """Deterministic local log analysis: level extraction, pattern detection
    and simple bracketed-IP/ID correlation. No external parser required."""
    if not isinstance(args, dict): args = kwargs
    logs=_text(args.get("logs"),"logs")
    if len(logs)>2_000_000: raise ValueError("logs too large")
    lines=[l for l in logs.splitlines() if l.strip()]
    level_counts={"error":0,"warn":0,"info":0,"debug":0,"critical":0}
    error_lines=[]; ips={}; timestamps=0
    for l in lines[:20000]:
        low=l.lower()
        for level in level_counts:
            # Match the level as a bracketed field or an explicit word token
            if re.search(rf"\b{level}\b|\[{level}\]|{level.upper()}\b", low):
                level_counts[level]+=1
                if level in ("error","critical"):
                    error_lines.append(l)
                break
        for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", l):
            ips[m.group(1)] = ips.get(m.group(1), 0) + 1
        if re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", l):
            timestamps+=1
    error_count = level_counts["error"]+level_counts["critical"]
    # Repeated-IP attention: same source appears across multiple error lines
    top_ips = sorted(ips.items(), key=lambda kv: kv[1], reverse=True)[:10]
    repeated=[ip for ip,n in top_ips if n>1]
    return _ok("log_analyzer",
        line_count=len(lines), scanned=len(lines[:20000]),
        level_counts=level_counts, error_count=error_count,
        errors=error_lines[:50], timestamps_detected=timestamps,
        unique_ips=len(ips), top_ips=[{"ip":ip,"count":n} for ip,n in top_ips],
        repeated_source_ips=repeated,
    )

_KNOWN_CVE_RECORDS = {
    # Small built-in reference set for high-impact CVEs; deterministic lookup
    # without network access. Enrichment from a live feed stays external.
    "CVE-2021-44228": {"title":"Apache Log4j2 JNDI lookup RCE (Log4Shell)","cvss":10.0,"severity":"CRITICAL","affected":"log4j-core 2.0-beta9..2.14.1","fixed":"2.15.0 (2.17.0 for full mitigations)","reference":"https://logging.apache.org/log4j/2.x/security.html"},
    "CVE-2021-45046": {"title":"Apache Log4j2 JNDI lookup incomplete fix RCE","cvss":9.0,"severity":"CRITICAL","affected":"log4j-core 2.15.0","fixed":"2.16.0","reference":"https://logging.apache.org/log4j/2.x/security.html"},
    "CVE-2023-44487": {"title":"HTTP/2 Rapid Reset DoS","cvss":7.5,"severity":"HIGH","affected":"HTTP/2 implementations","fixed":"vendor-specific rate limiting","reference":"https://www.cve.org/CVERecord?id=CVE-2023-44487"},
    "CVE-2014-0160": {"title":"OpenSSL heartbeat read overflow (Heartbleed)","cvss":7.5,"severity":"HIGH","affected":"OpenSSL 1.0.1-1.0.1f","fixed":"1.0.1g","reference":"https://www.cve.org/CVERecord?id=CVE-2014-0160"},
    "CVE-2017-0144": {"title":"Windows SMBv1 remote code execution (EternalBlue)","cvss":8.1,"severity":"HIGH","affected":"Windows SMBv1","fixed":"MS17-010","reference":"https://www.cve.org/CVERecord?id=CVE-2017-0144"},
    "CVE-2019-0708": {"title":"Windows RDP remote code execution (BlueKeep)","cvss":9.8,"severity":"CRITICAL","affected":"Windows RDP pre-8.1","fixed":"KB4499180","reference":"https://www.cve.org/CVERecord?id=CVE-2019-0708"},
    "CVE-2020-1472": {"title":"Netlogon elevation of privilege (Zerologon)","cvss":10.0,"severity":"CRITICAL","affected":"Windows domain controllers","fixed":"August 2020 updates","reference":"https://www.cve.org/CVERecord?id=CVE-2020-1472"},
    "CVE-2023-23752": {"title":"Joomla REST API information disclosure","cvss":5.3,"severity":"MEDIUM","affected":"Joomla 4.0.0-4.2.7","fixed":"4.2.8","reference":"https://www.cve.org/CVERecord?id=CVE-2023-23752"},
    "CVE-2024-6387": {"title":"OpenSSH signal handler race condition (regreSSHion)","cvss":8.1,"severity":"HIGH","affected":"OpenSSH 8.5p1-9.7","fixed":"9.8p1","reference":"https://www.cve.org/CVERecord?id=CVE-2024-6387"},
    "CVE-2025-3248": {"title":"Langflow missing authentication code execution","cvss":9.8,"severity":"CRITICAL","affected":"Langflow < 1.3.0","fixed":"1.3.0","reference":"https://www.cve.org/CVERecord?id=CVE-2025-3248"},
}

def h_yara_scanner(args=None, **kwargs):
    """Deterministic local string-rule scanner (YARA-syntax subset).

    Supports YARA-style textual rules with string literals, hex-free plain
    conditions such as ``$a and $b``, and ``any of them`` / ``N of them``.
    Binary/regex/file-matching stays with a real YARA engine (external).
    """
    if not isinstance(args, dict): args = kwargs
    content=_text(args.get("content",""),"content")
    rules=_text(args.get("rules",""),"rules")
    if len(content)>2_000_000: raise ValueError("content too large")
    if len(rules)>100_000: raise ValueError("rules too large")
    if len(rules)>10_000_000: raise ValueError("rules too large")
    parsed=[]
    # Split rules into per-rule fragments with brace matching: headers and
    # bodies may be laid out single-line, multi-line, or several per line.
    fragments=[]
    depth=0; buf=""
    for ch in rules:
        buf+=ch
        if ch=="{":
            depth+=1
        elif ch=="}":
            depth-=1
            if depth==0:
                fragments.append(buf)
                buf=""
    # Unterminated rule text (no closing brace) is dropped fail-closed.
    for fragment in fragments[:200]:
        header=re.match(r'rule\s+([A-Za-z_][A-Za-z0-9_]*)', fragment.strip())
        if not header:
            continue
        entry={"name":header.group(1),"strings":[],"condition":None}
        for sm in re.finditer(r'\$([A-Za-z0-9_]+)\s*=\s*"([^"]*)"', fragment):
            entry["strings"].append((sm.group(1),sm.group(2)))
        cm=re.search(r'condition\s*:\s*([^{]+)', fragment)
        if cm:
            entry["condition"]=cm.group(1).strip().rstrip("}").strip()
        if entry["strings"] or entry["condition"]:
            parsed.append(entry)
    matches=[]
    for rule in parsed[:200]:
        found={}
        for name,value in rule["strings"]:
            if value and value in content:
                found[name]=value
        condition=rule["condition"] or "any of them"
        hit=False
        if condition=="any of them":
            hit=bool(found)
        elif condition=="all of them":
            hit=bool(found) and len(found)==len(rule["strings"])
        else:
            m=re.match(r"(\d+)\s+of\s+them", condition)
            if m:
                hit=len(found)>=int(m.group(1))
            else:
                tokens=set(re.findall(r"\$([A-Za-z0-9_]+)", condition))
                hit=bool(tokens) and all(t in found for t in tokens)
        if hit:
            matches.append({"rule":rule["name"],"matched_strings":sorted(found)})
    return _ok("yara_scanner", matches=matches, match_count=len(matches),
               rules_parsed=len(parsed), engine="builtin-string-subset",
               limitation="plain-string rules only; binary/regex matching requires the real YARA engine",
               content_len=len(content))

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
    """Deterministic local static analysis for Python sources (no engine attach).

    Reports bounded, structural findings only: dangerous imports/calls,
    broad exception handlers, hardcoded-looking secrets, eval/exec usage and
    bare excepts. It never executes the analyzed code.
    """
    if not isinstance(args, dict): args = kwargs
    path=_text(args.get("path"),"path"); p=_safe_workspace_path(path)
    if not p.exists(): raise ValueError("path not found")
    sources=[p] if p.is_file() else sorted(q for q in p.rglob("*.py") if "__pycache__" not in q.parts)[:100]
    issues=[]; files=0; lines=0
    for src_path in sources:
        try:
            text=src_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files+=1; lines+=len(text.splitlines())
        rel=str(src_path.relative_to(Path.cwd().resolve())) if src_path.is_absolute() else str(src_path)
        # Structural checks via AST (no execution)
        try:
            tree=ast.parse(text)
        except SyntaxError as exc:
            issues.append({"file":rel,"line":exc.lineno or 1,"rule":"syntax-error","message":str(exc.msg)[:120]})
            continue
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in {"pickle","marshal","shelve"}:
                        issues.append({"file":rel,"line":node.lineno,"rule":"deserialization-import","message":alias.name})
            elif isinstance(node,ast.ImportFrom):
                mod=(node.module or "").split(".")[0]
                if mod in {"pickle","marshal","shelve"}:
                    issues.append({"file":rel,"line":node.lineno,"rule":"deserialization-import","message":mod})
            elif isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id in {"eval","exec","compile"}:
                issues.append({"file":rel,"line":node.lineno,"rule":"dynamic-execution","message":node.func.id})
            elif isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="system":
                issues.append({"file":rel,"line":node.lineno,"rule":"shell-call","message":"os.system"})
            elif isinstance(node,ast.ExceptHandler):
                if node.type is None:
                    issues.append({"file":rel,"line":node.lineno,"rule":"bare-except","message":"except:"})
                elif isinstance(node.type,ast.Name) and node.type.id=="Exception" and len(node.body)==1 and isinstance(node.body[0],ast.Pass):
                    issues.append({"file":rel,"line":node.lineno,"rule":"swallowed-exception","message":"except Exception: pass"})
        # Credential-looking literals (bounded heuristic)
        for match in re.finditer(r"(?i)\b(api[_-]?key|secret|password|token)\b\s*=\s*[\"']([A-Za-z0-9_\-/+=]{16,})[\"']", text):
            issues.append({"file":rel,"line":text[:match.start()].count("\n")+1,"rule":"hardcoded-credential-literal","message":match.group(1)})
        if len(issues)>=500:
            issues.append({"file":"","line":0,"rule":"result-truncated","message":"analysis stopped at 500 findings"})
            break
    status = "ok" if issues or files else "partial"
    reason = "" if issues else ("no-python-sources-found" if not files else "no-findings")
    result={"tool_id":"static_analyzer","status":status,"path":str(p),"files":files,"lines":lines,"issues":issues[:500],"issue_count":len(issues[:500])}
    if reason: result["reason"]=reason
    return result

def h_test_runner(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    cmd=args.get("command","python3 -m unittest discover -s tests -t . -p 'test_*.py'")
    if not isinstance(cmd,str) or not cmd.strip(): raise ValueError("command must be string")
    return _unavailable("test_runner","test-execution-must-use-authorized-process-runtime",command=cmd)

def h_test_generator(args=None, **kwargs):
    """Generate bounded deterministic unit-test skeletons for a Python source.

    Parses the target file (or module directory) with AST and emits one
    parametrized happy-path test plus explicit error-path tests for every
    raised exception type, per public function. Output is a skeleton for a
    developer/agent to refine, never auto-executed.
    """
    if not isinstance(args, dict): args = kwargs
    target=_text(args.get("target"),"target")
    p=_safe_workspace_path(target)
    files=[p] if p.is_file() else sorted(q for q in p.rglob("*.py") if "__pycache__" not in q.parts)[:20]
    if not files:
        raise ValueError("no python source at target")
    suites=[]; total=0
    for src_path in files:
        try:
            tree=ast.parse(src_path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        rel=src_path.name
        tests=[]
        targets=[]
        for node in tree.body:
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                targets.append(node)
            elif isinstance(node,ast.ClassDef):
                targets.extend(m for m in node.body
                               if isinstance(m,(ast.FunctionDef,ast.AsyncFunctionDef))
                               and not m.name.startswith("_"))
        for node in targets:
            owner = next((c.name for c in tree.body if isinstance(c,ast.ClassDef) and node in c.body), None)
            args_list=[]
            defaults={}
            for a in node.args.args:
                if a.arg in {"self","cls"}: continue
                args_list.append(a.arg)
            for default, a in zip(reversed(node.args.defaults), reversed(node.args.args)):
                if isinstance(default,ast.Constant):
                    defaults[a.arg]=default.value
            # Bound string defaults to short placeholders for skeleton only.
            sample_args=", ".join(
                f'{a}={defaults[a]!r}' if a in defaults else f'{a}="sample"'
                for a in args_list) or "pass"
            raises={"ValueError"}
            for sub in ast.walk(node):
                if isinstance(sub,ast.Raise) and sub.exc is not None:
                    if isinstance(sub.exc,ast.Call) and isinstance(sub.exc.func,ast.Name):
                        raises.add(sub.exc.func.id)
                    elif isinstance(sub.exc,ast.Name):
                        raises.add(sub.exc.id)
            signature=args_list
            qualifier = f"{owner}()." if owner else ""
            try:
                module_ref = src_path.relative_to(Path.cwd().resolve()).with_suffix("")
            except ValueError:
                module_ref = src_path.with_suffix("")
            module_ref = ".".join(module_ref.parts)
            import_name = owner if owner else node.name
            body_lines=[
                f"def test_{node.name}_returns_ok():",
                f"    from {module_ref} import {import_name}",
                f"    result = {qualifier}{node.name}({sample_args})",
                "    assert result is not None",
                "",
            ]
            for exc in sorted(raises):
                body_lines += [
                    f"def test_{node.name}_rejects_invalid_{exc.lower()}():",
                    f"    from {module_ref} import {import_name}",
                    f"    with pytest.raises({exc}):",
                    f"        {qualifier}{node.name}({sample_args})",
                    "",
                ]
            tests.append({
                "function": node.name,
                "parameters": signature,
                "raises": sorted(raises),
                "skeleton": "\n".join(body_lines),
            })
        if tests:
            suites.append({"file":rel,"function_count":len(tests),"tests":tests})
            total+=len(tests)
    if not suites:
        return _partial("test_generator","no-public-functions-found-in-target",target=target,suites=[],test_count=0)
    return _ok("test_generator",target=target,suites=suites,test_count=total,execution="not-run-skeleton-only")

def h_debugger(args=None, **kwargs):
    """Deterministic symptom triage: bounded hypothesis generation and
    structured check lists for common failure classes. Suggests checks; it
    never executes diagnostic commands itself."""
    if not isinstance(args, dict): args = kwargs
    sym=_text(args.get("symptom"),"symptom")
    error_kind=args.get("error_type")
    low=sym.lower()
    hypotheses=[]
    if any(k in low for k in ("timeout","timed out","slow","hang","unresponsive")):
        hypotheses.append({"hypothesis":"resource exhaustion or upstream latency","confidence":"medium",
                           "checks":["measure response latency per stage","check CPU/memory/fd limits","verify upstream timeout settings"]})
    if any(k in low for k in ("refused","unreachable","cannot connect","connection")):
        hypotheses.append({"hypothesis":"service not listening or network path blocked","confidence":"high",
                           "checks":["confirm listener port is bound (loopback vs all interfaces)","test DNS resolution","check firewall rules"]})
    if any(k in low for k in ("permission","denied","forbidden","unauthorized")):
        hypotheses.append({"hypothesis":"authorization or capability gap","confidence":"high",
                           "checks":["compare granted capability scope with requested resource","verify credential state","inspect audit trail denial reason"]})
    if any(k in low for k in ("crash","segfault","panic","abort","killed")):
        hypotheses.append({"hypothesis":"memory safety or unhandled exception path","confidence":"medium",
                           "checks":["capture the last stack trace","check OOM killer / exit code","review recent input changes"]})
    if any(k in low for k in ("corrupt","checksum","digest","integrity","tamper")):
        hypotheses.append({"hypothesis":"durable state inconsistency","confidence":"medium",
                           "checks":["run store integrity verification","compare digest chains","restore from known-good backup if verified broken"]})
    if any(k in low for k in ("license","expired","signature")):
        hypotheses.append({"hypothesis":"license validity boundary reached","confidence":"high",
                           "checks":["verify lease expiry and clock skew","confirm trusted public-key set","check offline grace state"]})
    if not hypotheses:
        hypotheses.append({"hypothesis":"insufficient signal to classify","confidence":"low",
                           "checks":["collect the full error context and audit trail","reproduce with minimal input","compare against a known-good baseline"]})
    if error_kind is not None:
        hypotheses.insert(0,{"hypothesis":f"reported error type: {error_kind}","confidence":"provided",
                             "checks":["match against known exception taxonomy","locate first raise site"]})
    return _ok("debugger",symptom=sym,hypotheses=hypotheses[:6],
               next_actions=[h["checks"][0] for h in hypotheses[:3]])

def h_profiler(args=None, **kwargs):
    """Deterministic local profiling for a Python source file or directory via AST.

    Reports function inventory, parameter counts and static complexity
    (branch/loop counts) as a structural profile. No code execution.
    """
    if not isinstance(args, dict): args = kwargs
    target=_text(args.get("target"),"target")
    p=_safe_workspace_path(target)
    if not p.exists():
        raise ValueError("target must be an existing Python file or directory")
    if p.is_file():
        sources=[p]
    else:
        sources=sorted(q for q in p.rglob("*.py") if "__pycache__" not in q.parts)[:100]
    if not sources:
        return _partial("profiler","no-python-sources-found",target=str(p),function_count=0,
                        functions=[],classes=[],complexity={"branches":0,"loops":0,"functions":0},
                        mode="static-structural-no-execution")
    functions=[]
    classes=[]
    complexity={"branches":0,"loops":0,"functions":0}
    parsed=0
    for src_path in sources:
        try:
            tree=ast.parse(src_path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:
            if p.is_file():
                raise ValueError(f"target is not valid Python: {exc.msg}") from exc
            continue
        parsed+=1
        rel=str(src_path.relative_to(Path.cwd().resolve())) if src_path.is_absolute() else str(src_path)
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                complexity["functions"]+=1
                params=len(node.args.args)
                raises=len([n for n in ast.walk(node) if isinstance(n,ast.Raise)])
                functions.append({"name":node.name,"file":rel,"params":params,"raises":raises,"line":node.lineno})
            elif isinstance(node,ast.ClassDef):
                methods=len([n for n in node.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))])
                classes.append({"name":node.name,"file":rel,"methods":methods})
            elif isinstance(node,(ast.If,ast.IfExp)):
                complexity["branches"]+=1
            elif isinstance(node,(ast.For,ast.While,ast.AsyncFor)):
                complexity["loops"]+=1
    if parsed==0:
        return _partial("profiler","no-parseable-python-sources",target=str(p),function_count=0,
                        functions=[],classes=[],complexity=complexity,
                        mode="static-structural-no-execution")
    return _ok("profiler",target=str(p),files_profiled=parsed,function_count=len(functions),
               functions=functions[:100],classes=classes[:50],complexity=complexity,
               mode="static-structural-no-execution")

def h_dependency_analyzer(args=None, **kwargs):
    """Read-only resolved Python dependency graph via Astral uv.

    Requires a current uv.lock. --locked prevents the analyzer from changing
    project files or silently resolving a different dependency set.
    """
    if not isinstance(args, dict): args = kwargs
    path=_text(args.get("path","."),"path")
    p=_safe_workspace_path(path)
    if not p.exists() or not p.is_dir():
        raise ValueError("dependency path must be an existing directory")
    pyproject=p/"pyproject.toml"
    lockfile=p/"uv.lock"
    if not pyproject.is_file():
        return _partial("dependency_analyzer","pyproject-toml-not-found",path=str(p))
    if not lockfile.is_file():
        return _partial("dependency_analyzer","uv-lockfile-missing-run-uv-lock-during-install",path=str(p))
    candidates=[
        Path(sys.prefix)/("Scripts/uv.exe" if os.name=="nt" else "bin/uv"),
        Path(sys.prefix)/("Scripts/uv" if os.name=="nt" else "bin/uv"),
    ]
    # Prefer the pinned executable bundled with this CORE installation.
    uv=next((str(candidate) for candidate in candidates if candidate.is_file()),None)
    if not uv:
        uv=shutil.which("uv")
    if not uv:
        return _unavailable("dependency_analyzer","uv-executable-not-installed")
    try:
        completed=subprocess.run(
            [uv,"tree","--locked","--all-groups"],
            cwd=str(p),capture_output=True,text=True,timeout=45,check=False,
            env={**os.environ,"UV_NO_PROGRESS":"1","NO_COLOR":"1"},
        )
    except subprocess.TimeoutExpired:
        return _partial("dependency_analyzer","uv-tree-timeout",path=str(p),timeout_seconds=45)
    except OSError as exc:
        return _unavailable("dependency_analyzer","uv-execution-failed",error=str(exc)[:240])
    if completed.returncode != 0:
        detail=(completed.stderr or completed.stdout or "uv tree failed").strip()[:2000]
        return _partial("dependency_analyzer","uv-lock-invalid-or-resolution-failed",
                        path=str(p),exit_code=completed.returncode,diagnostic=detail)
    tree=(completed.stdout or "").strip()
    if not tree:
        return _partial("dependency_analyzer","uv-returned-empty-dependency-tree",path=str(p))
    return _ok("dependency_analyzer",path=str(p),resolver="astral-uv",
               lockfile=str(lockfile),lockfile_validated=True,
               dependency_tree=tree[:40000],tree_truncated=len(tree)>40000,
               dependency_lines=len(tree.splitlines()),read_only=True)

def h_package_manager(args=None, **kwargs):
    """Read-only installed-package inspection via importlib.metadata.

    list: bounded installed distribution inventory. inspect: one package's
    version/metadata. No install/uninstall capability is exposed.
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); pkg=args.get("package")
    if action not in {"list","inspect"}: raise PermissionError("only list/inspect allowed by default")
    from importlib import metadata as md
    if action=="list":
        dists=[]
        for dist in sorted(md.distributions(), key=lambda d: (d.metadata.get("Name") or ""))[:300]:
            name=dist.metadata.get("Name")
            if name:
                dists.append({"name":name,"version":dist.version})
        return _ok("package_manager",action=action,packages=dists,count=len(dists))
    name=_text(pkg,"package")
    try:
        dist=md.distribution(name)
    except md.PackageNotFoundError:
        return _ok("package_manager",action=action,package=name,found=False)
    requires=dist.requires or []
    return _ok("package_manager",action=action,package=name,found=True,
               version=dist.version,summary=(dist.metadata.get("Summary") or "")[:300],
               requires=requires[:50])

def h_git_manager(args=None, **kwargs):
    """Read-only git inspection over the workspace repository via subprocess.

    Actions are restricted to status/log/branch/diff; output is bounded and
    no working-tree mutation is possible through this handler.
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"status","log","branch","diff"}: raise PermissionError("read-only git actions allowed")
    repo=_text(args.get("repo","."),"repo")
    p=_safe_workspace_path(repo)
    if not p.exists() or not p.is_dir(): raise ValueError("repo must be an existing directory")
    import subprocess
    commands={
        "status": ["git","-C",str(p),"status","--porcelain=v1","-b"],
        "log": ["git","-C",str(p),"log","--oneline","-n","20"],
        "branch": ["git","-C",str(p),"branch","-a"],
        "diff": ["git","-C",str(p),"diff","--stat","HEAD"],
    }
    try:
        completed=subprocess.run(commands[action], capture_output=True, timeout=10,
                                 text=True)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return _ok("git_manager", action=action, repo=str(p),
                   error=f"{type(exc).__name__}: {str(exc)[:120]}")
    if completed.returncode!=0:
        return _ok("git_manager", action=action, repo=str(p),
                   error=completed.stderr.strip()[:200] or f"git exited {completed.returncode}")
    lines=completed.stdout.strip().splitlines()
    return _ok("git_manager", action=action, repo=str(p), lines=lines[:100], line_count=len(lines))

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
    """Read-only local process enumeration via /proc (Linux).

    Reports pid, name and state for bounded output; no signal or control
    capability is exposed here.
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"list"}: raise PermissionError("process control disabled")
    proc_dir=Path("/proc")
    if not proc_dir.exists():
        return _ok("process_manager",action=action,processes=[],note="proc filesystem unavailable")
    processes=[]
    for entry in proc_dir.iterdir():
        if not entry.name.isdigit():
            continue
        stat_file=entry/"stat"
        try:
            parts=stat_file.read_text(encoding="utf-8", errors="replace").split()
            pid=parts[0]; comm=parts[1].strip("()"); state=parts[2]
            processes.append({"pid":int(pid),"name":comm[:64],"state":state})
        except (OSError, IndexError, ValueError):
            continue
        if len(processes)>=500:
            break
    processes.sort(key=lambda item: item["pid"])
    return _ok("process_manager",action=action,processes=processes,count=len(processes))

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
    provider = _text(args.get("provider"), "provider").strip().lower()
    action = _text(args.get("action"), "action").strip().lower()
    if action not in {"list", "describe", "status"}:
        raise PermissionError("mutating cloud actions disabled")
    if provider == "ci-simulator":
        return _unavailable(
            "cloud_manager", "ci-simulator-is-not-a-cloud-provider",
            provider=provider, action=action, read_only=True,
        )
    if provider != "railway":
        raise ValueError("cloud_manager currently supports provider='railway' only")
    # Production must use the context-aware handler injected by
    # CorePlatformConnection. Never ask customers to configure Railway tokens.
    return _unavailable(
        "cloud_manager", "platform-railway-bridge-not-attached",
        provider="railway", action=action, read_only=True,
    )

def h_deployment_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("deployment_manager","deployment-adapter-not-attached",action=action)

def h_ci_cd_manager(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action"); return _unavailable("ci_cd_manager","ci-cd-adapter-not-attached",action=action)

def h_monitoring_client(args=None, **kwargs):
    """Deterministic local runtime metrics with no external dependency.

    Exposes process-level counters (CPU seconds, RSS, fd count, uptime) and
    load average where the OS provides them. A live metrics provider can be
    attached externally, but basic diagnostics are real and local.
    """
    if not isinstance(args, dict): args = kwargs
    q=_text(args.get("query","status"),"query")
    metrics={}
    import resource
    rusage=resource.getrusage(resource.RUSAGE_SELF)
    metrics["cpu_user_seconds"]=round(rusage.ru_utime,3)
    metrics["cpu_system_seconds"]=round(rusage.ru_stime,3)
    metrics["max_rss_kib"]=rusage.ru_maxrss
    try:
        fd_count=len(os.listdir("/proc/self/fd"))
        metrics["open_fds"]=fd_count
    except OSError:
        pass
    try:
        load1, load5, load15 = os.getloadavg()
        metrics["load_avg"]=[round(load1,2),round(load5,2),round(load15,2)]
    except (OSError, AttributeError):
        pass
    metrics["page_faults_minor"]=rusage.ru_minflt
    metrics["page_faults_major"]=rusage.ru_majflt
    return _ok("monitoring_client",query=q,metrics=metrics,source="local-runtime")

def h_log_collector(args=None, **kwargs):
    """Collect bounded recent lines from local log sources.

    Supported sources: workspace files under the given path, and the OS
    journal via `journalctl -n <limit> --no-pager` when available. Output is
    text lines only; secrets must be redacted by the caller/executor pipeline.
    """
    if not isinstance(args, dict): args = kwargs
    src=_text(args.get("source"),"source")
    limit=args.get("limit",100)
    if isinstance(limit,bool) or not isinstance(limit,int) or not 1<=limit<=1000:
        raise ValueError("limit must be an integer from 1 to 1000")
    path=_safe_workspace_path(src)
    if path.exists() and path.is_file():
        lines=path.read_text(encoding="utf-8", errors="replace").splitlines()
        return _ok("log_collector",source=src,lines=lines[-limit:],collected=min(len(lines),limit),kind="workspace-file")
    if path.exists() and path.is_dir():
        logs=sorted(q for q in path.rglob("*.log"))[:10]
        collected=[]
        for log in logs:
            try:
                collected.extend(log.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:])
            except OSError:
                continue
        return _ok("log_collector",source=src,lines=collected[-limit:],collected=len(collected[-limit:]),kind="workspace-directory")
    import subprocess
    try:
        completed=subprocess.run(["journalctl","-n",str(limit),"--no-pager"],capture_output=True,timeout=10,text=True)
    except (subprocess.TimeoutExpired, OSError):
        return _ok("log_collector",source=src,lines=[],collected=0,kind="unavailable",error="journalctl unavailable")
    if completed.returncode!=0:
        return _ok("log_collector",source=src,lines=[],collected=0,kind="unavailable",error=completed.stderr.strip()[:200])
    lines=completed.stdout.strip().splitlines()
    return _ok("log_collector",source=src,lines=lines[-limit:],collected=len(lines[-limit:]),kind="journal")

# data/knowledge
def h_sql_executor(args=None, **kwargs):
    """Execute a bounded read-only query against an explicit local SQLite path.

    The database must be provided by the caller (db_path), must be inside the
    workspace, and is opened with URI mode=ro (no writes possible). Multi-
    statement and mutating statements are rejected before execution.
    """
    if not isinstance(args, dict): args = kwargs
    query=_text(args.get("query"),"query")
    if len(query)>4000: raise ValueError("query too long")
    stripped=query.strip().rstrip(";").strip()
    if ";" in stripped:
        raise PermissionError("single-statement read-only SQL only")
    if re.search(r"\b(drop|delete|insert|update|alter|create|grant|revoke|truncate|attach|detach|pragma|vacuum)\b",stripped,re.I):
        raise PermissionError("read-only SQL by default")
    db_path=args.get("db_path")
    if not isinstance(db_path,str) or not db_path.strip():
        return _unavailable("sql_executor","explicit-local-sqlite-db-path-required",query=query,rows=[])
    import sqlite3
    p=_safe_workspace_path(db_path)
    if not p.exists() or not p.is_file():
        raise ValueError("db_path must be an existing SQLite file inside the workspace")
    try:
        conn=sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        try:
            cursor=conn.execute(stripped)
            rows=cursor.fetchmany(200)
            columns=[d[0] for d in cursor.description] if cursor.description else []
            return _ok("sql_executor",query=stripped,columns=columns,
                       rows=[[str(cell)[:200] for cell in row] for row in rows],
                       row_count=len(rows),db_path=str(p),mode="read-only")
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return _ok("sql_executor",query=stripped,error=f"{type(exc).__name__}: {str(exc)[:150]}",rows=[],db_path=str(p))

def h_database_manager(args=None, **kwargs):
    """Read-only inspection of an explicit local SQLite database.

    Supports schema listing, table row counts and index inventory. Opening is
    URI mode=ro; mutating actions are refused here (they belong to an
    authorized mutating runtime with approval).
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"schema","tables","stats"}: raise PermissionError("read-only database actions")
    db_path=args.get("db_path")
    if not isinstance(db_path,str) or not db_path.strip():
        return _unavailable("database_manager","explicit-local-sqlite-db-path-required",action=action)
    import sqlite3
    p=_safe_workspace_path(db_path)
    if not p.exists() or not p.is_file():
        raise ValueError("db_path must be an existing SQLite file inside the workspace")
    try:
        conn=sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        try:
            tables=[r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            if action=="tables":
                return _ok("database_manager",action=action,db_path=str(p),tables=tables,table_count=len(tables))
            stats=[]
            for table in tables[:100]:
                try:
                    count=conn.execute(f"SELECT COUNT(*) FROM \"{table}\"").fetchone()[0]
                except sqlite3.Error:
                    count=None
                stats.append({"table":table,"rows":count})
            indexes=[{"name":r[0],"table":r[1]} for r in conn.execute(
                "SELECT name, tbl_name FROM sqlite_master WHERE type='index' ORDER BY name")]
            if action=="stats":
                return _ok("database_manager",action=action,db_path=str(p),stats=stats,indexes=indexes[:100])
            schema=[]
            for table in tables[:100]:
                cols=[{"name":c[1],"type":c[2]} for c in conn.execute(f'PRAGMA table_info("{table}")')]
                schema.append({"table":table,"columns":cols})
            return _ok("database_manager",action=action,db_path=str(p),schema=schema,table_count=len(tables))
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return _ok("database_manager",action=action,db_path=str(p),
                   error=f"{type(exc).__name__}: {str(exc)[:150]}")

def h_vector_search(args=None, **kwargs):
    """Deterministic local lexical vector search over caller-provided documents.

    Embeds documents as term-frequency vectors (cosine similarity) in request
    scope — a real, bounded, dependency-free similarity search. Learned model
    embeddings remain an external provider boundary and are never faked.
    """
    if not isinstance(args, dict): args = kwargs
    q=_text(args.get("query"),"query")
    documents=args.get("documents",[])
    top_k=args.get("top_k",5)
    if not isinstance(documents,list) or len(documents)>1000:
        raise ValueError("documents must be a list with at most 1000 items")
    if isinstance(top_k,bool) or not isinstance(top_k,int) or not 1<=top_k<=100:
        raise ValueError("top_k must be an integer from 1 to 100")
    def terms(text:str)->dict[str,int]:
        counts={}
        for tok in re.findall(r"[a-z0-9]{2,}", text.lower())[:5000]:
            counts[tok]=counts.get(tok,0)+1
        return counts
    q_vec=terms(q)
    scored=[]
    for index, doc in enumerate(documents[:1000]):
        if isinstance(doc,str):
            text=doc
        elif isinstance(doc,dict) and isinstance(doc.get("text"),str):
            text=doc["text"]
        else:
            continue
        d_vec=terms(text)
        common=set(q_vec)&set(d_vec)
        dot=sum(q_vec[t]*d_vec[t] for t in common)
        q_norm=sum(v*v for v in q_vec.values())**0.5
        d_norm=sum(v*v for v in d_vec.values())**0.5
        cosine=dot/(q_norm*d_norm) if q_norm and d_norm else 0.0
        scored.append({"index":index,"score":round(cosine,4),
                       "snippet":text[:200],"overlap_terms":sorted(common)[:20]})
    scored=[s for s in scored if s["score"]>0]
    scored.sort(key=lambda s: s["score"], reverse=True)
    return _ok("vector_search",query=q,results=scored[:top_k],
               documents_searched=len(documents[:1000]),method="term-frequency-cosine",
               model_embeddings="external-provider-not-attached")

def h_embedding_generator(args=None, **kwargs):
    """Generate deterministic local term-frequency embeddings.

    Produces a bounded sparse TF vector over normalized tokens with a stable
    dimensionality cap. This is a real lexical embedding (not a learned model)
    and is labeled as such: learned embeddings require an external provider.
    """
    if not isinstance(args, dict): args = kwargs
    text=_text(args.get("text"),"text")
    if len(text)>100_000: raise ValueError("text too large")
    dim_cap=args.get("dimensions",256)
    if isinstance(dim_cap,bool) or not isinstance(dim_cap,int) or not 8<=dim_cap<=4096:
        raise ValueError("dimensions must be an integer from 8 to 4096")
    tokens=re.findall(r"[a-z0-9]{2,}", text.lower())
    counts={}
    for tok in tokens:
        counts[tok]=counts.get(tok,0)+1
    # Deterministic projection into a fixed-size vector: token hash -> bucket.
    vector=[0.0]*dim_cap
    for tok,count in counts.items():
        bucket=int.from_bytes(tok.encode("utf-8"),"big") % dim_cap
        vector[bucket]+=float(count)
    norm=sum(v*v for v in vector)**0.5
    if norm:
        vector=[round(v/norm,6) for v in vector]
    return _ok("embedding_generator",input_chars=len(text),token_count=len(tokens),
               unique_tokens=len(counts),dimensions=dim_cap,
               vector=vector,normalized=bool(norm),
               method="term-frequency-hash-projection",
               learned_model="external-provider-not-attached")

def h_document_parser(args=None, **kwargs):
    """Parse bounded text documents into structure: sections, key:value pairs,
    JSON/CSV auto-detection. No format-specific binary parsers (PDF/Office)
    are attached yet — that remains an external provider boundary."""
    if not isinstance(args, dict): args = kwargs
    content=_text(args.get("content"),"content")
    if len(content)>1_000_000: raise ValueError("content too large")
    format_detected="text"
    parsed=None
    # JSON detection
    stripped=content.strip()
    if stripped[:1] in "{[":
        try:
            obj=json.loads(stripped)
            format_detected="json"
            parsed={"json_type":type(obj).__name__,
                    "keys":sorted(obj)[:100] if isinstance(obj,dict) else None,
                    "count":len(obj) if hasattr(obj,"__len__") else None}
        except json.JSONDecodeError:
            pass
    # CSV detection
    if parsed is None and "\n" in content and "," in content.splitlines()[0]:
        header=content.splitlines()[0]
        if header.count(",")>=1 and all(len(c)>0 for c in header.split(",")):
            import csv, io
            rows=list(csv.reader(io.StringIO(content[:100_000])))
            format_detected="csv"
            parsed={"columns":rows[0][:50],"row_count":max(0,len(rows)-1)}
    # Sectioned text (markdown-style or plain)
    if parsed is None:
        sections=[]; current={"title":"(top)","lines":[]}
        for line in content.splitlines():
            if line.startswith("#") or (line and line.isupper() and len(line)<80):
                if current["lines"]:
                    sections.append(current)
                current={"title":line.lstrip("# ").strip()[:120],"lines":[]}
            else:
                current["lines"].append(line)
        if current["lines"] or current["title"]:
            sections.append(current)
        sections=[{"title":s["title"],"summary":" ".join(" ".join(s["lines"]).split())[:400]} for s in sections]
        key_values={}
        for m in re.finditer(r"^([A-Za-z0-9_. -]{1,60}):\s*(.+)$", content, re.M):
            key_values[m.group(1).strip()[:60]]=m.group(2).strip()[:300]
        if len(key_values)<2 and len(sections)<=1:
            format_detected="text"
            return _ok("document_parser",format=format_detected,chars=len(content),
                       sections=[{"title":"(top)","summary":content[:400]}],
                       key_values={},line_count=len(content.splitlines()))
        format_detected="sectioned-text"
        return _ok("document_parser",format=format_detected,chars=len(content),
                   sections=sections[:50],key_values=key_values,
                   line_count=len(content.splitlines()))
    return _ok("document_parser",format=format_detected,chars=len(content),parsed=parsed,
               line_count=len(content.splitlines()))

def h_data_transformer(args=None, **kwargs):
    """Deterministic local data transforms: shape, project, flatten, dedupe,
    filter-by-key, sort, normalize whitespace, mask-sensitive keys."""
    if not isinstance(args, dict): args = kwargs
    data=args.get("data"); op=_text(args.get("operation"),"operation")
    if op=="keys" and isinstance(data,dict):
        return _ok("data_transformer",operation=op,result=sorted(data.keys()))
    if op=="count" and isinstance(data,(list,dict,str)):
        return _ok("data_transformer",operation=op,result=len(data))
    if op=="values" and isinstance(data,dict):
        return _ok("data_transformer",operation=op,result=[data[k] for k in sorted(data)])
    if op=="flatten" and isinstance(data,dict):
        flat={}
        def walk(prefix, obj):
            for k,v in obj.items():
                key=f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v,dict) and v:
                    walk(key, v)
                else:
                    flat[key]=v
        walk("", data)
        return _ok("data_transformer",operation=op,result=flat)
    if op=="dedupe" and isinstance(data,list):
        seen=[]; out=[]
        for item in data:
            token=json.dumps(item, sort_keys=True, default=str)
            if token not in seen:
                seen.append(token); out.append(item)
        return _ok("data_transformer",operation=op,result=out,removed=len(data)-len(out))
    if op=="sort" and isinstance(data,list):
        reverse=bool(args.get("reverse",False))
        try:
            return _ok("data_transformer",operation=op,result=sorted(data, key=lambda v: json.dumps(v,sort_keys=True,default=str), reverse=reverse))
        except TypeError as exc:
            raise ValueError("data is not sortable") from exc
    if op=="project" and isinstance(data,list):
        keys=args.get("fields")
        if not isinstance(keys,list) or not keys:
            raise ValueError("fields must be a non-empty list")
        projected=[{k:v[k] for k in keys if k in v} for v in data if isinstance(v,dict)]
        return _ok("data_transformer",operation=op,result=projected)
    if op=="mask" and isinstance(data,dict):
        sensitive=re.compile(r"(?i)secret|password|token|api[_-]?key|credential")
        masked={}
        for k,v in data.items():
            masked[k]="[REDACTED]" if sensitive.search(str(k)) else v
        return _ok("data_transformer",operation=op,result=masked)
    if op=="normalize" and isinstance(data,str):
        normalized=re.sub(r"\s+"," ",data).strip()
        return _ok("data_transformer",operation=op,result=normalized,chars=len(normalized))
    if op=="to_json":
        return _ok("data_transformer",operation=op,result=json.dumps(data,sort_keys=True,default=str))
    raise ValueError("unsupported transform")



def h_training_config_validator(args=None, **kwargs):
    """Validate a bounded training configuration; never starts training."""
    if not isinstance(args, dict): args = kwargs
    cfg=args.get("config")
    if not isinstance(cfg,dict): raise ValueError("config must be an object")
    if not cfg:
        return _unavailable("training_config_validator","training-config-required",valid=False,execution_started=False)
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
    if not isinstance(values,list): raise ValueError("values must be a list")
    if not values:
        return _unavailable("analytics_engine","numeric-values-required",operation=operation,values=[])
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
    """Deterministic in-memory knowledge graph over bounded JSON edges.

    Nodes/edges come from the caller in one request; supports add/query/
    neighbors/path (BFS). No persistence, no enrichment, no fabrication.
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"query","neighbors","path"}: raise PermissionError("knowledge graph is read-only in this handler")
    nodes=args.get("nodes",[])
    edges=args.get("edges",[])
    if not isinstance(nodes,list) or not isinstance(edges,list):
        raise ValueError("nodes and edges must be lists")
    if len(nodes)>500 or len(edges)>1000:
        raise ValueError("graph too large (max 500 nodes / 1000 edges)")
    graph={}
    for node in nodes:
        if isinstance(node,str) and node.strip():
            graph[node.strip()]=[]
    adj={}
    for edge in edges:
        if (isinstance(edge,dict) and "from" in edge and "to" in edge):
            a=str(edge["from"]).strip(); b=str(edge["to"]).strip()
            if not a or not b: continue
            graph.setdefault(a,[]); graph.setdefault(b,[])
            adj.setdefault(a,set()).add(b)
            adj.setdefault(b,set()).add(a)
    result=None
    if action=="query":
        result={"nodes":sorted(graph)[:200],"node_count":len(graph),"edge_count":len(edges)}
    elif action=="neighbors":
        target=_text(args.get("node"),"node")
        result={"node":target,"neighbors":sorted(adj.get(target,set()))[:200]}
    else:  # path
        start=_text(args.get("node"),"node"); goal=_text(args.get("goal"),"goal")
        from collections import deque
        visited={start:None}; queue=deque([start])
        path=None
        while queue:
            cur=queue.popleft()
            if cur==goal:
                path=[]
                while cur is not None:
                    path.append(cur); cur=visited[cur]
                path.reverse(); break
            for nxt in sorted(adj.get(cur,set()))[:50]:
                if nxt not in visited:
                    visited[nxt]=cur; queue.append(nxt)
        result={"start":start,"goal":goal,"path":path,"reachable":path is not None}
    return _ok("knowledge_graph",action=action,result=result,backend="in-memory-request-scoped")

def h_data_validator(args=None, **kwargs):
    """Bounded deterministic JSON-Schema-style validation (draft-style subset).

    Supports: type, required, properties, additionalProperties, enum,
    minimum/maximum, minLength/maxLength, pattern, items (arrays).
    No remote references; no format validation claims.
    """
    if not isinstance(args, dict): args = kwargs
    schema=args.get("schema"); data=args.get("data")
    if not isinstance(schema,dict): raise ValueError("schema must be dict")
    errors: list[dict[str, Any]] = []

    def type_ok(value: Any, expected: str) -> bool:
        if expected == "object": return isinstance(value, dict)
        if expected == "array": return isinstance(value, list)
        if expected == "string": return isinstance(value, str)
        if expected == "number": return isinstance(value, (int, float)) and not isinstance(value, bool)
        if expected == "integer": return isinstance(value, int) and not isinstance(value, bool)
        if expected == "boolean": return isinstance(value, bool)
        if expected == "null": return value is None
        return True

    def check(value: Any, sch: dict, path: str) -> None:
        if len(errors) > 100:
            errors.append({"path": path, "error": "result-truncated"})
            return
        expected = sch.get("type")
        if isinstance(expected, str) and not type_ok(value, expected):
            errors.append({"path": path or "$", "error": f"expected type {expected}, got {type(value).__name__}"})
            return
        if isinstance(value, dict):
            for key in sch.get("required", []):
                if key not in value:
                    errors.append({"path": f"{path}.{key}".lstrip("."), "error": "missing required property"})
            props = sch.get("properties", {})
            additional = sch.get("additionalProperties", True)
            for key, sub in props.items():
                if key in value:
                    check(value[key], sub, f"{path}.{key}".lstrip("."))
            if additional is False:
                for key in value:
                    if key not in props:
                        errors.append({"path": f"{path}.{key}".lstrip("."), "error": "additional property not allowed"})
        elif isinstance(value, list):
            items = sch.get("items")
            if isinstance(items, dict):
                for index, item in enumerate(value[:1000]):
                    check(item, items, f"{path}[{index}]".lstrip("."))
        if isinstance(value, str):
            if "minLength" in sch and len(value) < sch["minLength"]:
                errors.append({"path": path or "$", "error": f"minLength {sch['minLength']}"})
            if "maxLength" in sch and len(value) > sch["maxLength"]:
                errors.append({"path": path or "$", "error": f"maxLength {sch['maxLength']}"})
            if "pattern" in sch and not re.search(sch["pattern"], value):
                errors.append({"path": path or "$", "error": f"pattern mismatch: {sch['pattern']}"})
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in sch and value < sch["minimum"]:
                errors.append({"path": path or "$", "error": f"below minimum {sch['minimum']}"})
            if "maximum" in sch and value > sch["maximum"]:
                errors.append({"path": path or "$", "error": f"above maximum {sch['maximum']}"})
        if "enum" in sch and value not in sch["enum"]:
            errors.append({"path": path or "$", "error": "value not in enum"})

    check(data, schema, "")
    return _ok("data_validator", valid=not errors, errors=errors[:100], error_count=len(errors[:100]))

# AI/reasoning
def build_platform_llm_inference_handler(provider, audit_trail):
    """Return a context-aware handler that binds task identity and audit."""
    from core.platform.tool import AuthorizedPlatformInferenceTool
    return AuthorizedPlatformInferenceTool(provider, audit_trail)


def h_llm_inference(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    prompt=_text(args.get("prompt"),"prompt")
    # No environment-configured provider is accepted here. Production catalog
    # wiring must replace this handler with build_platform_llm_inference_handler()
    # using the authenticated CorePlatformConnection provider.
    return {"tool_id":"llm_inference","status":"unavailable","prompt_chars":len(prompt),"output":"","mode":"platform-provider-not-attached","reason":"authenticated Platform provider required"}

def h_model_registry(args=None, **kwargs):
    """Report the locally observable model surface, not a live catalog.

    The connected Platform model catalog is the authoritative source and
    remains an external provider; this handler exposes the runtime's actual
    inference configuration (provider kind, capability binding) and honestly
    reports the live list as unavailable when no Platform connection exists.
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"list","status"}: raise PermissionError("model registry is read-only")
    provider=getattr(args.get("provider"), "__class__", None)
    provider_kind=None
    if provider is not None:
        provider_kind=f"{provider.__module__}.{provider.__qualname__}"
    import os
    env_hint=bool(os.environ.get("AXYRON_PLATFORM_URL"))
    return _ok("model_registry",action=action,local_provider_kind=provider_kind,
               platform_env_configured=env_hint,models=[],
               live_catalog="requires-authenticated-platform-connection")

def h_model_evaluator(args=None, **kwargs):
    """Evaluate a model's outputs against a caller-supplied labeled dataset.

    Supports deterministic metrics only: exact-match accuracy, precision/
    recall/F1 for binary labels, and refusal rate. The evaluation runs on
    caller-provided predictions; it does not call the model itself.
    """
    if not isinstance(args, dict): args = kwargs
    model=_text(args.get("model"),"model")
    cases=args.get("cases",[])
    if not isinstance(cases,list) or len(cases)>1000:
        raise ValueError("cases must be a list with at most 1000 items")
    if not cases:
        return _unavailable("model_evaluator","labeled-cases-required",model=model,cases=[])
    total=0; exact=0; tp=fp=tn=fn=0; refusals=0
    labels_seen=set()
    for case in cases[:1000]:
        if not isinstance(case,dict):
            raise ValueError("each case must be an object")
        expected=case.get("expected"); produced=case.get("produced")
        if expected is None or produced is None:
            raise ValueError("each case needs expected and produced")
        total+=1
        exp=str(expected).strip().lower(); got=str(produced).strip().lower()
        if got in {"refused","refusal","declined"}: refusals+=1
        if exp==got:
            exact+=1
        if exp in {"true","false"} and got in {"true","false"}:
            labels_seen.update({exp,got})
            e=exp=="true"; g=got=="true"
            if e and g: tp+=1
            elif e and not g: fn+=1
            elif not e and g: fp+=1
            else: tn+=1
    metrics={"count":total,"exact_match":round(exact/total,4) if total else 0.0,
             "refusal_rate":round(refusals/total,4) if total else 0.0}
    if labels_seen:
        precision=tp/(tp+fp) if (tp+fp) else 0.0
        recall=tp/(tp+fn) if (tp+fn) else 0.0
        f1=2*precision*recall/(precision+recall) if (precision+recall) else 0.0
        metrics.update({"binary_labels":sorted(labels_seen),"tp":tp,"fp":fp,"tn":tn,"fn":fn,
                        "precision":round(precision,4),"recall":round(recall,4),"f1":round(f1,4)})
    return _ok("model_evaluator",model=model,metrics=metrics,
               mode="caller-provided-predictions-only",
               live_engine="external-provider-not-attached")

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
    # The default catalog has no trusted memory-store injection. Caller-supplied
    # db_path/principal_id must never select another user's memory records: the
    # default handler reports them as rejected in an explicit unavailable
    # envelope instead of executing or silently ignoring them.
    if isinstance(args, dict) and ("db_path" in args or "principal_id" in args):
        return _unavailable(
            "memory_manager",
            "caller-controlled-path-or-principal-rejected-workspace-isolation",
            rejected_keys=sorted({"db_path", "principal_id"} & set(args)),
        )
    return _unavailable(
        "memory_manager",
        "authorized-principal-scoped-memory-adapter-not-attached",
    )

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
        return _unavailable("task_scheduler","persistent-scheduler-dispatch-requires-kernel-runtime",action=action)
    goal=_text(args.get("goal",args.get("task","scheduled-task")),"goal")
    plan=h_planner_engine({"goal":goal,"task_id":args.get("task_id","catalog-task"),"principal_id":args.get("principal_id","catalog-principal"),"steps":args.get("steps")})
    return _planned("task_scheduler",action=action,mode="deterministic-plan",plan=plan,reason="plan-created-no-scheduled-job-or-worker-dispatch")

# security ops/control
def h_policy_engine(args=None, **kwargs):
    """Offline policy preview through the real risk classifier.

    Explains what the local policy WOULD require for an action/resource
    (risk level, approval requirement, deny-by-default posture). This is a
    consultative check only: the authoritative decision is the Security
    Kernel at execution time, and this handler can never grant anything.
    """
    if not isinstance(args, dict): args = kwargs
    action_name=_text(args.get("action_name"),"action_name")
    resource=_text(args.get("resource"),"resource")
    principal_id=_text(args.get("principal_id"),"principal_id")
    from core.policy_engine.risk import RiskClassifier
    classifier=RiskClassifier()
    assessment=classifier.classify(action_name, resource)
    return _ok("policy_engine",action="preview",principal_id=principal_id,
               action_name=action_name,resource=resource,
               risk_level=assessment.level.value,
               approval_required=assessment.approval_required,
               reasons=list(assessment.reasons),
               authoritative_engine="SecurityKernelAuthorizer",
               preview_only=True)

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
    """Read-only pending-approval visibility over an injected approval gate.

    Decisions and consumption remain exclusive to the Security Kernel path;
    this handler only lists what a human still needs to review.
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"list"}: raise PermissionError("approval store is read-only here")
    gate=args.get("approval_gate")
    if gate is None or not callable(getattr(gate,"recover",None)):
        return _unavailable("approval_manager","approval-gate-not-attached",action=action)
    pending=gate.recover()
    items=[{"approval_id":p.approval_id,"task_id":p.task_id,"action":p.action,
            "resource":p.resource,"risk_level":p.risk_level,
            "expires_at":p.expires_at.isoformat()} for p in pending[:50]]
    return _ok("approval_manager",action=action,pending=items,count=len(items))

def h_sandbox_executor(args=None, **kwargs):
    if not isinstance(args, dict): args = kwargs
    cmd=_text(args.get("command"),"command"); return _unavailable("sandbox_executor","production-sandbox-runtime-not-enforced",command=cmd)

def h_incident_manager(args=None, **kwargs):
    """Read-only SOC incident/case visibility over an explicitly provided store.

    The case store must be injected by the composition; this handler exposes
    principal-scoped listing/summary only. Creation and mutation stay behind
    the authorized persistence path (AssessmentPersistenceAdapter / triage).
    """
    if not isinstance(args, dict): args = kwargs
    action=_text(args.get("action"),"action")
    if action not in {"list","summary"}: raise PermissionError("incident store is read-only here")
    store=args.get("case_store")
    principal_id=args.get("principal_id")
    if not isinstance(principal_id,str) or not principal_id.strip():
        return _unavailable("incident_manager","principal-scoped-store-required",action=action)
    if store is None or not callable(getattr(store,"list_cases",None)):
        return _unavailable("incident_manager","soc-case-store-not-attached",action=action,principal_id=principal_id)
    cases=store.list_cases(principal_id=principal_id, limit=100)
    summaries=[{"case_id":c.case_id,"status":str(c.status),"title":c.title[:120],
                "created_at":c.created_at.isoformat()} for c in cases[:50]]
    return _ok("incident_manager",action=action,principal_id=principal_id,
               cases=summaries,count=len(summaries))


def build_tool_specs(*, evidence_handler=None, memory_handler=None) -> list[ToolSpec]:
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
S("cloud_manager","Cloud Manager","Read-only Railway inventory/status. Set task target to railway:project:<project_id> and pass the same project_id.",{"type":"object","required":["provider","action","project_id"],"properties":{"provider":{"type":"string"},"action":{"type":"string","enum":["list","describe","status"]},"project_id":{"type":"string","minLength":1,"maxLength":128},"environment_id":{"type":"string"},"service_id":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":25}},"additionalProperties":False},anyobj,("infra.cloud",),handler=h_cloud_manager),
S("deployment_manager","Deployment Manager","Deployments",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("infra.deploy",),handler=h_deployment_manager),
S("ci_cd_manager","CI/CD Manager","CI/CD",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("infra.cicd",),handler=h_ci_cd_manager),
S("monitoring_client","Monitoring Client","Monitoring",{"type":"object","properties":{"query":{"type":"string"}},"additionalProperties":False},anyobj,("infra.monitor",),handler=h_monitoring_client),
S("log_collector","Log Collector","Collect logs",{"type":"object","required":["source"],"properties":{"source":{"type":"string"}},"additionalProperties":False},anyobj,("infra.logs",),handler=h_log_collector),
S("sql_executor","SQL Executor","Execute SQL",{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"db_path":{"type":"string"}},"additionalProperties":False},anyobj,("data.sql",),handler=h_sql_executor),
S("database_manager","Database Manager","DB admin",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("data.db",),handler=h_database_manager),
S("vector_search","Vector Search","Vector search",{"type":"object","required":["query"],"properties":{"query":{"type":"string"}},"additionalProperties":True},anyobj,("data.vector",),handler=h_vector_search),
S("embedding_generator","Embedding Generator","Embeddings",{"type":"object","required":["text"],"properties":{"text":{"type":"string"}},"additionalProperties":False},anyobj,("data.embed",),handler=h_embedding_generator),
S("document_parser","Document Parser","Parse docs",{"type":"object","required":["content"],"properties":{"content":{"type":"string"}},"additionalProperties":False},anyobj,("data.doc",),handler=h_document_parser),
S("data_transformer","Data Transformer","Transform data",{"type":"object","required":["data","operation"],"properties":{"data":{},"operation":{"type":"string"}},"additionalProperties":False},anyobj,("data.transform",),handler=h_data_transformer),
S("knowledge_graph","Knowledge Graph","KG ops",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("data.kg",),handler=h_knowledge_graph),
S("data_validator","Data Validator","Validate data",{"type":"object","required":["schema","data"],"properties":{"schema":{"type":"object"},"data":{}},"additionalProperties":False},anyobj,("data.validate",),handler=h_data_validator),
S("training_config_validator","Training Config Validator","Validate training configuration without executing it",{"type":"object","required":["config"],"properties":{"config":{"type":"object"}},"additionalProperties":False},anyobj,("ai.training.config",),handler=h_training_config_validator),
S("analytics_engine","Analytics Engine","Deterministic numeric analytics",{"type":"object","required":["operation","values"],"properties":{"operation":{"type":"string"},"values":{"type":"array"},"x":{"type":"array"},"horizon":{"type":"integer"},"threshold":{"type":"number"},"scenarios":{"type":"array"}}, "additionalProperties":False},anyobj,("data.analytics",),handler=h_analytics_engine),
S("llm_inference","LLM Inference","Authenticated Platform inference",{"type":"object","required":["prompt"],"properties":{"prompt":{"type":"string","minLength":1},"max_output_tokens":{"type":"integer","minimum":1,"maximum":32768}},"additionalProperties":False},anyobj,("ai.infer",),handler=h_llm_inference),
S("model_registry","Model Registry","Models",{"type":"object","required":["action"],"properties":{"action":{"type":"string"}},"additionalProperties":True},anyobj,("ai.model",),handler=h_model_registry),
S("model_evaluator","Model Evaluator","Evaluate model",{"type":"object","required":["model"],"properties":{"model":{"type":"string"}},"additionalProperties":True},anyobj,("ai.eval",),handler=h_model_evaluator),
S("reasoning_engine","Reasoning Engine","Reason",{"type":"object","required":["problem"],"properties":{"problem":{"type":"string"}},"additionalProperties":False},anyobj,("ai.reason",),handler=h_reasoning_engine),
S("planner_engine","Planner Engine","Plan",{"type":"object","required":["goal"],"properties":{"goal":{"type":"string"}},"additionalProperties":False},anyobj,("ai.plan",),handler=h_planner_engine),
S("memory_manager","Memory Manager","Principal-scoped operational memory",{"type":"object","required":["action"],"properties":{"action":{"type":"string","enum":["stats","verify","search"]},"query":{"type":"string","maxLength":512},"case_id":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"},"limit":{"type":"integer","minimum":1,"maximum":20}},"additionalProperties":False},anyobj,("ai.memory",),handler=memory_handler or h_memory_manager),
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
