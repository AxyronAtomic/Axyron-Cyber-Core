"""Accessible Tkinter control surface for Axyron-Core."""
from __future__ import annotations
import asyncio
import threading
import json
import tkinter as tk
from tkinter import ttk, simpledialog
from typing import Callable
from core.contracts import AgentManifest, TaskRequest
from core.platform.connection import CorePlatformConnection
from core.service.local_client import LocalAuthorizationClient
from .controller import AuthorizationForm, AuthorizationViewModel
from .data import EmptyGuiDataProvider, GuiDataProvider

class AxyronCoreApp:
    """Authorization client plus principal-scoped read-only operational views."""
    def __init__(self, root: tk.Tk, *, token_provider: Callable[[], str],
                 requested_by: str, agent_manifest: AgentManifest,
                 client: LocalAuthorizationClient | None = None,
                 data_provider: GuiDataProvider | None = None,
                 approval_decider: Callable[[str, bool, str], object] | None = None,
                 platform_connection: CorePlatformConnection | None = None) -> None:
        self.root=root; self.root.title("Axyron-Core Control"); self.root.minsize(760,520)
        self._agent_manifest=agent_manifest
        self._platform_connection=platform_connection
        self._platform_provider=None
        self._platform_runtime=None
        self._platform_lifecycle_lock=threading.RLock()
        self._pending_inference=None
        self._pending_inference_records={}
        self._license_sync_after_id=None
        self._session_watch_after_id=None
        self._closing=False
        self._token_provider=token_provider
        self._requested_by=requested_by
        self._view_model=AuthorizationViewModel(
            client=client or LocalAuthorizationClient(),
            bearer_token_provider=token_provider,
            data_provider=data_provider or EmptyGuiDataProvider(),
            approval_decider=approval_decider,
        )
        frame=ttk.Frame(root,padding=12); frame.grid(sticky="nsew")
        root.columnconfigure(0,weight=1); root.rowconfigure(0,weight=1)
        frame.columnconfigure(0,weight=1); frame.rowconfigure(1,weight=1)
        ttk.Label(frame,text="Axyron-Core local control",
                  font=("TkDefaultFont",14,"bold")).grid(row=0,column=0,sticky="w",pady=(0,10))
        self.notebook=ttk.Notebook(frame); self.notebook.grid(row=1,column=0,sticky="nsew")
        self._control(); self._tasks(); self._approvals(); self._evidence(); self._settings(); self._platform(); self._inference()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._schedule_license_sync()
        self._schedule_session_watch()

    def _control(self):
        tab=ttk.Frame(self.notebook,padding=16); self.notebook.add(tab,text="Control"); tab.columnconfigure(1,weight=1)
        ttk.Label(tab,text="Task type").grid(row=0,column=0,sticky="w"); self.task_type=ttk.Entry(tab); self.task_type.grid(row=0,column=1,sticky="ew")
        ttk.Label(tab,text="Target").grid(row=1,column=0,sticky="w"); self.target=ttk.Entry(tab); self.target.grid(row=1,column=1,sticky="ew")
        ttk.Label(tab,text="Requested by").grid(row=2,column=0,sticky="w"); self.requested_by=ttk.Entry(tab); self.requested_by.insert(0,self._requested_by); self.requested_by.configure(state="readonly"); self.requested_by.grid(row=2,column=1,sticky="ew")
        ttk.Button(tab,text="Refresh service status",command=self._refresh_status).grid(row=3,column=0,columnspan=2,sticky="ew",pady=(14,4))
        ttk.Button(tab,text="Authorize",command=self._authorize).grid(row=4,column=0,columnspan=2,sticky="ew")
        self.status=ttk.Label(tab,text="Service status: unknown"); self.status.grid(row=5,column=0,columnspan=2,sticky="w",pady=8)
        self._refresh_status()

    def _requested_by(self): return ""

    def _tree(self,tab,columns,headings):
        tree=ttk.Treeview(tab,columns=columns,show="headings")
        for c,h,w in headings: tree.heading(c,text=h); tree.column(c,width=w,anchor="w")
        tree.grid(row=1,column=0,columnspan=2,sticky="nsew"); return tree

    def _tasks(self):
        tab=ttk.Frame(self.notebook,padding=10); self.notebook.add(tab,text="Tasks"); tab.columnconfigure(0,weight=1); tab.rowconfigure(1,weight=1)
        ttk.Button(tab,text="Refresh tasks",command=self._refresh_tasks).grid(row=0,column=0,sticky="w")
        self.tasks_tree=self._tree(tab,("id","type","target","status","principal","updated"),
          (("id","Task ID",150),("type","Type",120),("target","Target",160),("status","Status",100),("principal","Requested by",130),("updated","Updated",180)))
        self._refresh_tasks()

    def _approvals(self):
        tab=ttk.Frame(self.notebook,padding=10); self.notebook.add(tab,text="Approvals"); tab.columnconfigure(0,weight=1); tab.rowconfigure(1,weight=1)
        ttk.Label(tab,text="Read-only pending approvals; decisions remain behind the authorized service boundary.").grid(row=0,column=0,sticky="w")
        ttk.Button(tab,text="Refresh",command=self._refresh_approvals).grid(row=0,column=1,sticky="e")
        ttk.Button(tab,text="Approve",command=lambda: self._decide_selected_approval(True)).grid(row=0,column=2,sticky="e")
        ttk.Button(tab,text="Reject",command=lambda: self._decide_selected_approval(False)).grid(row=0,column=3,sticky="e")
        self.approvals_tree=self._tree(tab,("id","task","action","resource","risk","expires"),
          (("id","Approval ID",150),("task","Task ID",150),("action","Action",120),("resource","Resource",160),("risk","Risk",90),("expires","Expires",180)))
        self._refresh_approvals()

    def _evidence(self):
        tab=ttk.Frame(self.notebook,padding=10); self.notebook.add(tab,text="Evidence"); tab.columnconfigure(1,weight=1); tab.rowconfigure(2,weight=1)
        ttk.Label(tab,text="Task ID").grid(row=0,column=0,sticky="w"); self.evidence_task_id=ttk.Entry(tab); self.evidence_task_id.grid(row=0,column=1,sticky="ew")
        ttk.Button(tab,text="Load evidence",command=self._refresh_evidence).grid(row=0,column=2)
        ttk.Label(tab,text="Digest and classification are displayed; evidence is not editable here.").grid(row=1,column=0,columnspan=3,sticky="w",pady=8)
        self.evidence_tree=self._tree(tab,("id","kind","classification","digest","created"),
          (("id","Evidence ID",150),("kind","Kind",140),("classification","Classification",120),("digest","SHA-256 digest",300),("created","Created",180)))

    def _settings(self):
        tab=ttk.Frame(self.notebook,padding=16); self.notebook.add(tab,text="Settings"); tab.columnconfigure(1,weight=1)
        self.settings_labels={}
        for row,key,title in ((0,"service_host","Service host"),(1,"service_port","Service port"),(2,"request_timeout_seconds","Request timeout")):
            ttk.Label(tab,text=title).grid(row=row,column=0,sticky="w"); v=ttk.Label(tab,text="unknown"); v.grid(row=row,column=1,sticky="w"); self.settings_labels[key]=v
        ttk.Button(tab,text="Refresh settings",command=self._refresh_settings).grid(row=3,column=0,columnspan=2,sticky="ew",pady=14)
        self._refresh_settings()

    def _platform(self):
        tab=ttk.Frame(self.notebook,padding=16); self.notebook.add(tab,text="AXYRON ATOMIC")
        tab.columnconfigure(1,weight=1)
        ttk.Label(tab,text="Cuenta y modelos de AXYRON ATOMIC",font=("TkDefaultFont",12,"bold")).grid(row=0,column=0,columnspan=2,sticky="w",pady=(0,10))
        self.platform_status=ttk.Label(tab,text="Desconectado"); self.platform_status.grid(row=1,column=0,columnspan=2,sticky="w",pady=(0,10))
        self.platform_account=ttk.Label(tab,text="Cuenta: —"); self.platform_account.grid(row=2,column=0,columnspan=2,sticky="w")
        ttk.Label(tab,text="Modelo NanoGPT").grid(row=3,column=0,sticky="w",pady=(12,4))
        self.platform_model=ttk.Combobox(tab,state="readonly"); self.platform_model.grid(row=3,column=1,sticky="ew",pady=(12,4))
        self.platform_model.bind("<<ComboboxSelected>>",self._select_platform_model)
        actions=ttk.Frame(tab); actions.grid(row=4,column=0,columnspan=2,sticky="ew",pady=12)
        self.platform_connect_button=ttk.Button(actions,text="Conectar cuenta",command=self._connect_platform); self.platform_connect_button.pack(side="left")
        self.platform_disconnect_button=ttk.Button(actions,text="Cerrar sesión y revocar",command=self._logout_platform); self.platform_disconnect_button.pack(side="left",padx=(8,0))
        self.platform_sync_button=ttk.Button(actions,text="Sincronizar licencia",command=self._sync_platform_license); self.platform_sync_button.pack(side="left",padx=(8,0))
        self.platform_detail=ttk.Label(tab,text="La inferencia requiere una licencia local válida y un modelo del catálogo."); self.platform_detail.grid(row=5,column=0,columnspan=2,sticky="w")
        if self._platform_connection is None:
            self.platform_connect_button.configure(state="disabled"); self.platform_disconnect_button.configure(state="disabled"); self.platform_sync_button.configure(state="disabled")
            self.platform_status.configure(text="Conexión de plataforma no configurada por el host local")
        else:
            self.platform_disconnect_button.configure(state="disabled")

    def _inference(self):
        tab=ttk.Frame(self.notebook,padding=16); self.notebook.add(tab,text="NanoGPT")
        tab.columnconfigure(0,weight=1); tab.rowconfigure(2,weight=1); tab.rowconfigure(4,weight=1)
        ttk.Label(tab,text="Consulta al modelo seleccionado",font=("TkDefaultFont",12,"bold")).grid(row=0,column=0,sticky="w")
        ttk.Label(tab,text="La solicitud pasa por la identidad local, la licencia y el Security Kernel.").grid(row=1,column=0,sticky="w",pady=(4,8))
        self.inference_prompt=tk.Text(tab,height=6,wrap="word"); self.inference_prompt.grid(row=2,column=0,sticky="nsew")
        actions=ttk.Frame(tab); actions.grid(row=3,column=0,sticky="ew",pady=8)
        self.inference_button=ttk.Button(actions,text="Ejecutar solicitud autorizada",command=self._submit_inference,state="disabled")
        self.inference_button.pack(side="left")
        self.resume_inference_button=ttk.Button(actions,text="Reanudar trabajo pendiente",command=self._resume_inference,state="disabled")
        self.resume_inference_button.pack(side="left",padx=(8,0))
        self.pending_inference_choice=ttk.Combobox(actions,state="readonly",width=24,values=())
        self.pending_inference_choice.pack(side="left",padx=(8,0))
        self.pending_inference_choice.bind("<<ComboboxSelected>>",self._select_pending_inference)
        self.inference_status=ttk.Label(actions,text="Conecta la cuenta y selecciona un modelo.")
        self.inference_status.pack(side="left",padx=10)
        self.inference_output=tk.Text(tab,height=10,wrap="word",state="disabled")
        self.inference_output.grid(row=4,column=0,sticky="nsew")

    def _ui_after(self, delay_ms: int, callback: Callable[[], object]):
        """Schedule a Tk callback without touching a destroyed application."""
        if self._closing:
            return None
        def guarded():
            if self._closing:
                return
            callback()
        try:
            return self.root.after(delay_ms, guarded)
        except tk.TclError:
            return None

    def _set_inference_output(self, value):
        self.inference_output.configure(state="normal")
        self.inference_output.delete("1.0","end")
        self.inference_output.insert("1.0",value)
        self.inference_output.configure(state="disabled")

    def _submit_inference(self):
        prompt=self.inference_prompt.get("1.0","end").strip()
        if not prompt:
            self.inference_status.configure(text="Escribe una consulta antes de ejecutar.")
            return
        if self._platform_connection is None or self._platform_provider is None:
            self.inference_status.configure(text="Conecta la cuenta y selecciona un modelo.")
            return
        self.inference_button.configure(state="disabled")
        self.resume_inference_button.configure(state="disabled")
        self.inference_status.configure(text="Validando identidad, licencia y permisos…")
        connection=self._platform_connection
        provider=self._platform_provider
        def worker():
            try:
                with self._platform_lifecycle_lock:
                    if self._closing or connection is not self._platform_connection or provider is not self._platform_provider:
                        return
                    asyncio.run(connection.renew_if_due())
                    runtime=self._desktop_runtime()
                    runtime_store=self._platform_runtime
                    if runtime_store is None:
                        raise RuntimeError("el runtime de plataforma no está disponible")
                    with runtime_store.operation_lock:
                        if self._closing or connection is not self._platform_connection or provider is not self._platform_provider:
                            return
                        context=self._authenticated_local_context(runtime)
                        task=TaskRequest(
                            task_type="platform.inference.generate",
                            target="NanoGPT inference",
                            requested_by=self._requested_by,
                            parameters={"prompt":prompt,"max_output_tokens":2048},
                        )
                        result=asyncio.run(runtime.submit_catalog_task(
                            principal_id=self._requested_by,auth_context=context,task=task,
                        ))
                        output=result.get("output") if isinstance(result,dict) else None
                        pending=None
                        if result.get("status")=="pending" and isinstance(output,dict):
                            required=("task_id","job_id","conversation_id","request_id")
                            if all(isinstance(output.get(k),str) and output[k] for k in required):
                                pending={k:output[k] for k in required}
                                runtime_store.pending_inferences.save(self._requested_by,pending)
                rendered=json.dumps(result,ensure_ascii=False,indent=2,default=str)
                status=f"Solicitud {result.get('status','desconocido')}"
                self._ui_after(0,lambda st=status,out=rendered,p=pending:self._inference_finished(st,out,p))
            except Exception as exc:
                message=str(exc)
                auth_expired=(getattr(exc,"status_code",None)==401 or
                              (not connection.token_provider.active))
                if auth_expired:
                    self._ui_after(0,self._platform_auth_expired)
                self._ui_after(0,lambda m=message:self._inference_finished("Sesión caducada" if auth_expired else "Solicitud rechazada o no disponible",m,None))
        threading.Thread(target=worker,name="axyron-core-inference",daemon=True).start()

    def _desktop_runtime(self):
        with self._platform_lifecycle_lock:
            if self._platform_runtime is None:
                from core.platform.desktop_runtime import build_desktop_security_runtime
                self._platform_runtime=build_desktop_security_runtime(
                    self._platform_connection,self._platform_provider,owner_id=self._requested_by,
                )
                runtime_store=self._platform_runtime
                with runtime_store.operation_lock:
                    records=runtime_store.pending_inferences.list(self._requested_by)
                    completed=runtime_store.completed_inferences.list(self._requested_by)
                    intents=runtime_store.submission_intents.list(self._requested_by)
                self._ui_after(0,lambda items=records:self._set_pending_inference_records(items))
                if completed:
                    latest=completed[-1]
                    self._ui_after(0,lambda item=latest:(
                        self._set_inference_output(item["content"]),
                        self.inference_status.configure(text="Último resultado confirmado recuperado del almacenamiento cifrado.")
                    ))
                if intents:
                    self._ui_after(0,lambda count=len(intents):self.inference_status.configure(
                        text=f"{count} envío(s) por reconciliar; no se reenviarán automáticamente."
                    ))
                if intents and callable(getattr(self._platform_provider,"lookup_submission",None)):
                    self._submission_recovery_started=True
                    threading.Thread(
                        target=self._recover_submission_intents,args=(tuple(intents),),
                        name="axyron-core-submission-recovery",daemon=True,
                    ).start()
            return self._platform_runtime.runtime

    def _recover_submission_intents(self, intents):
        """Reconcile encrypted pre-send intents; never blindly re-submit a missing job."""
        provider=self._platform_provider
        runtime_store=self._platform_runtime
        recovered=False
        for intent in intents:
            with self._platform_lifecycle_lock:
                if self._closing or runtime_store is not self._platform_runtime or provider is not self._platform_provider:
                    return
                try:
                    with runtime_store.operation_lock:
                        result=asyncio.run(provider.lookup_submission(intent["request_id"]))
                        status=result.get("status")
                        if status == "succeeded":
                            content=result.get("content")
                            if not isinstance(content,str) or not content.strip():
                                raise RuntimeError("completed submission has no recoverable content")
                            runtime_store.completed_inferences.save(self._requested_by,{
                                "task_id":intent["task_id"],
                                "request_id":intent["request_id"],
                                "conversation_id":result["conversationId"],
                                "content":content,
                                **({"job_id":result["jobId"]} if isinstance(result.get("jobId"),str) else {}),
                                **({"message_id":result["messageId"]} if isinstance(result.get("messageId"),str) else {}),
                            })
                            runtime_store.pending_inferences.remove(self._requested_by,intent["task_id"])
                            runtime_store.submission_intents.remove(self._requested_by,intent["request_id"])
                            self._ui_after(0,lambda text=content:self._set_inference_output(text))
                            recovered=True
                        elif status in {"failed","canceled"}:
                            runtime_store.pending_inferences.remove(self._requested_by,intent["task_id"])
                            runtime_store.submission_intents.remove(self._requested_by,intent["request_id"])
                            self._ui_after(0,lambda st=status:self.inference_status.configure(
                                text=f"Envío recuperado en estado terminal: {st}."
                            ))
                            recovered=True
                        elif isinstance(result.get("jobId"),str) and result["jobId"]:
                            record={
                                "task_id":intent["task_id"],
                                "job_id":result["jobId"],
                                "conversation_id":result["conversationId"],
                                "request_id":intent["request_id"],
                            }
                            runtime_store.pending_inferences.save(self._requested_by,record)
                            completed=runtime_store.completed_inferences.list(self._requested_by)
                            if any(item["task_id"] == intent["task_id"] for item in completed):
                                runtime_store.pending_inferences.remove(self._requested_by,intent["task_id"])
                            runtime_store.submission_intents.remove(self._requested_by,intent["request_id"])
                            recovered=True
                        else:
                            runtime_store.submission_intents.save(self._requested_by,{
                                **intent,"stage":"conversation_created",
                                "conversation_id":result["conversationId"],
                            })
                except Exception:
                    # 404 means the backend has no accepted job yet; any other failure
                    # is also non-destructive. Keep the encrypted intent for later review.
                    continue
        if recovered:
            with self._platform_lifecycle_lock:
                if self._closing or runtime_store is not self._platform_runtime:
                    return
                try:
                    with runtime_store.operation_lock:
                        records=runtime_store.pending_inferences.list(self._requested_by)
                    self._ui_after(0,lambda items=records:self._set_pending_inference_records(items))
                except Exception:
                    pass

    def _set_pending_inference_records(self, records):
        self._pending_inference_records={item["task_id"]:item for item in records}
        task_ids=list(self._pending_inference_records)
        self.pending_inference_choice.configure(values=task_ids)
        selected=self.pending_inference_choice.get()
        if selected not in self._pending_inference_records:
            selected=task_ids[0] if task_ids else ""
            self.pending_inference_choice.set(selected)
        self._pending_inference=self._pending_inference_records.get(selected)
        self.resume_inference_button.configure(
            state="normal" if self._pending_inference is not None and self._platform_provider is not None else "disabled"
        )
        if task_ids:
            self.inference_status.configure(text=f"{len(task_ids)} trabajo(s) pendiente(s) recuperado(s) de forma cifrada.")
        elif self._platform_provider is not None:
            self.inference_status.configure(text="No hay trabajos pendientes guardados.")

    def _select_pending_inference(self, _event=None):
        task_id=self.pending_inference_choice.get()
        self._pending_inference=self._pending_inference_records.get(task_id)
        self.resume_inference_button.configure(
            state="normal" if self._pending_inference is not None and self._platform_provider is not None else "disabled"
        )

    def _authenticated_local_context(self,runtime):
        context=runtime.authenticate(self._token_provider())
        if context is None or context.principal.principal_id != self._requested_by:
            raise PermissionError("la credencial local no pertenece al principal solicitado")
        return context

    def _resume_inference(self):
        pending=self._pending_inference
        if not pending:
            self.inference_status.configure(text="No hay ningún trabajo pendiente para reanudar.")
            return
        if self._platform_connection is None or self._platform_provider is None:
            self.inference_status.configure(text="Reconecta la cuenta y selecciona un modelo.")
            return
        self.inference_button.configure(state="disabled")
        self.resume_inference_button.configure(state="disabled")
        self.inference_status.configure(text="Consultando el trabajo existente; no se enviará otra inferencia…")
        connection=self._platform_connection
        provider=self._platform_provider
        def worker():
            try:
                with self._platform_lifecycle_lock:
                    if self._closing or connection is not self._platform_connection or provider is not self._platform_provider:
                        return
                    asyncio.run(connection.renew_if_due())
                    runtime=self._desktop_runtime()
                    runtime_store=self._platform_runtime
                    if runtime_store is None:
                        raise RuntimeError("el runtime de plataforma no está disponible")
                    with runtime_store.operation_lock:
                        if self._closing or connection is not self._platform_connection or provider is not self._platform_provider:
                            return
                        context=self._authenticated_local_context(runtime)
                        task=TaskRequest(
                            task_type="platform.inference.resume",
                            target="Resume existing NanoGPT job",
                            requested_by=self._requested_by,
                            parameters=dict(pending),
                        )
                        result=asyncio.run(runtime.submit_catalog_task(
                            principal_id=self._requested_by,auth_context=context,task=task,
                        ))
                        output=result.get("output") if isinstance(result,dict) else None
                next_pending=None
                if result.get("status")=="pending" and isinstance(output,dict):
                    required=("task_id","job_id","conversation_id","request_id")
                    if all(isinstance(output.get(k),str) and output[k] for k in required):
                        next_pending={k:output[k] for k in required}
                        with runtime_store.operation_lock:
                            runtime_store.pending_inferences.save(self._requested_by,next_pending)
                elif result.get("status")=="succeeded":
                    with runtime_store.operation_lock:
                        runtime_store.pending_inferences.remove(self._requested_by,pending["task_id"])
                rendered=json.dumps(result,ensure_ascii=False,indent=2,default=str)
                status=f"Reanudación {result.get('status','desconocido')}"
                self._ui_after(0,lambda st=status,out=rendered,p=next_pending:self._inference_finished(st,out,p))
            except Exception as exc:
                message=str(exc)
                auth_expired=(getattr(exc,"status_code",None)==401 or
                              (not connection.token_provider.active))
                if auth_expired:
                    self._ui_after(0,self._platform_auth_expired)
                self._ui_after(0,lambda m=message:self._inference_finished("Sesión caducada" if auth_expired else "No se pudo reanudar el trabajo",m,pending))
        threading.Thread(target=worker,name="axyron-core-resume",daemon=True).start()

    def _inference_finished(self,status,output,pending=None):
        self.inference_status.configure(text=status)
        self._set_inference_output(output)
        self._pending_inference=pending
        runtime_store=self._platform_runtime
        if runtime_store is not None:
            try:
                with runtime_store.operation_lock:
                    records=runtime_store.pending_inferences.list(self._requested_by)
                self._set_pending_inference_records(records)
            except Exception as exc:
                self.inference_status.configure(text=f"No se pudo recuperar el índice cifrado: {exc}")
        self.inference_button.configure(state="normal" if self._platform_provider is not None else "disabled")

    def _run_platform_async(self, operation, success):
        connection=self._platform_connection
        if connection is None: return
        self.platform_connect_button.configure(state="disabled"); self.platform_status.configure(text="Conectando con AXYRON ATOMIC…")
        def worker():
            try:
                with self._platform_lifecycle_lock:
                    if self._closing or connection is not self._platform_connection:
                        return
                result=asyncio.run(operation())
                self._ui_after(0,lambda value=result,conn=connection: (
                    success(value) if not self._closing and conn is self._platform_connection else None
                ))
            except Exception as exc:
                message=str(exc)
                self._ui_after(0,lambda m=message,conn=connection: (
                    self._platform_failed(m) if not self._closing and conn is self._platform_connection else None
                ))
        threading.Thread(target=worker,name="axyron-platform-connection",daemon=True).start()

    def _platform_failed(self, message):
        self.platform_connect_button.configure(state="normal"); self.platform_status.configure(text=f"Conexión no completada: {message}")

    def _sync_platform_license(self):
        if self._platform_connection is None or not self._platform_connection.token_provider.active:
            self.platform_status.configure(text="Inicia sesión antes de sincronizar la licencia")
            return
        self.platform_sync_button.configure(state="disabled")
        self.platform_status.configure(text="Comprobando suscripción y revocación del dispositivo…")
        connection=self._platform_connection
        def worker():
            try:
                with self._platform_lifecycle_lock:
                    if self._closing or connection is not self._platform_connection:
                        return
                result=asyncio.run(connection.sync_license())
                self._ui_after(0,lambda value=result,conn=connection: (
                    self._platform_license_synced(value)
                    if not self._closing and conn is self._platform_connection else None
                ))
            except Exception as exc:
                message=str(exc)
                auth_expired=(
                    getattr(exc,"status_code",None)==401
                    or not connection.token_provider.active
                )
                self._ui_after(
                    0,lambda value=message,expired=auth_expired,conn=connection: (
                        self._platform_license_sync_failed(value,auth_expired=expired)
                        if not self._closing and conn is self._platform_connection else None
                    )
                )
        threading.Thread(target=worker,name="axyron-core-license-sync",daemon=True).start()

    def _platform_license_synced(self, _result):
        status=self._platform_connection.status
        self.platform_status.configure(text="Modo sin conexión · gracia firmada activa" if self._platform_connection.platform_unreachable else "Licencia sincronizada · dispositivo activo")
        self.platform_detail.configure(
            text=f"Licencia renovada y firma verificada. Cuenta: {status.account_email or 'autenticada'}"
        )
        self.platform_sync_button.configure(state="normal")

    def _platform_license_sync_failed(self, message, *, auth_expired=False):
        if auth_expired:
            self._platform_auth_expired()
            self.platform_sync_button.configure(state="disabled")
            return
        status=self._platform_connection.status
        if not status.licensed:
            with self._platform_lifecycle_lock:
                if self._platform_runtime is not None:
                    runtime_store=self._platform_runtime
                    with runtime_store.operation_lock:
                        runtime_store.close()
                    self._platform_runtime=None
                self._platform_provider=None
            self.inference_button.configure(state="disabled")
            self.resume_inference_button.configure(state="disabled")
            self.platform_status.configure(text="Licencia desactivada o dispositivo revocado")
        else:
            self.platform_status.configure(text=f"Sincronización no completada: {message}")
        self.platform_detail.configure(text=message)
        self.platform_sync_button.configure(state="normal" if self._platform_connection.token_provider.active else "disabled")

    def _connect_platform(self):
        if self._platform_connection is not None: self._run_platform_async(self._platform_connection.connect,self._platform_connected)

    def _platform_connected(self, _activation):
        status=self._platform_connection.status
        self.platform_account.configure(text=f"Cuenta: {status.account_email or 'autenticada'}")
        self.platform_status.configure(text=f"Conectado · licencia {'válida' if status.licensed else 'no válida'}")
        models=self._platform_connection.models
        self._platform_model_values={f"{model.name} ({model.id})":model.id for model in models}
        self.platform_model.configure(values=tuple(self._platform_model_values)); self.platform_connect_button.configure(state="normal")
        self.platform_disconnect_button.configure(state="normal")
        self.platform_detail.configure(text=f"{len(models)} modelos disponibles. Selecciona uno para preparar el proveedor local.")
        self.platform_sync_button.configure(state="normal")

    def _select_platform_model(self, _event=None):
        if self._platform_connection is None: return
        model_id=getattr(self,"_platform_model_values",{}).get(self.platform_model.get())
        if not model_id: self.platform_status.configure(text="Selecciona un modelo válido del catálogo actual"); return
        try:
            with self._platform_lifecycle_lock:
                if self._platform_runtime is not None:
                    runtime_store=self._platform_runtime
                    with runtime_store.operation_lock:
                        runtime_store.close()
                    self._platform_runtime=None
                provider=self._platform_connection.select_model(model_id)
                self._platform_provider=provider
                self._desktop_runtime()
            self.inference_button.configure(state="normal")
            self.platform_status.configure(text=f"Modelo seleccionado · {model_id}")
            self.platform_detail.configure(text="Proveedor preparado. La ejecución sigue sujeta al runtime y al Security Kernel local.")
        except Exception as exc:
            with self._platform_lifecycle_lock:
                if self._platform_runtime is not None:
                    runtime_store=self._platform_runtime
                    with runtime_store.operation_lock:
                        runtime_store.close()
                    self._platform_runtime=None
                self._platform_provider=None
            self.inference_button.configure(state="disabled")
            self.resume_inference_button.configure(state="disabled")
            self.platform_status.configure(text=f"Selección rechazada: {exc}")

    def _platform_auth_expired(self):
        """Require an explicit browser sign-in again; never persist or refresh tokens."""
        self._disconnect_platform()
        self.platform_status.configure(text="Sesión caducada · vuelve a conectar tu cuenta")
        self.platform_detail.configure(
            text="Los trabajos pendientes siguen cifrados en este dispositivo. "
                 "Inicia sesión otra vez y selecciona un modelo para reanudarlos."
        )

    def _logout_platform(self):
        """Revoke the remote OAuth family before clearing the local desktop session."""
        connection=self._platform_connection
        if connection is None:
            return
        self.platform_connect_button.configure(state="disabled")
        self.platform_disconnect_button.configure(state="disabled")
        self.platform_status.configure(text="Revocando la sesión remota en AXYRON ATOMIC…")

        def worker():
            try:
                asyncio.run(connection.logout())
                self._ui_after(0,lambda conn=connection: self._platform_logout_succeeded(conn))
            except Exception as exc:
                message=str(exc)
                session_active=connection.token_provider.active
                self._ui_after(
                    0,lambda conn=connection,msg=message,active=session_active:
                        self._platform_logout_failed(conn,msg,session_active=active)
                )

        threading.Thread(target=worker,name="axyron-core-platform-logout",daemon=True).start()

    def _platform_logout_succeeded(self, connection):
        if self._closing or connection is not self._platform_connection:
            return
        self._disconnect_platform()
        self.platform_status.configure(text="Sesión cerrada y revocada en AXYRON ATOMIC")
        self.platform_detail.configure(
            text="La sesión remota y sus refresh tokens fueron revocados. "
                 "La licencia local se conserva."
        )

    def _platform_logout_failed(self, connection, message, *, session_active):
        if self._closing or connection is not self._platform_connection:
            return
        if not session_active:
            # Platform may have committed revocation before local vault cleanup failed.
            # Disable inference even though the OS vault may still need manual repair.
            self._disconnect_platform()
            self.platform_status.configure(text="Sesión revocada; limpieza local incompleta")
            self.platform_detail.configure(text=message)
            return
        self.platform_connect_button.configure(state="normal")
        self.platform_disconnect_button.configure(state="normal")
        self.platform_status.configure(text=f"No se pudo revocar la sesión: {message}")
        self.platform_detail.configure(
            text="La credencial local se conserva para permitir reintentar la revocación."
        )

    def _disconnect_platform(self):
        if self._platform_connection is None: return
        with self._platform_lifecycle_lock:
            if self._platform_runtime is not None:
                runtime_store=self._platform_runtime
                with runtime_store.operation_lock:
                    runtime_store.close()
                self._platform_runtime=None
            self._platform_connection.disconnect(); self._platform_provider=None
        self._pending_inference=None
        self._pending_inference_records={}
        self.pending_inference_choice.configure(values=())
        self.pending_inference_choice.set("")
        self.inference_button.configure(state="disabled")
        self.resume_inference_button.configure(state="disabled")
        self.platform_model.set(""); self.platform_model.configure(values=())
        self.platform_account.configure(text="Cuenta: —"); self.platform_status.configure(text="Desconectado")
        self.platform_detail.configure(text="La sesión temporal se ha cerrado; la licencia local se conserva.")
        self.platform_connect_button.configure(state="normal")
        self.platform_disconnect_button.configure(state="disabled")
        self.platform_sync_button.configure(state="disabled")

    def _schedule_session_watch(self):
        if self._closing:
            return
        self._session_watch_after_id=self._ui_after(60 * 1000,self._watch_platform_session)

    def _watch_platform_session(self):
        self._session_watch_after_id=None
        if self._closing:
            return
        if self._platform_connection is not None and self._platform_provider is not None:
            remaining=self._platform_connection.token_provider.seconds_remaining
            if remaining <= 0:
                self._platform_auth_expired()
            elif remaining <= 15 * 60:
                minutes=max(1,(remaining + 59) // 60)
                self.platform_status.configure(
                    text=f"Sesión próxima a caducar · vuelve a iniciar sesión en {minutes} min"
                )
                self.platform_detail.configure(
                    text="Por seguridad no se renueva en segundo plano. Puedes reconectar ahora; "
                         "los trabajos pendientes permanecen cifrados en este dispositivo."
                )
        self._schedule_session_watch()

    def _schedule_license_sync(self):
        if self._closing:
            return
        self._license_sync_after_id=self._ui_after(15 * 60 * 1000,self._auto_sync_license)

    def _auto_sync_license(self):
        self._license_sync_after_id=None
        if self._closing:
            return
        connection=self._platform_connection
        if connection is not None and connection.token_provider.active:
            def worker():
                try:
                    with self._platform_lifecycle_lock:
                        if self._closing or connection is not self._platform_connection:
                            return
                    changed=asyncio.run(connection.renew_if_due())
                    unreachable=connection.platform_unreachable
                    self._ui_after(0,lambda conn=connection: (
                        self._auto_sync_finished(changed,unreachable,None)
                        if not self._closing and conn is self._platform_connection else None
                    ))
                except Exception as exc:
                    message=str(exc)
                    auth_expired=(
                        getattr(exc,"status_code",None)==401
                        or not connection.token_provider.active
                    )
                    self._ui_after(
                        0,lambda value=message,expired=auth_expired,conn=connection: (
                            self._auto_sync_finished(False,False,value,auth_expired=expired)
                            if not self._closing and conn is self._platform_connection else None
                        )
                    )
            threading.Thread(target=worker,name="axyron-core-auto-license-renewal",daemon=True).start()
        self._schedule_license_sync()

    def _auto_sync_finished(self,renewed,unreachable,error,*,auth_expired=False):
        if self._closing:
            return
        if auth_expired:
            self._platform_auth_expired()
            return
        if error:
            self.platform_detail.configure(text=f"Renovación automática no completada: {error}")
        elif unreachable:
            self.platform_status.configure(text="Platform no disponible · comprobación mediante gracia firmada")
        elif renewed:
            self.platform_status.configure(text="Licencia renovada automáticamente")
            self.platform_detail.configure(text="Suscripción y dispositivo verificados online.")
        if not self._platform_connection.status.licensed:
            with self._platform_lifecycle_lock:
                if self._platform_runtime is not None:
                    runtime_store=self._platform_runtime
                    with runtime_store.operation_lock:
                        runtime_store.close()
                    self._platform_runtime=None
                self._platform_provider=None
            self.inference_button.configure(state="disabled")
            self.resume_inference_button.configure(state="disabled")

    def _on_close(self):
        self._closing=True
        if self._license_sync_after_id is not None:
            try: self.root.after_cancel(self._license_sync_after_id)
            except tk.TclError: pass
            self._license_sync_after_id=None
        if self._session_watch_after_id is not None:
            try: self.root.after_cancel(self._session_watch_after_id)
            except tk.TclError: pass
            self._session_watch_after_id=None
        with self._platform_lifecycle_lock:
            if self._platform_runtime is not None:
                runtime_store=self._platform_runtime
                with runtime_store.operation_lock:
                    runtime_store.close()
                self._platform_runtime=None
            if self._platform_connection is not None: self._platform_connection.close()
        self.root.destroy()

    def _refresh_status(self):
        try: h=self._view_model.health(); self.status.configure(text=f"Service status: {h.status} · API {h.api}")
        except RuntimeError as exc: self.status.configure(text=f"Service status: unavailable ({exc})")

    def _authorize(self):
        try:
            r=self._view_model.authorize(AuthorizationForm(self.task_type.get(),self.target.get(),self.requested_by.get(),{},self._agent_manifest))
            self.status.configure(text=f"Authorization {'allowed' if r.allowed else 'denied'}: {r.reason}")
        except (PermissionError,RuntimeError,TypeError,ValueError) as exc: self.status.configure(text=f"Authorization unavailable: {exc}")

    def _refresh_tasks(self):
        for i in self.tasks_tree.get_children(): self.tasks_tree.delete(i)
        for x in self._view_model.tasks(): self.tasks_tree.insert("","end",values=(x.task_id,x.task_type,x.target,x.status,x.requested_by,x.updated_at.isoformat()))

    def _refresh_approvals(self):
        for i in self.approvals_tree.get_children(): self.approvals_tree.delete(i)
        for x in self._view_model.pending_approvals(): self.approvals_tree.insert("","end",values=(x.approval_id,x.task_id,x.action,x.resource,x.risk_level,x.expires_at.isoformat()))

    def _decide_selected_approval(self, approved: bool):
        selected = self.approvals_tree.selection()
        if not selected:
            self.status.configure(text="Select an approval first")
            return
        approval_id = self.approvals_tree.item(selected[0], "values")[0]
        reason = simpledialog.askstring("Approval decision", "Reason:", parent=self.root)
        if reason is None or not reason.strip():
            self.status.configure(text="A decision reason is required")
            return
        try:
            self._view_model.decide_approval(approval_id, approved=approved, reason=reason.strip())
            self.status.configure(text=f"Approval {approval_id} {'approved' if approved else 'rejected'}")
            self._refresh_approvals()
        except (PermissionError, RuntimeError, TypeError, ValueError) as exc:
            self.status.configure(text=f"Approval decision denied: {exc}")

    def _refresh_evidence(self):
        tid=self.evidence_task_id.get().strip()
        if not tid: self.status.configure(text="Evidence task ID is required"); return
        for i in self.evidence_tree.get_children(): self.evidence_tree.delete(i)
        try: records=self._view_model.evidence_for_task(tid)
        except (RuntimeError,TypeError,ValueError) as exc: self.status.configure(text=f"Evidence unavailable: {exc}"); return
        for x in records: self.evidence_tree.insert("","end",values=(x.evidence_id,x.kind,x.classification,x.digest,x.created_at.isoformat()))

    def _refresh_settings(self):
        s=self._view_model.settings()
        self.settings_labels["service_host"].configure(text=s.service_host)
        self.settings_labels["service_port"].configure(text=str(s.service_port))
        self.settings_labels["request_timeout_seconds"].configure(text=f"{s.request_timeout_seconds:g} s")

def launch(*, token_provider: Callable[[], str], requested_by: str, agent_manifest: AgentManifest,
           data_provider: GuiDataProvider | None = None,
           approval_decider: Callable[[str, bool, str], object] | None = None,
           platform_connection: CorePlatformConnection | None = None) -> None:
    root=tk.Tk(); AxyronCoreApp(root,token_provider=token_provider,requested_by=requested_by,
                                agent_manifest=agent_manifest,data_provider=data_provider,
                                approval_decider=approval_decider,
                                platform_connection=platform_connection); root.mainloop()
