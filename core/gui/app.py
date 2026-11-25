"""Accessible Tkinter control surface for Axyron-Core."""
from __future__ import annotations
import tkinter as tk
from tkinter import ttk, simpledialog
from typing import Callable
from core.contracts import AgentManifest
from core.service.local_client import LocalAuthorizationClient
from .controller import AuthorizationForm, AuthorizationViewModel
from .data import EmptyGuiDataProvider, GuiDataProvider

class AxyronCoreApp:
    """Authorization client plus principal-scoped read-only operational views."""
    def __init__(self, root: tk.Tk, *, token_provider: Callable[[], str],
                 requested_by: str, agent_manifest: AgentManifest,
                 client: LocalAuthorizationClient | None = None,
                 data_provider: GuiDataProvider | None = None,
                 approval_decider: Callable[[str, bool, str], object] | None = None) -> None:
        self.root=root; self.root.title("Axyron-Core Control"); self.root.minsize(760,520)
        self._agent_manifest=agent_manifest
        self._requested_by=requested_by
        self._view_model=AuthorizationViewModel(
            client=client or LocalAuthorizationClient(),
            bearer_token_provider=token_provider,
            data_provider=data_provider or EmptyGuiDataProvider(),
        )
        self._view_model._approval_decider = approval_decider
        frame=ttk.Frame(root,padding=12); frame.grid(sticky="nsew")
        root.columnconfigure(0,weight=1); root.rowconfigure(0,weight=1)
        frame.columnconfigure(0,weight=1); frame.rowconfigure(1,weight=1)
        ttk.Label(frame,text="Axyron-Core local control",
                  font=("TkDefaultFont",14,"bold")).grid(row=0,column=0,sticky="w",pady=(0,10))
        self.notebook=ttk.Notebook(frame); self.notebook.grid(row=1,column=0,sticky="nsew")
        self._control(); self._tasks(); self._approvals(); self._evidence(); self._settings()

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
           approval_decider: Callable[[str, bool, str], object] | None = None) -> None:
    root=tk.Tk(); AxyronCoreApp(root,token_provider=token_provider,requested_by=requested_by,
                                agent_manifest=agent_manifest,data_provider=data_provider,
                                approval_decider=approval_decider); root.mainloop()
