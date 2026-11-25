"""Minimal accessible Tkinter control surface for Axyron-Core.

The GUI is deliberately authorization-only at this stage. It never executes a
local task and never renders the bearer token after it is supplied by the host.
"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable

from core.contracts import AgentManifest
from core.service.local_client import LocalAuthorizationClient

from .controller import AuthorizationForm, AuthorizationViewModel


class AxyronCoreApp:
    """Small native desktop shell with keyboard-accessible authorization flow."""

    def __init__(
        self,
        root: tk.Tk,
        *,
        token_provider: Callable[[], str],
        requested_by: str,
        agent_manifest: AgentManifest,
        client: LocalAuthorizationClient | None = None,
    ) -> None:
        self.root = root
        self.root.title("Axyron-Core Control")
        self.root.minsize(520, 360)
        self._agent_manifest = agent_manifest
        self._requested_by = requested_by
        self._view_model = AuthorizationViewModel(
            client=client or LocalAuthorizationClient(),
            bearer_token_provider=token_provider,
        )

        frame = ttk.Frame(root, padding=16)
        frame.grid(sticky="nsew")
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        frame.columnconfigure(1, weight=1)

        ttk.Label(frame, text="Axyron-Core local control", font=("TkDefaultFont", 14, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 14)
        )
        ttk.Label(frame, text="Task type").grid(row=1, column=0, sticky="w", pady=4)
        self.task_type = ttk.Entry(frame)
        self.task_type.grid(row=1, column=1, sticky="ew", pady=4)
        ttk.Label(frame, text="Target").grid(row=2, column=0, sticky="w", pady=4)
        self.target = ttk.Entry(frame)
        self.target.grid(row=2, column=1, sticky="ew", pady=4)
        ttk.Label(frame, text="Requested by").grid(row=3, column=0, sticky="w", pady=4)
        self.requested_by = ttk.Entry(frame)
        self.requested_by.insert(0, requested_by)
        self.requested_by.configure(state="readonly")
        self.requested_by.grid(row=3, column=1, sticky="ew", pady=4)

        self.status_button = ttk.Button(frame, text="Refresh service status", command=self._refresh_status)
        self.status_button.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(14, 4))
        self.authorize_button = ttk.Button(frame, text="Authorize", command=self._authorize)
        self.authorize_button.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(4, 8))
        self.status = ttk.Label(frame, text="Service status: unknown", anchor="w")
        self.status.grid(row=6, column=0, columnspan=2, sticky="ew")
        self.status_button.focus_set()
        self._refresh_status()

    def _refresh_status(self) -> None:
        try:
            health = self._view_model.health()
        except RuntimeError as exc:
            self.status.configure(text=f"Service status: unavailable ({exc})")
            return
        self.status.configure(text=f"Service status: {health.status} · API {health.api}")

    def _authorize(self) -> None:
        form = AuthorizationForm(
            task_type=self.task_type.get(),
            target=self.target.get(),
            requested_by=self.requested_by.get(),
            parameters={},
            agent_manifest=self._agent_manifest,
        )
        try:
            result = self._view_model.authorize(form)
        except (PermissionError, RuntimeError, TypeError, ValueError) as exc:
            self.status.configure(text=f"Authorization unavailable: {exc}")
            return
        self.status.configure(text=f"Authorization {'allowed' if result.allowed else 'denied'}: {result.reason}")


def launch(*, token_provider: Callable[[], str], requested_by: str, agent_manifest: AgentManifest) -> None:
    root = tk.Tk()
    AxyronCoreApp(
        root,
        token_provider=token_provider,
        requested_by=requested_by,
        agent_manifest=agent_manifest,
    )
    root.mainloop()
