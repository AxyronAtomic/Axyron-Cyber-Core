"""Hard-deadline DNS resolution through the restricted Linux process runner.

The child process performs DNS lookup only. The parent retains scope validation
and is solely responsible for opening TCP sockets to allowlisted numeric IPs.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import sys
import threading
from pathlib import Path
from typing import Any

from core.agent_runtime.process_sandbox import RestrictedProcessRunner


class ResolverExecutionError(RuntimeError):
    """The isolated resolver failed or violated its bounded JSON protocol."""


_DNS_WORKER_SOURCE = """import ipaddress, json, socket, sys
raw = sys.stdin.buffer.read(1025)
if len(raw) > 1024:
    raise SystemExit(20)
try:
    request = json.loads(raw.decode('utf-8'))
except (UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit(21)
if (not isinstance(request, dict) or set(request) != {'host', 'port'}
        or not isinstance(request['host'], str)
        or not isinstance(request['port'], int)
        or isinstance(request['port'], bool)
        or not 1 <= request['port'] <= 65535):
    raise SystemExit(22)
host = request['host']
if (not host or len(host) > 253 or not host.isascii() or host.endswith('..')
        or any(not label or len(label) > 63 or label[0] == '-'
               or label[-1] == '-'
               or any(not (c.isalnum() or c == '-') for c in label)
               for label in host.rstrip('.').split('.'))):
    raise SystemExit(23)
try:
    records = socket.getaddrinfo(host, request['port'], type=socket.SOCK_STREAM)
except socket.gaierror as exc:
    # Only authoritative negative-name results are represented as an empty
    # answer. Temporary failures and EAI_SYSTEM remain worker failures.
    negative_codes = {socket.EAI_NONAME}
    if hasattr(socket, 'EAI_NODATA'):
        negative_codes.add(socket.EAI_NODATA)
    if exc.errno not in negative_codes:
        raise
    print(json.dumps({'status': 'resolution_failed', 'addresses': []},
                     separators=(',', ':')))
    raise SystemExit(0)
addresses = []
for record in records:
    raw_address = record[4][0]
    if '%' in raw_address:
        raise SystemExit(24)
    address = str(ipaddress.ip_address(raw_address))
    if address not in addresses:
        addresses.append(address)
    if len(addresses) > 16:
        print(json.dumps({'status': 'too_many_addresses', 'addresses': []},
                         separators=(',', ':')))
        raise SystemExit(0)
print(json.dumps({'status': 'ok', 'addresses': addresses},
                 separators=(',', ':')))
"""


class ProcessIsolatedResolver:
    """Synchronous resolver callable backed by a bounded, exact-argv child.

    Configure RestrictedProcessRunner with
    ProcessIsolatedResolver.allowed_command() in its exact command allowlist.
    Its ProcessLimits.wall_time_seconds is the hard resolver wall-clock limit.
    This callable must run outside an active asyncio event loop; the network
    agent's synchronous tool handler already runs in a worker thread.
    """

    __slots__ = ("_runner", "_max_addresses", "_command", "_call_lock")

    @staticmethod
    def allowed_command() -> tuple[str, ...]:
        """Exact command tuple that must be allowlisted by the process runner."""
        return (str(Path(sys.executable).resolve(strict=True)), "-I", "-c", _DNS_WORKER_SOURCE)

    def __init__(
        self,
        *,
        runner: RestrictedProcessRunner,
        max_addresses: int = 16,
    ) -> None:
        if not isinstance(runner, RestrictedProcessRunner):
            raise TypeError("runner must be a RestrictedProcessRunner")
        if not isinstance(max_addresses, int) or isinstance(max_addresses, bool):
            raise ValueError("max_addresses must be an integer")
        if not 1 <= max_addresses <= 16:
            raise ValueError("max_addresses must be between 1 and 16")
        limits = runner.limits
        if limits.max_input_bytes < 1024:
            raise ValueError("process runner input budget must be at least 1024 bytes")
        if limits.max_output_bytes < 8192:
            raise ValueError("process runner output budget must be at least 8192 bytes")
        if limits.wall_time_seconds > 10.0:
            raise ValueError("DNS worker wall-time limit must not exceed 10 seconds")
        command = self.allowed_command()
        if command not in runner.allowed_commands:
            raise PermissionError("fixed DNS worker command is not in the process allowlist")
        self._runner = runner
        self._max_addresses = max_addresses
        self._command = command
        # Serialize calls: the runner owns asyncio primitives and each call creates a fresh loop.
        self._call_lock = threading.Lock()

    @property
    def max_duration_seconds(self) -> float:
        """Maximum child runtime configured on the dedicated process runner."""
        return float(self._runner.limits.wall_time_seconds)

    @property
    def __axyron_identity_material__(self) -> str:
        limits = self._runner.limits
        return json.dumps({
            "worker_source_sha256": hashlib.sha256(
                _DNS_WORKER_SOURCE.encode("utf-8")
            ).hexdigest(),
            "command": list(self._command),
            "max_addresses": self._max_addresses,
            "process_limits": {
                "cpu_seconds": limits.cpu_seconds,
                "memory_bytes": limits.memory_bytes,
                "file_size_bytes": limits.file_size_bytes,
                "open_files": limits.open_files,
                "max_output_bytes": limits.max_output_bytes,
                "max_input_bytes": limits.max_input_bytes,
                "wall_time_seconds": limits.wall_time_seconds,
            },
        }, sort_keys=True, separators=(",", ":"))

    def __call__(self, host: str, port: int) -> tuple[str, ...]:
        if not isinstance(host, str) or not host or not host.isascii() or len(host) > 253:
            raise ValueError("host must be a bounded ASCII hostname")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("port must be an integer from 1 to 65535")
        request = json.dumps(
            {"host": host, "port": port}, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        if len(request) > 1024:
            raise ValueError("DNS request exceeds protocol input limit")

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("ProcessIsolatedResolver must not run inside an active event loop")

        with self._call_lock:
            try:
                result = asyncio.run(self._runner.run(self._command, input_data=request))
            except (OSError, TimeoutError) as exc:
                # Process-launch and wall-time failures are not negative DNS answers.
                raise ResolverExecutionError("isolated DNS worker execution failed") from exc
        if result.returncode != 0:
            raise ResolverExecutionError(
                f"DNS worker exited with status {result.returncode}"
            )
        if result.stderr:
            raise ResolverExecutionError("DNS worker wrote unexpected stderr output")
        if len(result.stdout) > 8192:
            raise ResolverExecutionError("DNS worker output exceeded protocol limit")
        try:
            payload: Any = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ResolverExecutionError("DNS worker returned malformed JSON") from exc
        if (not isinstance(payload, dict)
                or set(payload) != {"status", "addresses"}
                or not isinstance(payload["status"], str)
                or not isinstance(payload["addresses"], list)):
            raise ResolverExecutionError("DNS worker response has an invalid schema")
        status = payload["status"]
        if status == "resolution_failed" and not payload["addresses"]:
            return ()
        if status == "too_many_addresses" and not payload["addresses"]:
            raise ResolverExecutionError("DNS answer count exceeded worker limit")
        if status != "ok" or not payload["addresses"]:
            raise ResolverExecutionError("DNS worker returned an invalid resolution status")

        addresses: list[str] = []
        for raw_address in payload["addresses"]:
            if not isinstance(raw_address, str) or "%" in raw_address:
                raise ResolverExecutionError("DNS worker returned an invalid IP address")
            try:
                normalized = str(ipaddress.ip_address(raw_address))
            except ValueError as exc:
                raise ResolverExecutionError("DNS worker returned a non-IP address") from exc
            if normalized != raw_address:
                raise ResolverExecutionError("DNS worker returned a non-canonical IP address")
            if normalized not in addresses:
                addresses.append(normalized)
            if len(addresses) > self._max_addresses:
                raise ResolverExecutionError("DNS answer count exceeds configured adapter limit")
        return tuple(addresses)
