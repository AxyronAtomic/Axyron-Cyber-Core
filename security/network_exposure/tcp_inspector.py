"""Bounded TCP connect-only inspector with DNS pinning and explicit IP scope.

This module sends no application payload and performs no banner grabbing.
Register the callable through AuthorizedToolExecutor and bind the tool permission
to its handler digest. DNS answers are checked against an explicit per-host allowlist.
"""
from __future__ import annotations

import ipaddress
import json
from types import MappingProxyType
import socket
from time import monotonic
from typing import Callable, Iterable

from .agent import NetworkExposureAgent
from core.permissions.tool_registry import handler_digest


Resolver = Callable[[str, int], Iterable[str]]


def _system_resolver(host: str, port: int) -> tuple[str, ...]:
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for record in records:
        address = record[4][0]
        if "%" in address:
            raise ValueError("scoped IPv6 DNS answers are not supported")
        addresses.append(str(ipaddress.ip_address(address)))
    return tuple(dict.fromkeys(addresses))


class TCPConnectInspector:
    """Perform bounded TCP handshakes only to pre-authorized, pinned IPs."""

    __slots__ = ("_allowed", "_timeout", "_max_addresses", "_total_timeout", "_resolver")

    def __init__(
        self,
        *,
        allowed_addresses: dict[str, frozenset[str]],
        timeout_seconds: float = 1.0,
        max_addresses_per_host: int = 4,
        total_timeout_seconds: float = 4.0,
        resolver: Resolver = _system_resolver,
    ) -> None:
        if not isinstance(allowed_addresses, dict) or not allowed_addresses:
            raise ValueError("allowed_addresses must be a non-empty host-to-IP mapping")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool):
            raise ValueError("timeout_seconds must be numeric")
        if not 0.1 <= timeout_seconds <= 3.0:
            raise ValueError("timeout_seconds must be between 0.1 and 3.0")
        if not isinstance(max_addresses_per_host, int) or isinstance(max_addresses_per_host, bool):
            raise ValueError("max_addresses_per_host must be an integer")
        if not 1 <= max_addresses_per_host <= 4:
            raise ValueError("max_addresses_per_host must be between 1 and 4")
        if not isinstance(total_timeout_seconds, (int, float)) or isinstance(total_timeout_seconds, bool):
            raise ValueError("total_timeout_seconds must be numeric")
        if not 0.1 <= total_timeout_seconds <= 10.0:
            raise ValueError("total_timeout_seconds must be between 0.1 and 10.0")
        if not callable(resolver):
            raise TypeError("resolver must be callable")
        resolver_budget = getattr(resolver, "max_duration_seconds", None)
        if (isinstance(resolver_budget, (int, float))
                and not isinstance(resolver_budget, bool)
                and resolver_budget > total_timeout_seconds):
            raise ValueError("isolated resolver wall-time limit must not exceed inspector total timeout")

        normalized: dict[str, frozenset[str]] = {}
        for raw_host, raw_addresses in allowed_addresses.items():
            host = NetworkExposureAgent._normalize_target(raw_host)
            if host in normalized or not isinstance(raw_addresses, frozenset) or not raw_addresses:
                raise ValueError("each unique host requires a non-empty frozenset of IP addresses")
            parsed = frozenset(str(ipaddress.ip_address(item)) for item in raw_addresses)
            normalized[host] = parsed
        self._allowed = MappingProxyType(normalized)
        self._timeout = float(timeout_seconds)
        self._max_addresses = max_addresses_per_host
        self._total_timeout = float(total_timeout_seconds)
        self._resolver = resolver

    @property
    def __axyron_identity_material__(self) -> str:
        """Bind the tool digest to its immutable scope and resolver implementation."""
        material = {
            "allowed_addresses": {
                host: sorted(addresses) for host, addresses in sorted(self._allowed.items())
            },
            "timeout_seconds": self._timeout,
            "max_addresses_per_host": self._max_addresses,
            "total_timeout_seconds": self._total_timeout,
            "resolver_digest": handler_digest(self._resolver),
        }
        return json.dumps(material, sort_keys=True, separators=(",", ":"))

    def __call__(self, target: str, port: int) -> dict[str, object]:
        host = NetworkExposureAgent._normalize_target(target)
        if host not in self._allowed:
            raise PermissionError("hostname is not present in the inspector address policy")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("port must be an integer from 1 to 65535")

        deadline = monotonic() + self._total_timeout
        try:
            if _is_ip(host):
                resolved = (host,)
            else:
                resolved = tuple(dict.fromkeys(
                    str(ipaddress.ip_address(item)) for item in self._resolver(host, port)
                ))
        except TimeoutError:
            # A resolver deadline is an execution failure, not a negative DNS answer.
            raise
        except (OSError, ValueError):
            return {"status": "resolution_failed", "address_count": 0}

        if monotonic() >= deadline:
            # Synchronous DNS cannot be forcibly interrupted; no socket activity
            # is started after the inspection budget has elapsed.
            return {"status": "deadline_exceeded", "address_count": len(resolved)}
        if not resolved:
            return {"status": "resolution_failed", "address_count": 0}
        if len(resolved) > self._max_addresses:
            return {"status": "rejected_resolution", "address_count": len(resolved)}
        if any(address not in self._allowed[host] for address in resolved):
            return {"status": "rejected_resolution", "address_count": len(resolved)}

        observations: list[dict[str, object]] = []
        for address in resolved:
            remaining = deadline - monotonic()
            if remaining <= 0:
                return {"status": "deadline_exceeded", "address_count": len(observations),
                        "observations": observations}
            ip = ipaddress.ip_address(address)
            family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            destination = (address, port, 0, 0) if ip.version == 6 else (address, port)
            started = monotonic()
            sock = None
            try:
                sock = socket.socket(family, socket.SOCK_STREAM)
                sock.settimeout(min(self._timeout, remaining))
                sock.connect(destination)
                status = "open"
            except (TimeoutError, OSError):
                status = "unreachable"
            finally:
                if sock is not None:
                    sock.close()
            elapsed_ms = round((monotonic() - started) * 1000, 2)
            observations.append({
                "address": address,
                "status": status,
                "latency_ms": elapsed_ms,
            })

        return {
            "status": "observed" if monotonic() < deadline else "deadline_exceeded",
            "address_count": len(observations),
            "observations": observations,
        }


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
