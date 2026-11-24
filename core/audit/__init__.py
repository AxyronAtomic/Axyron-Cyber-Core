"""Tamper-evident security audit primitives."""
from .trail import AuditEvent, AuditTrail, InMemoryAuditTrail
__all__ = ["AuditEvent", "AuditTrail", "InMemoryAuditTrail"]
