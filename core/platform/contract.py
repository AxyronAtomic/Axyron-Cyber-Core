"""Versioned Axyron Platform inference contract (baseline, no live Platform required)."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any

CONTRACT_VERSION = "2026-11-27.v1"


@dataclass(frozen=True)
class PlatformContract:
    version: str = CONTRACT_VERSION
    inference_path: str = "v1/inference"
    dataset_path: str = "v1/datasets"


def encode_inference_request(req) -> dict[str, Any]:
    return {
        "contract_version": CONTRACT_VERSION,
        "request_id": req.request_id,
        "task_id": req.task_id,
        "correlation_id": req.correlation_id,
        "max_output_tokens": req.max_output_tokens,
        "messages": [{"role": m.role.value, "content": m.content} for m in req.messages],
    }


def decode_inference_response(payload: dict[str, Any], request_id: str):
    from core.platform.inference import InferenceResult
    if not isinstance(payload, dict):
        raise ValueError("payload must be object")
    if payload.get("contract_version") != CONTRACT_VERSION:
        raise ValueError("unsupported contract version")
    if payload.get("request_id") != request_id:
        raise ValueError("request_id mismatch")
    content = payload.get("content")
    if not isinstance(content, str):
        raise ValueError("content must be string")
    return InferenceResult(
        request_id=request_id,
        provider_request_id=payload.get("provider_request_id"),
        content=content,
        finish_reason=payload.get("finish_reason"),
        untrusted=True,
    )
