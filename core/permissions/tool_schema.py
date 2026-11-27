"""Minimal fail-closed schema validation/sanitization for tool boundaries."""
from __future__ import annotations

from typing import Any


class ToolSchemaError(ValueError):
    pass


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate_schema(value: Any, schema: dict[str, Any], *, path: str = "$") -> None:
    if not isinstance(schema, dict):
        raise ToolSchemaError(f"{path}: schema must be an object")
    if "anyOf" in schema:
        options = schema["anyOf"]
        if not isinstance(options, list) or not options:
            raise ToolSchemaError(f"{path}: anyOf must be a non-empty list")
        for option in options:
            try:
                validate_schema(value, option, path=path)
                return
            except ToolSchemaError:
                pass
        raise ToolSchemaError(f"{path}: value does not match anyOf")

    expected = schema.get("type")
    if expected is not None:
        if isinstance(expected, list):
            if not any(_type_matches(value, t) for t in expected):
                raise ToolSchemaError(f"{path}: expected type {expected}")
        elif not _type_matches(value, expected):
            raise ToolSchemaError(f"{path}: expected type {expected}")

    if "enum" in schema:
        enum = schema["enum"]
        if not isinstance(enum, list) or value not in enum:
            raise ToolSchemaError(f"{path}: value not in enum")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            raise ToolSchemaError(f"{path}: string shorter than minLength")
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            raise ToolSchemaError(f"{path}: string longer than maxLength")
    if _is_number(value):
        if "minimum" in schema and value < schema["minimum"]:
            raise ToolSchemaError(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise ToolSchemaError(f"{path}: above maximum")

    if isinstance(value, dict):
        props = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(props, dict):
            raise ToolSchemaError(f"{path}: properties must be object")
        if not isinstance(required, list):
            raise ToolSchemaError(f"{path}: required must be list")
        for key in required:
            if key not in value:
                raise ToolSchemaError(f"{path}.{key}: required property missing")
        additional = schema.get("additionalProperties", True)
        for key, item in value.items():
            if not isinstance(key, str):
                raise ToolSchemaError(f"{path}: object keys must be strings")
            if key in props:
                validate_schema(item, props[key], path=f"{path}.{key}")
            elif additional is False:
                raise ToolSchemaError(f"{path}.{key}: additional property not allowed")
            elif isinstance(additional, dict):
                validate_schema(item, additional, path=f"{path}.{key}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < int(schema["minItems"]):
            raise ToolSchemaError(f"{path}: too few items")
        if "maxItems" in schema and len(value) > int(schema["maxItems"]):
            raise ToolSchemaError(f"{path}: too many items")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(value):
                validate_schema(item, item_schema, path=f"{path}[{i}]")


def _type_matches(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return _is_number(value)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise ToolSchemaError(f"$: unsupported schema type {expected!r}")


_SENSITIVE_KEY_MARKERS = ("password", "secret", "token", "api_key", "credential", "authorization")


def sanitize_output(value: Any, *, redactor=None, max_bytes: int = 65536, path: str = "$") -> Any:
    if isinstance(value, str):
        if redactor is not None:
            text = redactor.redact_text(value)
        elif any(marker in value.lower() for marker in _SENSITIVE_KEY_MARKERS):
            text = "[REDACTED]"
        else:
            text = value
        if len(text.encode("utf-8", errors="replace")) > max_bytes:
            raise ToolSchemaError(f"{path}: string output exceeds max_bytes")
        return text
    if value is None or isinstance(value, (bool, int)) and not isinstance(value, bool):
        return value
    if isinstance(value, int) and isinstance(value, bool):
        return value
    if _is_number(value):
        return value
    if isinstance(value, list):
        return [sanitize_output(item, redactor=redactor, max_bytes=max_bytes, path=f"{path}[{i}]") for i, item in enumerate(value)]
    if isinstance(value, tuple):
        return [sanitize_output(item, redactor=redactor, max_bytes=max_bytes, path=f"{path}[{i}]") for i, item in enumerate(value)]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ToolSchemaError(f"{path}: output object keys must be strings")
            if any(s in k.lower() for s in _SENSITIVE_KEY_MARKERS):
                out[k] = "[REDACTED]"
            else:
                out[k] = sanitize_output(v, redactor=redactor, max_bytes=max_bytes, path=f"{path}.{k}")
        return out
    raise ToolSchemaError(f"{path}: unsupported output type {type(value).__name__}")
