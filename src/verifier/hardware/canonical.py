"""Terminology: JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256);
Verifier Standard (VSTD).

Strict deterministic serialization primitives for VSTD 3 signed records."""

from __future__ import annotations

from collections.abc import Mapping as ABCMapping
from dataclasses import MISSING, fields, is_dataclass
from enum import Enum
import hashlib
import json
import math
import types
from typing import Any, Mapping, TypeVar, Union, get_args, get_origin


class CanonicalizationError(ValueError):
    """Raised when a value cannot be represented in the VSTD canonical JSON profile."""


class StrictDecodingError(ValueError):
    """Raised when a signed record contains unknown, missing, or mistyped fields."""


def to_jsonable(value: Any) -> Any:
    """Convert typed VSTD records to JSON values without losing signed fields."""
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: to_jsonable(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise CanonicalizationError("canonical mappings require string keys")
        return {key: to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [to_jsonable(item) for item in value]
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError("NaN and infinity are forbidden")
        raise CanonicalizationError(
            "binary floating-point values are forbidden in signed VSTD 3 records; use a decimal string"
        )
    raise CanonicalizationError(f"unsupported canonical value: {type(value).__name__}")


def canonical_json_bytes(value: Any) -> bytes:
    normalized = to_jsonable(value)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def require_sha256(value: str, *, field_name: str) -> None:
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise ValueError(f"{field_name} must be a lowercase SHA-256 hex digest")


T = TypeVar("T")


def _hardware_type_table() -> dict[str, Any]:
    """Return the closed finite type table for hardware signed-record models."""
    from .models import (
        AcceleratorDescriptor,
        AcceleratorPartition,
        AcceleratorProfile,
        AccountingEvent,
        AccountingExactness,
        AccountingMethod,
        AccountingQuantity,
        AdapterResult,
        AttestationChallenge,
        AttestationEvidence,
        Capability,
        CapabilityDeclaration,
        CapabilitySupport,
        ClaimEvaluation,
        ClaimKind,
        ClaimStatus,
        ComponentKind,
        ComputeAccountingObservation,
        ContinuityAnchor,
        ContinuityRecord,
        DeviceCertificateEvidence,
        DeviceClass,
        EventType,
        EvidenceGap,
        EvidenceProducer,
        EvidenceSource,
        ExecutionEnd,
        ExecutionIdentity,
        ExecutionObservation,
        ExecutionOutcome,
        ExecutionStart,
        FirmwareMeasurement,
        FleetBoundary,
        FleetManifest,
        FleetMember,
        FleetMemberStatus,
        FleetObservation,
        LogicalDeviceIdentity,
        PhysicalDeviceIdentity,
        ProviderEvidence,
        ResetEpoch,
        RuntimeMeasurement,
        SignatureEnvelope,
        TopologyLink,
        TopologyNode,
        TopologySnapshot,
        VSTD3Receipt,
        VerificationState,
        WorkloadIdentity,
    )

    return {
        "Any": Any,
        "None": type(None),
        "bool": bool,
        "bytes": bytes,
        "int": int,
        "str": str,
        "AcceleratorDescriptor": AcceleratorDescriptor,
        "AcceleratorPartition": AcceleratorPartition,
        "AcceleratorProfile": AcceleratorProfile,
        "AccountingEvent": AccountingEvent,
        "AccountingExactness": AccountingExactness,
        "AccountingMethod": AccountingMethod,
        "AccountingQuantity": AccountingQuantity,
        "AdapterResult": AdapterResult,
        "AttestationChallenge": AttestationChallenge,
        "AttestationEvidence": AttestationEvidence,
        "Capability": Capability,
        "CapabilityDeclaration": CapabilityDeclaration,
        "CapabilitySupport": CapabilitySupport,
        "ClaimEvaluation": ClaimEvaluation,
        "ClaimKind": ClaimKind,
        "ClaimStatus": ClaimStatus,
        "ComponentKind": ComponentKind,
        "ComputeAccountingObservation": ComputeAccountingObservation,
        "ContinuityAnchor": ContinuityAnchor,
        "ContinuityRecord": ContinuityRecord,
        "DeviceCertificateEvidence": DeviceCertificateEvidence,
        "DeviceClass": DeviceClass,
        "EventType": EventType,
        "EvidenceGap": EvidenceGap,
        "EvidenceProducer": EvidenceProducer,
        "EvidenceSource": EvidenceSource,
        "ExecutionEnd": ExecutionEnd,
        "ExecutionIdentity": ExecutionIdentity,
        "ExecutionObservation": ExecutionObservation,
        "ExecutionOutcome": ExecutionOutcome,
        "ExecutionStart": ExecutionStart,
        "FirmwareMeasurement": FirmwareMeasurement,
        "FleetBoundary": FleetBoundary,
        "FleetManifest": FleetManifest,
        "FleetMember": FleetMember,
        "FleetMemberStatus": FleetMemberStatus,
        "FleetObservation": FleetObservation,
        "LogicalDeviceIdentity": LogicalDeviceIdentity,
        "PhysicalDeviceIdentity": PhysicalDeviceIdentity,
        "ProviderEvidence": ProviderEvidence,
        "ResetEpoch": ResetEpoch,
        "RuntimeMeasurement": RuntimeMeasurement,
        "SignatureEnvelope": SignatureEnvelope,
        "TopologyLink": TopologyLink,
        "TopologyNode": TopologyNode,
        "TopologySnapshot": TopologySnapshot,
        "VSTD3Receipt": VSTD3Receipt,
        "VerificationState": VerificationState,
        "WorkloadIdentity": WorkloadIdentity,
    }


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for index, char in enumerate(text):
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth < 0:
                raise StrictDecodingError(f"malformed type annotation: {text!r}")
        elif char == sep and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    if depth != 0:
        raise StrictDecodingError(f"unbalanced brackets in type annotation: {text!r}")
    parts.append(text[start:].strip())
    return parts


def _parse_type_annotation(text: str, table: dict[str, Any]) -> Any:
    """Parse a bounded type annotation string without invoking eval()."""
    cleaned = text.strip()
    if not cleaned:
        raise StrictDecodingError("empty type annotation")
    for forbidden in ("(", ")", ".", ";", "'", '"', "=", ":", "{", "}", "\n", "\r"):
        if forbidden in cleaned:
            if forbidden == "." and "..." in cleaned and cleaned.replace("...", "").find(".") == -1:
                continue
            raise StrictDecodingError(f"unsupported type annotation syntax: {text!r}")
    union_parts = _split_top_level(cleaned, "|")
    if len(union_parts) > 1:
        if any(not item for item in union_parts):
            raise StrictDecodingError(f"malformed union annotation: {text!r}")
        members = tuple(_parse_type_annotation(item, table) for item in union_parts)
        return Union[members]
    if "[" in cleaned:
        if not cleaned.endswith("]"):
            raise StrictDecodingError(f"malformed generic annotation: {text!r}")
        head_idx = cleaned.index("[")
        head = cleaned[:head_idx].strip()
        inner = cleaned[head_idx + 1 : -1].strip()
        if not inner:
            raise StrictDecodingError(f"empty generic arguments: {text!r}")
        raw_args = _split_top_level(inner, ",")
        if any(not item for item in raw_args):
            raise StrictDecodingError(f"malformed generic arguments: {text!r}")
        if head == "tuple":
            if len(raw_args) == 2 and raw_args[1] == "...":
                return tuple[_parse_type_annotation(raw_args[0], table), ...]
            return tuple[tuple(_parse_type_annotation(item, table) for item in raw_args)]
        if head == "list":
            if len(raw_args) != 1:
                raise StrictDecodingError(f"list annotation requires one argument: {text!r}")
            return list[_parse_type_annotation(raw_args[0], table)]
        if head == "dict":
            if len(raw_args) != 2:
                raise StrictDecodingError(f"dict annotation requires two arguments: {text!r}")
            return dict[_parse_type_annotation(raw_args[0], table), _parse_type_annotation(raw_args[1], table)]
        if head == "Mapping":
            if len(raw_args) != 2:
                raise StrictDecodingError(f"Mapping annotation requires two arguments: {text!r}")
            return Mapping[_parse_type_annotation(raw_args[0], table), _parse_type_annotation(raw_args[1], table)]
        if head == "Optional":
            if len(raw_args) != 1:
                raise StrictDecodingError(f"Optional annotation requires one argument: {text!r}")
            return Union[_parse_type_annotation(raw_args[0], table), type(None)]
        if head == "Union":
            return Union[tuple(_parse_type_annotation(item, table) for item in raw_args)]
        raise StrictDecodingError(f"unsupported generic type {head!r} in {text!r}")
    if cleaned.startswith("__") or cleaned.endswith("__"):
        raise StrictDecodingError(f"unsupported identifier in type annotation: {text!r}")
    if cleaned in table:
        return table[cleaned]
    raise StrictDecodingError(f"unregistered type in annotation: {text!r}")


def resolve_dataclass_field_types(cls: type) -> dict[str, Any]:
    """Resolve dataclass field annotations strictly without runtime eval()."""
    if not is_dataclass(cls):
        raise TypeError(f"{cls!r} is not a dataclass")
    table = _hardware_type_table()
    resolved: dict[str, Any] = {}
    for item in fields(cls):
        raw = item.type
        if isinstance(raw, str):
            resolved[item.name] = _parse_type_annotation(raw, table)
        else:
            resolved[item.name] = raw
    return resolved


def strict_decode(cls: type[T], payload: Mapping[str, Any]) -> T:
    """Decode a dataclass recursively and reject every unrecognized signed field."""
    if not is_dataclass(cls):
        raise TypeError(f"{cls!r} is not a dataclass")
    if not isinstance(payload, Mapping):
        raise StrictDecodingError(f"{cls.__name__} must be a JSON object")
    known = {field.name for field in fields(cls)}
    unknown = sorted(set(payload) - known)
    if unknown:
        raise StrictDecodingError(f"{cls.__name__} has unknown fields: {', '.join(unknown)}")
    hints = resolve_dataclass_field_types(cls)
    kwargs: dict[str, Any] = {}
    for field in fields(cls):
        if field.name not in payload:
            if field.default is not MISSING or field.default_factory is not MISSING:
                continue
            raise StrictDecodingError(f"{cls.__name__} is missing field {field.name}")
        kwargs[field.name] = _decode_value(hints.get(field.name, Any), payload[field.name], field.name)
    try:
        return cls(**kwargs)
    except (TypeError, ValueError) as exc:
        raise StrictDecodingError(f"invalid {cls.__name__}: {exc}") from exc


def _decode_value(annotation: Any, value: Any, field_name: str) -> Any:
    if annotation is Any:
        return value
    origin = get_origin(annotation)
    args = get_args(annotation)
    if origin in (Union, types.UnionType):
        errors: list[str] = []
        for candidate in args:
            if candidate is type(None) and value is None:
                return None
            try:
                return _decode_value(candidate, value, field_name)
            except StrictDecodingError as exc:
                errors.append(str(exc))
        raise StrictDecodingError(f"{field_name} does not match its union type: {'; '.join(errors)}")
    if origin is tuple:
        if not isinstance(value, list):
            raise StrictDecodingError(f"{field_name} must be an array")
        item_type = args[0] if args else Any
        return tuple(_decode_value(item_type, item, field_name) for item in value)
    if origin is list:
        if not isinstance(value, list):
            raise StrictDecodingError(f"{field_name} must be an array")
        item_type = args[0] if args else Any
        return [_decode_value(item_type, item, field_name) for item in value]
    if origin in (dict, Mapping, ABCMapping):
        if not isinstance(value, Mapping):
            raise StrictDecodingError(f"{field_name} must be an object")
        key_type, item_type = args if args else (str, Any)
        if key_type is str and not all(isinstance(key, str) for key in value):
            raise StrictDecodingError(f"{field_name} must use string keys")
        return {
            _decode_value(key_type, key, field_name): _decode_value(item_type, item, field_name)
            for key, item in value.items()
        }
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        try:
            return annotation(value)
        except ValueError as exc:
            raise StrictDecodingError(f"{field_name} has unsupported value {value!r}") from exc
    if isinstance(annotation, type) and is_dataclass(annotation):
        if not isinstance(value, Mapping):
            raise StrictDecodingError(f"{field_name} must be an object")
        return strict_decode(annotation, value)
    if annotation is bool:
        if type(value) is not bool:
            raise StrictDecodingError(f"{field_name} must be a boolean")
        return value
    if annotation is int:
        if type(value) is not int:
            raise StrictDecodingError(f"{field_name} must be an integer")
        return value
    if annotation is str:
        if not isinstance(value, str):
            raise StrictDecodingError(f"{field_name} must be a string")
        return value
    return value
