#!/usr/bin/env python3
"""
Compiled Zero-Import WebAssembly Policy Gate (`compiled_policy_gate.py`)
========================================================================
License: GNU AGPLv3
Attestation: probabilistic_structural

Bridges the SophyC x BSA-R x EML-VM Verified Compiler Tower + Sofia Audit Stack
(`graphify` AST + `rea@6.7.0` objdump/PE binary evidence) directly into
`eleven-entry-bookkeeping`'s live Booked Delegation enforcement boundary
(`BookedDelegationEnforcer` + `CapabilityProtectedTool` + `tool_gateway_service`).

Fail-Closed Security Invariants (Zero External Python Dependencies, 0 K4 / 0 OMEGA CFG):
  1. Provenance Bundle Lock:
     - Recomputes `bundle_sha256` and `suite_sha256` from canonical JSON; refuses
       any tampered or mutated provenance receipt.
     - Asserts `bundle.verdict == "ADMITTED"`, `hostile_rogue_binary_refused == True`,
       and `bundle.eml_suite_sha256 == suite.suite_sha256`.
     - Asserts the target kernel's `rea@6.7.0` evidence confirms `UND == 0`,
       `text_relocations == 0`, `call_instruction_count == 0`, canonical `ev_*`
       evidence IDs, and an `EXTRACTED` `graphify` `source_file:source_location`.
  2. WebAssembly Binary Integrity Lock:
     - Parses raw WASM 1.0 binary sections directly and REFUSES any `.wasm`
       carrying an Import section (`section_id == 2`) or missing `<module>_run`,
       `offset_Inputs`, `offset_MarginOut`, or `offset_GateCode`.
     - Asserts `sha256(wasm_bytes)` matches the sealed `eml_all5_suite_receipt.json`
       SHA-256 (and any caller-pinned `expected_wasm_sha256` / `expected_bundle_sha256`).
     - Re-verifies raw bytes integrity before execution (immune to disk swap if loaded from path).
  3. Live Zero-Capability V8 Execution:
     - Executes the exact locked `.wasm` bytes inside Node.js `WebAssembly.instantiate(bytes, {})`
       with an EMPTY import object `{}`.
     - Admits ONLY `GateCode == 0` (`PASS_STABLE`). Refuses `HOLD_UNSTABLE (1)`,
       `QUARANTINE_BOUNDARY (2)`, `QUARANTINE_OOD (3)`, and malformed/NaN/bool inputs
       by raising `PolicyGateRefusalError` (subclass of `OffBooksBypassError`).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from booked_delegation import OffBooksBypassError

Q16_ONE: int = 65536
GATE_PASS_STABLE: int = 0
GATE_HOLD_UNSTABLE: int = 1
GATE_QUARANTINE_BOUNDARY: int = 2
GATE_QUARANTINE_OOD: int = 3

GATE_NAMES: Dict[int, str] = {
    GATE_PASS_STABLE: "PASS_STABLE",
    GATE_HOLD_UNSTABLE: "HOLD_UNSTABLE",
    GATE_QUARANTINE_BOUNDARY: "QUARANTINE_BOUNDARY",
    GATE_QUARANTINE_OOD: "QUARANTINE_OOD",
}

DEFAULT_POLICY_ARTIFACTS_DIR: Path = Path(__file__).resolve().parent / "policy_artifacts"
PINNED_QUEUE_GATE_WASM_SHA256: str = (
    "e6d274b98d0e584377d75f8cb290e79ffbab45d5010ddedf6cf7edf06f1ae523"
)
PINNED_BAYES_1PL_WASM_SHA256: str = (
    "79b2df91efa4cae2fca1068e8b73735c90c214ed11efda82b56c1c140baab95c"
)
PINNED_PROVENANCE_BUNDLE_SHA256: str = (
    "ec50abcaad7eb6f8115d0f66a7e30d62c994e9ddbd4a736140035a2b576cc475"
)
PINNED_SUITE_RECEIPT_SHA256: str = (
    "2d3499c44910838a19edc254e0528cd0f4be3ef03426f50513130737be93d6d7"
)
_Q16_MIN_INT: int = -2147483648
_Q16_MAX_INT: int = 2147483647
_Q16_MIN_FLOAT: float = _Q16_MIN_INT / float(Q16_ONE)
_Q16_MAX_FLOAT: float = _Q16_MAX_INT / float(Q16_ONE)
_MODULE_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class PolicyGateRefusalError(OffBooksBypassError):
    """Fail-closed refusal raised when a compiled policy gate rejects or detects tampering."""

    def __init__(self, message: str, *, decision: Optional["PolicyGateDecision"] = None) -> None:
        super().__init__(message)
        self.decision = decision


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyGateRefusalError(message)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_canonical_without_key(obj: Mapping[str, Any], omit_key: str) -> str:
    body = {k: v for k, v in obj.items() if k != omit_key}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(raw)


def _read_uleb128(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    done = False
    while not done:
        _require(pos < len(buf) and shift <= 35, "WASM_MALFORMED_ULEB128")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        done = (b & 0x80) == 0
        shift += 7
    return val, pos


def _parse_single_wasm_export(buf: bytes, ep: int, sec_end: int) -> Tuple[str, int]:
    nlen, ep = _read_uleb128(buf, ep)
    _require(ep + nlen <= sec_end, "WASM_TRUNCATED_EXPORT_NAME")
    name = buf[ep : ep + nlen].decode("utf-8", errors="strict")
    ep += nlen
    _require(ep < sec_end, "WASM_TRUNCATED_EXPORT_DESC")
    _kind = buf[ep]
    _idx, ep = _read_uleb128(buf, ep + 1)
    return name, ep


def _parse_wasm_export_section(buf: bytes, start: int, sec_end: int) -> List[str]:
    count, ep = _read_uleb128(buf, start)
    exports: List[str] = []
    for _ in range(count):
        name, ep = _parse_single_wasm_export(buf, ep, sec_end)
        exports.append(name)
    return exports


def _step_wasm_section(
    buf: bytes, pos: int, exports: List[str]
) -> Tuple[int, bool]:
    sec_id = buf[pos]
    sec_len, body_start = _read_uleb128(buf, pos + 1)
    sec_end = body_start + sec_len
    _require(sec_end <= len(buf), "WASM_TRUNCATED_SECTION")
    if sec_id == 7:
        exports.extend(_parse_wasm_export_section(buf, body_start, sec_end))
    return sec_end, (sec_id == 2)


def parse_wasm_sections_strict(wasm_bytes: bytes) -> Dict[str, Any]:
    """
    Fail-closed WebAssembly 1.0 binary section parser.
    Verifies header magic/version, checks absence of Import section (`id == 2`),
    and enumerates exported symbols (`id == 7`).
    """
    _require(
        len(wasm_bytes) >= 8 and wasm_bytes[:8] == b"\x00asm\x01\x00\x00\x00",
        "WASM_INVALID_HEADER: missing \\x00asm v1 magic",
    )
    pos = 8
    has_import_section = False
    exports: List[str] = []
    while pos < len(wasm_bytes):
        pos, is_import = _step_wasm_section(wasm_bytes, pos, exports)
        has_import_section = has_import_section or is_import
    return {
        "wasm_bytes": len(wasm_bytes),
        "wasm_sha256": _sha256_bytes(wasm_bytes),
        "has_import_section": has_import_section,
        "exports": exports,
    }


def _reject_duplicate_json_keys(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        _require(k not in out, f"POLICY_PARAMS_DUPLICATE_KEY: duplicate JSON key {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise PolicyGateRefusalError(f"POLICY_PARAMS_NON_FINITE_CONSTANT: {token!r}")


def _parse_params_json_dict(parameters_bytes: bytes) -> Dict[str, Any]:
    try:
        parsed = json.loads(
            parameters_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except PolicyGateRefusalError:
        raise
    except Exception as exc:
        raise PolicyGateRefusalError(f"POLICY_PARAMS_INVALID_JSON: {exc}") from exc
    _require(
        isinstance(parsed, dict),
        "POLICY_PARAMS_NOT_OBJECT: parameters_bytes must be a JSON object",
    )
    return parsed


def _select_raw_policy_values(
    parsed: Mapping[str, Any], input_names: Sequence[str]
) -> List[Any]:
    if "policy_inputs" in parsed:
        shadowed = [k for k in input_names if k in parsed]
        _require(
            not shadowed,
            f"POLICY_INPUTS_SHADOWING_FORBIDDEN: cannot supply both 'policy_inputs' and named keys {shadowed}",
        )
        pi = parsed["policy_inputs"]
        _require(
            isinstance(pi, list) and len(pi) == len(input_names),
            f"POLICY_INPUTS_ARITY_MISMATCH: expected {len(input_names)} values in policy_inputs",
        )
        return list(pi)
    missing = [k for k in input_names if k not in parsed]
    _require(
        not missing,
        f"POLICY_PARAMS_MISSING_KEYS: missing {missing} (and no policy_inputs list)",
    )
    return [parsed[k] for k in input_names]


def _coerce_finite_float(name: str, val: Any) -> float:
    _require(
        not isinstance(val, bool) and isinstance(val, (int, float)),
        f"POLICY_PARAM_INVALID_TYPE: '{name}' must be finite real number, got {type(val).__name__}",
    )
    vf = float(val)
    _require(math.isfinite(vf), f"POLICY_PARAM_NON_FINITE: '{name}'={val!r}")
    return vf


def _extract_policy_inputs(
    parameters_bytes: bytes,
    input_names: Sequence[str],
) -> List[float]:
    """
    Parse canonical JSON ``parameters_bytes`` into finite numeric inputs matching
    the compiled kernel's expected arity. Strictly rejects booleans, NaN, Inf,
    missing fields, or wrong arity.
    """
    parsed = _parse_params_json_dict(parameters_bytes)
    raw_vals = _select_raw_policy_values(parsed, input_names)
    return [_coerce_finite_float(name, val) for name, val in zip(input_names, raw_vals)]


def _clamp_q16_word(vf: float) -> int:
    _require(math.isfinite(vf), f"POLICY_PARAM_NON_FINITE: {vf!r}")
    if vf >= _Q16_MAX_FLOAT:
        return _Q16_MAX_INT
    if vf <= _Q16_MIN_FLOAT:
        return _Q16_MIN_INT
    q = int(round(vf * Q16_ONE))
    return max(_Q16_MIN_INT, min(_Q16_MAX_INT, q))


def _quantize_q16_strict(values: Sequence[float]) -> List[int]:
    return [_clamp_q16_word(vf) for vf in values]


def _extract_certified_bounds(art: Mapping[str, Any]) -> Optional[Tuple[float, float]]:
    raw_bounds = art.get("bounds")
    if raw_bounds is None:
        return None
    _require(
        isinstance(raw_bounds, list) and len(raw_bounds) == 2,
        f"MODULE_INVALID_BOUNDS: {raw_bounds!r}",
    )
    lo = _coerce_finite_float("bounds[0]", raw_bounds[0])
    hi = _coerce_finite_float("bounds[1]", raw_bounds[1])
    _require(lo < hi, f"MODULE_INVALID_BOUNDS_ORDER: [{lo}, {hi}]")
    return (lo, hi)


def _any_value_outside_bounds(
    values: Sequence[float], bounds: Optional[Tuple[float, float]]
) -> bool:
    if bounds is None:
        return False
    lo, hi = bounds
    return any(vf < lo or vf > hi for vf in values)


def _load_wasm_bytes(
    wasm_bytes: Optional[bytes], wasm_path: Optional[Path]
) -> bytes:
    if wasm_bytes is not None:
        return bytes(wasm_bytes)
    _require(wasm_path is not None, "Must supply either wasm_path or wasm_bytes")
    assert wasm_path is not None
    _require(wasm_path.is_file(), f"WASM_FILE_MISSING: {wasm_path}")
    return wasm_path.read_bytes()


def _load_json_mapping(
    obj: Optional[Mapping[str, Any]],
    path: Optional[Union[Path, str]],
    missing_code: str,
    arg_label: str,
) -> Dict[str, Any]:
    if obj is not None:
        return dict(obj)
    _require(path is not None, f"Must supply {arg_label} or {arg_label}_path")
    assert path is not None
    fp = Path(path)
    _require(fp.is_file(), f"{missing_code}: {fp}")
    return json.loads(fp.read_text(encoding="utf-8"))


def _verify_bundle_and_suite_digests(
    bundle: Mapping[str, Any],
    suite: Mapping[str, Any],
    expected_bundle_sha256: Optional[str],
) -> Tuple[str, str]:
    claimed_bundle_sha = str(bundle.get("bundle_sha256", ""))
    recomputed_bundle_sha = _sha256_canonical_without_key(bundle, "bundle_sha256")
    _require(
        bool(claimed_bundle_sha) and claimed_bundle_sha == recomputed_bundle_sha,
        f"PROVENANCE_BUNDLE_TAMPERED: digest mismatch ({claimed_bundle_sha[:12]} != {recomputed_bundle_sha[:12]})",
    )
    _require(
        expected_bundle_sha256 is None or claimed_bundle_sha == expected_bundle_sha256,
        f"PROVENANCE_BUNDLE_UNPINNED: {claimed_bundle_sha[:12]} != pinned {str(expected_bundle_sha256)[:12]}",
    )
    claimed_suite_sha = str(suite.get("suite_sha256", ""))
    recomputed_suite_sha = _sha256_canonical_without_key(suite, "suite_sha256")
    _require(
        bool(claimed_suite_sha) and claimed_suite_sha == recomputed_suite_sha,
        "SUITE_RECEIPT_TAMPERED: suite_sha256 mismatch",
    )
    _require(
        bundle.get("eml_suite_sha256") == claimed_suite_sha,
        "PROVENANCE_SUITE_CHAIN_BROKEN: bundle.eml_suite_sha256 != suite.suite_sha256",
    )
    _require(
        bundle.get("verdict") == "ADMITTED" and bool(bundle.get("all_shipped_modules_admitted")),
        f"PROVENANCE_BUNDLE_NOT_ADMITTED: verdict={bundle.get('verdict')!r}",
    )
    _require(
        bool(bundle.get("hostile_rogue_binary_refused")),
        "PROVENANCE_ROGUE_SELFTEST_UNVERIFIED",
    )
    return claimed_bundle_sha, claimed_suite_sha


def _verify_rea_evidence_ids(rea_ids: Mapping[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rk in ("obj_symbols", "obj_disassemble", "obj_file_headers", "linked_pe_artifact"):
        ev = rea_ids.get(rk)
        _require(isinstance(ev, str) and ev.startswith("ev_"), f"MISSING_REA_EVIDENCE_ID: {rk}")
        out[rk] = str(ev)
    return out


def _verify_module_provenance(
    bundle: Mapping[str, Any],
    suite: Mapping[str, Any],
    artifact_filename: str,
) -> Dict[str, Any]:
    mv = bundle.get("module_verdicts", {}).get(artifact_filename)
    art = suite.get("artifacts", {}).get(artifact_filename)
    _require(
        isinstance(mv, dict) and isinstance(art, dict),
        f"ARTIFACT_NOT_IN_PROVENANCE_BUNDLE: {artifact_filename}",
    )
    assert isinstance(mv, dict) and isinstance(art, dict)
    _require(mv.get("verdict") == "ADMITTED", f"MODULE_PROVENANCE_REFUSED: {mv.get('refusal_reasons')}")
    _require(
        not mv.get("undefined_external_symbols"),
        f"MODULE_HAS_EXTERNAL_IMPORTS: {mv.get('undefined_external_symbols')}",
    )
    _require(
        mv.get("text_relocations") == 0 and mv.get("call_instruction_count") == 0,
        "MODULE_BINARY_HAS_RELOCATIONS_OR_CALLS",
    )
    _require(bool(mv.get("wasm_zero_imports")), "MODULE_PROVENANCE_MISSING_WASM_ZERO_IMPORTS")
    _require(
        bool(art.get("all_gates_pass"))
        and bool(art.get("concrete_backend_holonomy", {}).get("exact_zero_holonomy")),
        "MODULE_CROSS_TARGET_HOLONOMY_NOT_ZERO",
    )
    module_name = str(mv["module_name"])
    _require(
        bool(_MODULE_IDENT_RE.fullmatch(module_name)),
        f"INVALID_MODULE_NAME: {module_name!r}",
    )
    sym_key = f"{module_name}_run"
    booked_sym = mv.get("booked_symbol_receipts", {}).get(sym_key)
    _require(
        isinstance(booked_sym, dict)
        and booked_sym.get("origin") == "ast"
        and bool(booked_sym.get("source_location")),
        f"MISSING_GRAPHIFY_EXTRACTED_RECEIPT: {sym_key}",
    )
    rea_ids = _verify_rea_evidence_ids(mv.get("rea_evidence_ids", {}))
    bounds = _extract_certified_bounds(art)
    return {
        "module_name": module_name,
        "sym_key": sym_key,
        "obj_sha256": str(mv["obj_sha256"]),
        "sealed_wasm_sha": str(art.get("artifact_sha256", {}).get("wasm", "")),
        "rea_ids": rea_ids,
        "graphify_source_file": str(booked_sym["source_file"]),
        "graphify_source_location": str(booked_sym["source_location"]),
        "input_bounds": bounds,
    }


def _verify_wasm_binary_lock(
    raw_wasm: bytes,
    sym_key: str,
    sealed_wasm_sha: str,
    expected_wasm_sha256: Optional[str],
) -> str:
    wasm_meta = parse_wasm_sections_strict(raw_wasm)
    _require(
        not wasm_meta["has_import_section"],
        "WASM_IMPORT_SECTION_PRESENT: host imports forbidden",
    )
    required_exports = (sym_key, "workspace", "offset_Inputs", "offset_MarginOut", "offset_GateCode")
    missing_exp = [e for e in required_exports if e not in wasm_meta["exports"]]
    _require(not missing_exp, f"WASM_MISSING_REQUIRED_EXPORTS: {missing_exp}")
    actual_sha = str(wasm_meta["wasm_sha256"])
    _require(
        actual_sha == sealed_wasm_sha,
        f"WASM_SHA256_MISMATCH: loaded {actual_sha[:12]} != sealed {sealed_wasm_sha[:12]}",
    )
    _require(
        expected_wasm_sha256 is None or actual_sha == expected_wasm_sha256,
        f"WASM_SHA256_UNPINNED: {actual_sha[:12]} != pinned {str(expected_wasm_sha256)[:12]}",
    )
    return actual_sha


def _assert_disk_wasm_unchanged(wasm_path: Path, locked_sha256: str) -> None:
    _require(wasm_path.is_file(), f"WASM_FILE_DISAPPEARED: {wasm_path}")
    on_disk_sha = _sha256_bytes(wasm_path.read_bytes())
    _require(
        on_disk_sha == locked_sha256,
        f"WASM_ON_DISK_TAMPERED: {on_disk_sha[:12]} != locked {locked_sha256[:12]}",
    )


@dataclass(frozen=True)
class PolicyGateDecision:
    admitted: bool
    gate_code: int
    gate_name: str
    margin_q16: int
    margin_float: float
    inputs_q16: Tuple[int, ...]
    artifact_filename: str
    module_name: str
    wasm_sha256: str
    obj_sha256: str
    bundle_sha256: str
    suite_sha256: str
    rea_obj_symbols_evidence_id: str
    rea_obj_disasm_evidence_id: str
    rea_linked_pe_evidence_id: str
    graphify_source_file: str
    graphify_source_location: str
    parameters_sha256: str
    decision_sha256: str

    def to_ledger_dict(self) -> Dict[str, Any]:
        return {
            "admitted": self.admitted,
            "gate_code": self.gate_code,
            "gate_name": self.gate_name,
            "margin_q16": self.margin_q16,
            "margin_float": self.margin_float,
            "inputs_q16": list(self.inputs_q16),
            "artifact_filename": self.artifact_filename,
            "module_name": self.module_name,
            "wasm_sha256": self.wasm_sha256,
            "obj_sha256": self.obj_sha256,
            "bundle_sha256": self.bundle_sha256,
            "suite_sha256": self.suite_sha256,
            "rea_obj_symbols_evidence_id": self.rea_obj_symbols_evidence_id,
            "rea_obj_disasm_evidence_id": self.rea_obj_disasm_evidence_id,
            "rea_linked_pe_evidence_id": self.rea_linked_pe_evidence_id,
            "graphify_source_file": self.graphify_source_file,
            "graphify_source_location": self.graphify_source_location,
            "parameters_sha256": self.parameters_sha256,
            "decision_sha256": self.decision_sha256,
        }


class CompiledWasmPolicyGate:
    """
    Fail-closed compiled WebAssembly policy gate verified by `graphify` AST +
    `rea@6.7.0` binary evidence (`UND=0`, `nreloc=0`, `0 calls`, `0 WASM imports`).
    """

    def __init__(
        self,
        *,
        wasm_path: Optional[Union[Path, str]] = None,
        wasm_bytes: Optional[bytes] = None,
        provenance_bundle_path: Optional[Union[Path, str]] = None,
        provenance_bundle: Optional[Mapping[str, Any]] = None,
        suite_receipt_path: Optional[Union[Path, str]] = None,
        suite_receipt: Optional[Mapping[str, Any]] = None,
        artifact_filename: str = "verified_queue_bound.json",
        input_names: Sequence[str] = ("p95_rho", "std_rho"),
        expected_wasm_sha256: Optional[str] = None,
        expected_bundle_sha256: Optional[str] = None,
        node_bin: Optional[str] = None,
    ) -> None:
        resolved_node = node_bin or shutil.which("node")
        _require(
            bool(resolved_node),
            "NODE_RUNTIME_MISSING: Node.js V8 required for compiled WASM policy gate",
        )
        assert resolved_node is not None
        self._node_bin = resolved_node

        self.artifact_filename = str(artifact_filename)
        self.input_names = tuple(str(x) for x in input_names)
        _require(bool(self.input_names), "input_names must be non-empty")

        self._wasm_path = Path(wasm_path) if wasm_path is not None else None
        raw_wasm = _load_wasm_bytes(wasm_bytes, self._wasm_path)
        bundle = _load_json_mapping(
            provenance_bundle, provenance_bundle_path, "PROVENANCE_BUNDLE_MISSING", "provenance_bundle"
        )
        suite = _load_json_mapping(
            suite_receipt, suite_receipt_path, "SUITE_RECEIPT_MISSING", "suite_receipt"
        )
        claimed_bundle_sha, claimed_suite_sha = _verify_bundle_and_suite_digests(
            bundle, suite, expected_bundle_sha256
        )
        prov = _verify_module_provenance(bundle, suite, self.artifact_filename)
        wasm_sha = _verify_wasm_binary_lock(
            raw_wasm, prov["sym_key"], prov["sealed_wasm_sha"], expected_wasm_sha256
        )

        self.module_name = str(prov["module_name"])
        self.wasm_bytes = raw_wasm
        self.wasm_sha256 = wasm_sha
        self.obj_sha256 = str(prov["obj_sha256"])
        self.bundle_sha256 = claimed_bundle_sha
        self.suite_sha256 = claimed_suite_sha
        rea_ids = prov["rea_ids"]
        self.rea_obj_symbols_evidence_id = str(rea_ids["obj_symbols"])
        self.rea_obj_disasm_evidence_id = str(rea_ids["obj_disassemble"])
        self.rea_linked_pe_evidence_id = str(rea_ids["linked_pe_artifact"])
        self.graphify_source_file = str(prov["graphify_source_file"])
        self.graphify_source_location = str(prov["graphify_source_location"])
        self.input_bounds: Optional[Tuple[float, float]] = prov["input_bounds"]

    @classmethod
    def load_default_queue_gate(
        cls,
        artifacts_dir: Optional[Union[Path, str]] = None,
        *,
        expected_wasm_sha256: Optional[str] = PINNED_QUEUE_GATE_WASM_SHA256,
        expected_bundle_sha256: Optional[str] = PINNED_PROVENANCE_BUNDLE_SHA256,
    ) -> "CompiledWasmPolicyGate":
        root = Path(artifacts_dir) if artifacts_dir is not None else DEFAULT_POLICY_ARTIFACTS_DIR
        pinned_wasm = expected_wasm_sha256 or PINNED_QUEUE_GATE_WASM_SHA256
        pinned_bundle = expected_bundle_sha256 or PINNED_PROVENANCE_BUNDLE_SHA256
        return cls(
            wasm_path=root / "EMLQueueGate.wasm",
            provenance_bundle_path=root / "sofia_provenance_bundle.json",
            suite_receipt_path=root / "eml_all5_suite_receipt.json",
            artifact_filename="verified_queue_bound.json",
            input_names=("p95_rho", "std_rho"),
            expected_wasm_sha256=pinned_wasm,
            expected_bundle_sha256=pinned_bundle,
        )

    @classmethod
    def load_default_bayes_1pl_gate(
        cls,
        artifacts_dir: Optional[Union[Path, str]] = None,
        *,
        expected_wasm_sha256: Optional[str] = PINNED_BAYES_1PL_WASM_SHA256,
        expected_bundle_sha256: Optional[str] = PINNED_PROVENANCE_BUNDLE_SHA256,
    ) -> "CompiledWasmPolicyGate":
        root = Path(artifacts_dir) if artifacts_dir is not None else DEFAULT_POLICY_ARTIFACTS_DIR
        pinned_wasm = expected_wasm_sha256 or PINNED_BAYES_1PL_WASM_SHA256
        pinned_bundle = expected_bundle_sha256 or PINNED_PROVENANCE_BUNDLE_SHA256
        return cls(
            wasm_path=root / "EMLBayes1PLNegLogPost.wasm",
            provenance_bundle_path=root / "sofia_provenance_bundle.json",
            suite_receipt_path=root / "eml_all5_suite_receipt.json",
            artifact_filename="bayes_1pl_neg_logpost_eml.json",
            input_names=("th", "y"),
            expected_wasm_sha256=pinned_wasm,
            expected_bundle_sha256=pinned_bundle,
        )

    def summary(self) -> Dict[str, Any]:
        return {
            "artifact_filename": self.artifact_filename,
            "module_name": self.module_name,
            "wasm_bytes": len(self.wasm_bytes),
            "wasm_sha256": self.wasm_sha256,
            "obj_sha256": self.obj_sha256,
            "bundle_sha256": self.bundle_sha256,
            "suite_sha256": self.suite_sha256,
            "rea_obj_symbols_evidence_id": self.rea_obj_symbols_evidence_id,
            "graphify_source": f"{self.graphify_source_file}:{self.graphify_source_location}",
            "wasm_zero_imports": True,
        }

    def _check_disk_not_swapped(self) -> None:
        if self._wasm_path is not None:
            _assert_disk_wasm_unchanged(self._wasm_path, self.wasm_sha256)

    def _exec_wasm_q16(self, inputs_q16: Sequence[int]) -> Tuple[int, int]:
        self._check_disk_not_swapped()
        wasm_hex = self.wasm_bytes.hex()
        in_json = json.dumps([int(v) for v in inputs_q16])
        run_key = json.dumps(f"{self.module_name}_run")
        js = (
            "(async () => {"
            f'  const bytes = Buffer.from("{wasm_hex}", "hex");'
            "  const { instance } = await WebAssembly.instantiate(bytes, {});"
            "  const ex = instance.exports;"
            "  const buf = ex.workspace.buffer;"
            f"  const vals = {in_json};"
            "  const inOff = Number(ex.offset_Inputs.value);"
            "  const mOff = Number(ex.offset_MarginOut.value);"
            "  const gOff = Number(ex.offset_GateCode.value);"
            "  const inView = new Int32Array(buf, inOff, vals.length);"
            "  for (let i = 0; i < vals.length; i++) inView[i] = vals[i];"
            f"  ex[{run_key}]();"
            "  const margin = new Int32Array(buf, mOff, 1)[0];"
            "  const gate = new Int32Array(buf, gOff, 1)[0];"
            '  process.stdout.write(JSON.stringify({margin, gate}));'
            "})().catch(e => { console.error(e); process.exit(1); });"
        )
        proc = subprocess.run(
            [self._node_bin, "-e", js],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        _require(proc.returncode == 0, f"WASM_EXECUTION_FAILED: {proc.stderr.strip()}")
        res = json.loads(proc.stdout)
        return int(res["gate"]), int(res["margin"])

    def evaluate_parameters(self, parameters_bytes: bytes) -> PolicyGateDecision:
        _require(isinstance(parameters_bytes, (bytes, bytearray)), "POLICY_PARAMS_MUST_BE_BYTES")
        params_raw = bytes(parameters_bytes)
        params_sha = _sha256_bytes(params_raw)
        vals = _extract_policy_inputs(params_raw, self.input_names)
        inputs_q16 = tuple(_quantize_q16_strict(vals))
        self._check_disk_not_swapped()
        if _any_value_outside_bounds(vals, self.input_bounds):
            gate_code, margin_q16 = GATE_QUARANTINE_OOD, 0
        else:
            gate_code, margin_q16 = self._exec_wasm_q16(inputs_q16)
        _require(gate_code in GATE_NAMES, f"WASM_INVALID_GATE_CODE: {gate_code}")

        admitted = gate_code == GATE_PASS_STABLE
        gate_name = GATE_NAMES[gate_code]
        margin_float = margin_q16 / float(Q16_ONE)

        dec_payload = {
            "admitted": admitted,
            "gate_code": gate_code,
            "margin_q16": margin_q16,
            "inputs_q16": list(inputs_q16),
            "module_name": self.module_name,
            "wasm_sha256": self.wasm_sha256,
            "bundle_sha256": self.bundle_sha256,
            "parameters_sha256": params_sha,
        }
        decision_sha = _sha256_bytes(
            json.dumps(dec_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        return PolicyGateDecision(
            admitted=admitted,
            gate_code=gate_code,
            gate_name=gate_name,
            margin_q16=margin_q16,
            margin_float=margin_float,
            inputs_q16=inputs_q16,
            artifact_filename=self.artifact_filename,
            module_name=self.module_name,
            wasm_sha256=self.wasm_sha256,
            obj_sha256=self.obj_sha256,
            bundle_sha256=self.bundle_sha256,
            suite_sha256=self.suite_sha256,
            rea_obj_symbols_evidence_id=self.rea_obj_symbols_evidence_id,
            rea_obj_disasm_evidence_id=self.rea_obj_disasm_evidence_id,
            rea_linked_pe_evidence_id=self.rea_linked_pe_evidence_id,
            graphify_source_file=self.graphify_source_file,
            graphify_source_location=self.graphify_source_location,
            parameters_sha256=params_sha,
            decision_sha256=decision_sha,
        )

    def require_admitted(self, parameters_bytes: bytes) -> PolicyGateDecision:
        decision = self.evaluate_parameters(parameters_bytes)
        if not decision.admitted:
            raise PolicyGateRefusalError(
                f"Compiled WASM policy gate '{self.module_name}' REFUSED action: "
                f"{decision.gate_name} (code={decision.gate_code}, margin={decision.margin_float:.6f}, "
                f"wasm_sha256={self.wasm_sha256[:12]}, rea={self.rea_obj_symbols_evidence_id[:16]})",
                decision=decision,
            )
        return decision
