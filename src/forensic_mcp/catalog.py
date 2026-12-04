"""Static, versioned, immutable catalog of pre-approved forensic scripts (RF5)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Mapping

from forensic_mcp.adapters.tsk import TSKAdapter, validate_inode_format
from forensic_mcp.evidence import open_evidence_readonly
from forensic_mcp.models import (
    CatalogScriptResult,
    ForensicToolError,
    Provenance,
    new_rpc_call_id,
    utc_now_iso,
)
from forensic_mcp.tools.metadata import get_cached_or_compute_image_hash

DEFAULT_ALLOWED_BINARIES: frozenset[str] = frozenset(
    {"mmls", "file", "strings", "evtinfo", "evtexport"}
)

_SCRIPT_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_PARAM_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_EXACT_PLACEHOLDER_RE = re.compile(r"^\{([a-z][a-z0-9_]*)\}$")
_BUILTIN_PLACEHOLDERS = frozenset({"image_path", "partition_offset", "materialized_file"})
_ALLOWED_PARAM_TYPES = frozenset({"inode", "integer", "enum"})


@dataclass(frozen=True)
class CatalogParamSpec:
    """Typed parameter specification for a catalog script."""

    name: str
    type: Literal["inode", "integer", "enum"]
    required: bool
    default: int | str | None = None
    allowed: tuple[int, ...] = ()
    values: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))


@dataclass(frozen=True)
class CatalogScriptEntry:
    """Immutable definition of one pre-approved script in the catalog."""

    id: str
    version: str
    description: str
    params: tuple[CatalogParamSpec, ...]
    argv: tuple[str, ...]
    materialize: str | None = None
    timeout_seconds: int = 30
    max_output_bytes: int = 65536
    max_output_lines: int = 100


@dataclass(frozen=True)
class Catalog:
    """Immutable, SHA-256-fingerprinted catalog loaded once at server startup."""

    catalog_version: str
    catalog_sha256: str
    scripts: Mapping[str, CatalogScriptEntry]
    ordered_ids: tuple[str, ...]

    def describe_for_tool(self) -> str:
        """Build a compact runtime description listing all pre-approved scripts."""
        parts: list[str] = []
        for sid in self.ordered_ids:
            entry = self.scripts[sid]
            param_bits: list[str] = []
            for p in entry.params:
                if p.type == "integer":
                    opts = ",".join(str(v) for v in p.allowed)
                    param_bits.append(f"{p.name}∈{{{opts}}}")
                elif p.type == "enum":
                    opts = ",".join(p.values.keys())
                    param_bits.append(f"{p.name}∈{{{opts}}}")
                else:
                    param_bits.append(p.name)
            parts.append(f"{sid}({', '.join(param_bits)})")
        return (
            "Run ONE pre-approved script from the static, versioned catalog; "
            "no free-form commands. Scripts: " + "; ".join(parts) + "."
        )


@dataclass(frozen=True)
class CatalogExecutionOutput:
    """Internal execution output carrying both the capped MCP result and full captured lines."""

    result: CatalogScriptResult
    full_stdout_lines: list[str]


def _parse_param_spec(raw: Any, script_id: str) -> CatalogParamSpec:
    if not isinstance(raw, dict):
        raise ValueError(f"Script '{script_id}': param entry must be an object.")

    name = raw.get("name")
    if not isinstance(name, str) or not _PARAM_NAME_RE.match(name):
        raise ValueError(f"Script '{script_id}': invalid param name {name!r}.")

    ptype = raw.get("type")
    if ptype not in _ALLOWED_PARAM_TYPES:
        raise ValueError(
            f"Script '{script_id}', param '{name}': unsupported type {ptype!r}; "
            f"allowed types are {sorted(_ALLOWED_PARAM_TYPES)}."
        )

    required = raw.get("required")
    if not isinstance(required, bool):
        raise ValueError(f"Script '{script_id}', param '{name}': 'required' must be boolean.")

    default = raw.get("default")
    allowed: tuple[int, ...] = ()
    values: Mapping[str, str] = MappingProxyType({})

    if ptype == "integer":
        raw_allowed = raw.get("allowed")
        if not isinstance(raw_allowed, list) or not raw_allowed:
            raise ValueError(
                f"Script '{script_id}', param '{name}': integer param requires non-empty 'allowed' list."
            )
        for item in raw_allowed:
            if not isinstance(item, int) or isinstance(item, bool):
                raise ValueError(
                    f"Script '{script_id}', param '{name}': 'allowed' items must be integers."
                )
        allowed = tuple(raw_allowed)
        if default is not None:
            if not isinstance(default, int) or isinstance(default, bool) or default not in allowed:
                raise ValueError(
                    f"Script '{script_id}', param '{name}': invalid integer default {default!r}."
                )
    elif ptype == "enum":
        raw_values = raw.get("values")
        if not isinstance(raw_values, dict) or not raw_values:
            raise ValueError(
                f"Script '{script_id}', param '{name}': enum param requires non-empty 'values' object."
            )
        clean_values: dict[str, str] = {}
        for k, v in raw_values.items():
            if not isinstance(k, str) or not k or not isinstance(v, str) or not v:
                raise ValueError(
                    f"Script '{script_id}', param '{name}': enum values must map non-empty strings."
                )
            clean_values[k] = v
        values = MappingProxyType(clean_values)
        if default is not None:
            if not isinstance(default, str) or default not in values:
                raise ValueError(
                    f"Script '{script_id}', param '{name}': invalid enum default {default!r}."
                )
    else:
        if default is not None:
            if not isinstance(default, (str, int)) or isinstance(default, bool):
                raise ValueError(
                    f"Script '{script_id}', param '{name}': invalid inode default {default!r}."
                )
            validate_inode_format(default, param_name=name)

    return CatalogParamSpec(
        name=name,
        type=ptype,
        required=required,
        default=default,
        allowed=allowed,
        values=values,
    )


def load_catalog(
    path: Path,
    *,
    allowed_binaries: frozenset[str] = DEFAULT_ALLOWED_BINARIES,
) -> Catalog:
    """Load, strictly validate, and freeze the static script catalog JSON file."""
    raw_bytes = path.read_bytes()
    catalog_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Catalog root must be a JSON object.")

    catalog_version = data.get("catalog_version")
    if not isinstance(catalog_version, str) or not _SEMVER_RE.match(catalog_version):
        raise ValueError(f"Invalid catalog_version: {catalog_version!r}.")

    raw_scripts = data.get("scripts")
    if not isinstance(raw_scripts, list) or not raw_scripts:
        raise ValueError("Catalog 'scripts' must be a non-empty list.")

    scripts: dict[str, CatalogScriptEntry] = {}
    ordered_ids: list[str] = []

    for item in raw_scripts:
        if not isinstance(item, dict):
            raise ValueError("Each catalog script entry must be a JSON object.")

        sid = item.get("id")
        if not isinstance(sid, str) or not _SCRIPT_ID_RE.match(sid):
            raise ValueError(f"Invalid script id: {sid!r}.")
        if sid in scripts:
            raise ValueError(f"Duplicate script id in catalog: '{sid}'.")

        version = item.get("version")
        if not isinstance(version, str) or not _SEMVER_RE.match(version):
            raise ValueError(f"Script '{sid}': invalid semver version {version!r}.")

        description = item.get("description")
        if not isinstance(description, str) or not description.strip():
            raise ValueError(f"Script '{sid}': description must be a non-empty string.")

        raw_params = item.get("params")
        if not isinstance(raw_params, list):
            raise ValueError(f"Script '{sid}': 'params' must be a list.")

        params_list: list[CatalogParamSpec] = []
        param_by_name: dict[str, CatalogParamSpec] = {}
        for rp in raw_params:
            spec = _parse_param_spec(rp, sid)
            if spec.name in param_by_name:
                raise ValueError(f"Script '{sid}': duplicate param name '{spec.name}'.")
            params_list.append(spec)
            param_by_name[spec.name] = spec

        materialize = item.get("materialize")
        if materialize is not None:
            if not isinstance(materialize, str) or materialize not in param_by_name:
                raise ValueError(
                    f"Script '{sid}': 'materialize' ({materialize!r}) must name a declared param."
                )
            if param_by_name[materialize].type != "inode":
                raise ValueError(
                    f"Script '{sid}': 'materialize' param '{materialize}' must have type 'inode'."
                )

        raw_argv = item.get("argv")
        if not isinstance(raw_argv, list) or not raw_argv:
            raise ValueError(f"Script '{sid}': 'argv' must be a non-empty list of strings.")
        for tok in raw_argv:
            if not isinstance(tok, str) or not tok:
                raise ValueError(f"Script '{sid}': every argv token must be a non-empty string.")

        binary = raw_argv[0]
        if binary not in allowed_binaries:
            raise ValueError(
                f"Script '{sid}': binary '{binary}' is not in allowed_binaries."
            )

        valid_placeholders = _BUILTIN_PLACEHOLDERS | set(param_by_name.keys())
        uses_materialized = False
        for tok in raw_argv:
            if "{" in tok or "}" in tok:
                m = _EXACT_PLACEHOLDER_RE.match(tok)
                if not m:
                    raise ValueError(
                        f"Script '{sid}': argv token {tok!r} contains partial or malformed braces."
                    )
                ph = m.group(1)
                if ph not in valid_placeholders:
                    raise ValueError(
                        f"Script '{sid}': unknown placeholder '{{{ph}}}' in argv."
                    )
                if ph == "materialized_file":
                    uses_materialized = True

        if uses_materialized and materialize is None:
            raise ValueError(
                f"Script '{sid}': argv uses '{{materialized_file}}' without 'materialize' field."
            )

        timeout_seconds = item.get("timeout_seconds", 30)
        if (
            not isinstance(timeout_seconds, int)
            or isinstance(timeout_seconds, bool)
            or not (1 <= timeout_seconds <= 60)
        ):
            raise ValueError(f"Script '{sid}': invalid timeout_seconds {timeout_seconds!r}.")

        max_output_bytes = item.get("max_output_bytes", 65536)
        if (
            not isinstance(max_output_bytes, int)
            or isinstance(max_output_bytes, bool)
            or max_output_bytes < 1
        ):
            raise ValueError(f"Script '{sid}': invalid max_output_bytes {max_output_bytes!r}.")

        max_output_lines = item.get("max_output_lines", 100)
        if (
            not isinstance(max_output_lines, int)
            or isinstance(max_output_lines, bool)
            or max_output_lines < 1
        ):
            raise ValueError(f"Script '{sid}': invalid max_output_lines {max_output_lines!r}.")

        scripts[sid] = CatalogScriptEntry(
            id=sid,
            version=version,
            description=description.strip(),
            params=tuple(params_list),
            argv=tuple(raw_argv),
            materialize=materialize,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            max_output_lines=max_output_lines,
        )
        ordered_ids.append(sid)

    return Catalog(
        catalog_version=catalog_version,
        catalog_sha256=catalog_sha256,
        scripts=MappingProxyType(scripts),
        ordered_ids=tuple(ordered_ids),
    )


def validate_params(
    entry: CatalogScriptEntry,
    params: dict[str, Any] | None,
    *,
    rpc_call_id: str = "",
) -> tuple[dict[str, str], str | None]:
    """Validate and coerce typed script parameters before spawning any subprocess."""
    if params is None:
        raw: dict[str, Any] = {}
    elif isinstance(params, dict):
        raw = params
    else:
        raise ForensicToolError(
            code="INVALID_INPUT",
            message="Parameter 'params' must be a JSON object or null.",
            rpc_call_id=rpc_call_id,
        )

    declared_names = {p.name for p in entry.params}
    unknown = sorted(set(raw.keys()) - declared_names)
    if unknown:
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=f"Unknown parameter(s) {unknown} for catalog script '{entry.id}'.",
            rpc_call_id=rpc_call_id,
        )

    resolved: dict[str, str] = {}
    artifact_inode: str | None = None

    for spec in entry.params:
        if spec.name not in raw or (raw[spec.name] is None and not spec.required):
            if spec.required:
                raise ForensicToolError(
                    code="INVALID_INPUT",
                    message=f"Missing required parameter '{spec.name}' for script '{entry.id}'.",
                    rpc_call_id=rpc_call_id,
                )
            if spec.default is None:
                raise ForensicToolError(
                    code="INVALID_INPUT",
                    message=f"Parameter '{spec.name}' has no default value for script '{entry.id}'.",
                    rpc_call_id=rpc_call_id,
                )
            val = spec.default
        else:
            val = raw[spec.name]

        if spec.type == "inode":
            if not isinstance(val, (str, int)) or isinstance(val, bool):
                raise ForensicToolError(
                    code="INVALID_INPUT",
                    message=f"Invalid parameter '{spec.name}': expected inode string or integer.",
                    rpc_call_id=rpc_call_id,
                )
            clean_inode = validate_inode_format(
                val, param_name=spec.name, rpc_call_id=rpc_call_id
            )
            resolved[spec.name] = clean_inode
            if entry.materialize == spec.name:
                artifact_inode = clean_inode
        elif spec.type == "integer":
            if not isinstance(val, int) or isinstance(val, bool):
                raise ForensicToolError(
                    code="INVALID_INPUT",
                    message=f"Invalid parameter '{spec.name}': expected integer, got {type(val).__name__}.",
                    rpc_call_id=rpc_call_id,
                )
            if val not in spec.allowed:
                raise ForensicToolError(
                    code="INVALID_INPUT",
                    message=(
                        f"Parameter '{spec.name}' value {val} is outside allowed set "
                        f"{list(spec.allowed)}."
                    ),
                    rpc_call_id=rpc_call_id,
                )
            resolved[spec.name] = str(val)
        elif spec.type == "enum":
            if not isinstance(val, str):
                raise ForensicToolError(
                    code="INVALID_INPUT",
                    message=f"Invalid parameter '{spec.name}': expected string enum key.",
                    rpc_call_id=rpc_call_id,
                )
            if val not in spec.values:
                raise ForensicToolError(
                    code="INVALID_INPUT",
                    message=(
                        f"Parameter '{spec.name}' value {val!r} is outside allowed set "
                        f"{list(spec.values.keys())}."
                    ),
                    rpc_call_id=rpc_call_id,
                )
            resolved[spec.name] = spec.values[val]

    return resolved, artifact_inode


def _first_nonempty_line(text: str, *, max_len: int = 200) -> str | None:
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "usage:" in line.lower():
            break
        if len(line) > max_len:
            return line[:max_len].rstrip() + "..."
        return line
    return None


def _ensure_dir_outside_evidence(
    dir_path: Path,
    *,
    evidence_root: Path | None,
    image_path: Path,
    rpc_call_id: str,
) -> None:
    resolved_dir = dir_path.resolve()
    forbidden_roots = [image_path.parent.resolve()]
    if evidence_root is not None:
        forbidden_roots.append(evidence_root.resolve())
    for root in forbidden_roots:
        if resolved_dir.is_relative_to(root):
            raise ForensicToolError(
                code="READ_ONLY_VIOLATION",
                message=(
                    f"Temporary materialization directory '{resolved_dir}' cannot reside "
                    f"inside evidence directory '{root}'."
                ),
                rpc_call_id=rpc_call_id,
            )


def run_catalog_script_execution(
    catalog: Catalog,
    *,
    script_id: str,
    params: dict[str, Any] | None,
    image_path: Path,
    case_id: str,
    source_id: str,
    partition_offset: int | None = None,
    source_hash: str | None = None,
    evidence_root: Path | None = None,
    tsk_adapter: TSKAdapter | None = None,
    rpc_call_id: str | None = None,
) -> CatalogExecutionOutput:
    """Validate and execute one pre-approved catalog script with shell=False and provenance."""
    call_id = rpc_call_id or new_rpc_call_id()

    if not isinstance(script_id, str) or script_id not in catalog.scripts:
        preview = str(script_id)[:64]
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=(
                f"Unknown catalog script_id '{preview}'. "
                f"Allowed scripts: {list(catalog.ordered_ids)}."
            ),
            rpc_call_id=call_id,
        )

    entry = catalog.scripts[script_id]
    resolved_params, artifact_inode = validate_params(entry, params, rpc_call_id=call_id)

    with open_evidence_readonly(image_path, "rb", rpc_call_id=call_id):
        pass

    adapter = tsk_adapter or TSKAdapter()

    needs_offset = (
        "{partition_offset}" in entry.argv or entry.materialize is not None
    )
    effective_offset: int | None = partition_offset
    if needs_offset and effective_offset is None:
        effective_offset = adapter.get_default_partition_offset(
            image_path, rpc_call_id=call_id
        )

    binary = entry.argv[0]
    if shutil.which(binary) is None:
        raise ForensicToolError(
            code="CATALOG_BINARY_NOT_FOUND",
            message=f"Catalog binary '{binary}' was not found in system PATH.",
            rpc_call_id=call_id,
        )

    artifact_sha256: str | None = None
    artifact_size_bytes: int | None = None
    timeout_s = min(entry.timeout_seconds, 60)

    def _run_with_materialized(materialized_file: Path | None, cwd: str | None) -> tuple[int, bytes, bytes]:
        argv: list[str] = []
        for tok in entry.argv:
            m = _EXACT_PLACEHOLDER_RE.match(tok)
            if not m:
                argv.append(tok)
                continue
            key = m.group(1)
            if key == "image_path":
                argv.append(str(image_path))
            elif key == "partition_offset":
                assert effective_offset is not None
                argv.append(str(effective_offset))
            elif key == "materialized_file":
                assert materialized_file is not None
                argv.append(str(materialized_file))
            else:
                argv.append(resolved_params[key])

        clean_env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"}

        with (
            tempfile.TemporaryFile(mode="w+b") as stdout_fh,
            tempfile.TemporaryFile(mode="w+b") as stderr_fh,
        ):
            try:
                proc = subprocess.Popen(
                    argv,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_fh,
                    stderr=stderr_fh,
                    env=clean_env,
                    cwd=cwd,
                )
            except FileNotFoundError:
                raise ForensicToolError(
                    code="CATALOG_BINARY_NOT_FOUND",
                    message=f"Catalog binary '{binary}' was not found.",
                    rpc_call_id=call_id,
                ) from None
            except Exception as exc:
                raise ForensicToolError(
                    code="CATALOG_EXECUTION_ERROR",
                    message=f"Unexpected error executing catalog script '{entry.id}': {exc}",
                    rpc_call_id=call_id,
                ) from exc

            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise ForensicToolError(
                    code="CATALOG_TIMEOUT",
                    message=(
                        f"Catalog script '{entry.id}' ({binary}) timed out after "
                        f"{timeout_s} seconds."
                    ),
                    rpc_call_id=call_id,
                ) from None

            stdout_fh.seek(0)
            raw_stdout = stdout_fh.read(entry.max_output_bytes + 1)
            stderr_fh.seek(0)
            raw_stderr = stderr_fh.read(4096)

        return proc.returncode, raw_stdout, raw_stderr

    if entry.materialize is not None:
        assert effective_offset is not None
        assert artifact_inode is not None
        with tempfile.TemporaryDirectory(prefix="forensic-mcp-") as tmpdir:
            tmpdir_path = Path(tmpdir)
            _ensure_dir_outside_evidence(
                tmpdir_path,
                evidence_root=evidence_root,
                image_path=image_path,
                rpc_call_id=call_id,
            )
            mat_path = tmpdir_path / "artifact.bin"
            artifact_size_bytes, artifact_sha256 = adapter.extract_inode_to_file(
                image_path,
                partition_offset=effective_offset,
                inode=artifact_inode,
                dest_path=mat_path,
                rpc_call_id=call_id,
            )
            returncode, raw_stdout, raw_stderr = _run_with_materialized(mat_path, tmpdir)
    else:
        returncode, raw_stdout, raw_stderr = _run_with_materialized(None, None)

    stderr_text = raw_stderr.decode("utf-8", errors="replace")
    stderr_excerpt = _first_nonempty_line(stderr_text)

    if returncode != 0:
        detail = stderr_excerpt or f"process exited with code {returncode}"
        raise ForensicToolError(
            code="CATALOG_EXECUTION_ERROR",
            message=f"Catalog script '{entry.id}' ({binary}) failed (exit {returncode}): {detail}",
            rpc_call_id=call_id,
        )

    bytes_truncated = len(raw_stdout) > entry.max_output_bytes
    if bytes_truncated:
        raw_stdout = raw_stdout[: entry.max_output_bytes]

    decoded = raw_stdout.decode("utf-8", errors="replace")
    full_lines = decoded.splitlines()
    total_lines = len(full_lines)
    shown_lines_list = full_lines[: entry.max_output_lines]
    truncated = bytes_truncated or (total_lines > len(shown_lines_list))

    argv_executed: list[str] = []
    for tok in entry.argv:
        m = _EXACT_PLACEHOLDER_RE.match(tok)
        if not m:
            argv_executed.append(tok)
            continue
        key = m.group(1)
        if key == "image_path":
            argv_executed.append(str(image_path))
        elif key == "partition_offset":
            argv_executed.append(str(effective_offset))
        elif key == "materialized_file":
            argv_executed.append(f"<materialized:inode:{artifact_inode}>")
        else:
            argv_executed.append(resolved_params[key])

    image_digest = get_cached_or_compute_image_hash(
        image_path,
        provided_hash=source_hash,
        rpc_call_id=call_id,
    )

    if artifact_inode is not None:
        inodo_ruta = f"offset:{effective_offset}:inode:{artifact_inode}:script:{entry.id}"
    else:
        inodo_ruta = f"image:script:{entry.id}"

    provenance = Provenance(
        case_id=case_id,
        source_id=source_id,
        hash=image_digest,
        inodo_ruta=inodo_ruta,
        timestamp_utc=utc_now_iso(),
        rpc_call_id=call_id,
    )

    result = CatalogScriptResult(
        provenance=provenance,
        script_id=entry.id,
        script_version=entry.version,
        catalog_version=catalog.catalog_version,
        catalog_sha256=catalog.catalog_sha256,
        argv_executed=argv_executed,
        exit_code=returncode,
        artifact_inode=artifact_inode,
        artifact_sha256=artifact_sha256,
        artifact_size_bytes=artifact_size_bytes,
        total_lines=total_lines,
        shown_lines=len(shown_lines_list),
        truncated=truncated,
        stdout_lines=shown_lines_list,
        stderr_excerpt=stderr_excerpt,
    )
    return CatalogExecutionOutput(result=result, full_stdout_lines=full_lines)
