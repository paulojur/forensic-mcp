"""Structured parsing of forensic text activity logs with closed format registry (RF4)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Mapping, Sequence

from forensic_mcp.adapters.tsk import TSKAdapter
from forensic_mcp.catalog import Catalog, load_catalog, run_catalog_script_execution
from forensic_mcp.models import (
    ActivityLogEntry,
    ActivityLogResult,
    ForensicToolError,
    Provenance,
    new_rpc_call_id,
    utc_now_iso,
)
from forensic_mcp.tools.metadata import get_cached_or_compute_image_hash
from forensic_mcp.tools.paths import PathResolver

MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_LOG_LIMIT = 200
DEFAULT_LOG_LIMIT = 20

_ALLOWED_CTRL = frozenset({"\t", "\r", "\n", "\f"})

_DRW_APP_RE = re.compile(r"^\s*App:\s*(.+?)\s*\(pid=(\d+)\)\s*$", re.MULTILINE)
_DRW_WHEN_RE = re.compile(
    r"^\s*When:\s*(\d{1,2})/(\d{1,2})/(\d{4})\s*@\s*(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*$",
    re.MULTILINE,
)
_DRW_EXC_RE = re.compile(
    r"^\s*Exception number:\s*([0-9a-fA-F]+)(?:\s*\(([^)]*)\))?\s*$",
    re.MULTILINE,
)
_DRW_COMP_RE = re.compile(r"^\s*Computer Name:\s*([^\r\n]+)$", re.MULTILINE)
_DRW_USER_RE = re.compile(r"^\s*User Name:\s*([^\r\n]+)$", re.MULTILINE)

_BRND_LINE_RE = re.compile(r"^(\d{2})/(\d{2})/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(.*)$")

_INST_SECTION_RE = re.compile(
    r"^\[([^:\]]+):\s*(\d{2})/(\d{2})/(\d{2,4})\s*-\s*(\d{2}):(\d{2}):(\d{2})\]\s*$"
)
_INST_START_RE = re.compile(
    r"^(.+?)\s+started at\s+(\d{2})/(\d{2})/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s*$",
    re.IGNORECASE,
)
_INST_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 _-]{0,40}):\s*(.*)$")
_INST_TIME_RE = re.compile(r"^(\d{2}:\d{2}:\d{2})\b")

_EVT_MAGIC = b"LfLe"
_EVT_RECORD_START_RE = re.compile(r"^Event number\t*:\s*(\d+)\s*$")
_EVT_HEADER_RE = re.compile(
    r"^(Creation time|Written time|Event type|User security identifier|"
    r"Computer name|Source name|Event category|Event identifier|"
    r"Number of strings|Data)\t*:\s*(.*)$"
)
_EVT_STRING_RE = re.compile(r"^String:\s*(\d+)\t*:\s*(.*)$")
_EVT_UTC_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2}),\s*(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+UTC$"
)
_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}
_DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[3] / "config" / "scripts.catalog.json"


def decode_text_log(data: bytes, *, rpc_call_id: str = "") -> tuple[str, str]:
    """Decode a text log via BOM or UTF-8/CP1252/Latin-1, rejecting binary files."""
    if data.startswith(b"\xff\xfe"):
        try:
            text = data[2:].decode("utf-16-le")
        except UnicodeDecodeError:
            raise ForensicToolError(
                code="NOT_TEXT_FILE",
                message="Invalid UTF-16LE byte sequence in activity log.",
                rpc_call_id=rpc_call_id,
            ) from None
        encoding = "utf-16-le"
    elif data.startswith(b"\xfe\xff"):
        try:
            text = data[2:].decode("utf-16-be")
        except UnicodeDecodeError:
            raise ForensicToolError(
                code="NOT_TEXT_FILE",
                message="Invalid UTF-16BE byte sequence in activity log.",
                rpc_call_id=rpc_call_id,
            ) from None
        encoding = "utf-16-be"
    elif data.startswith(b"\xef\xbb\xbf"):
        try:
            text = data[3:].decode("utf-8")
        except UnicodeDecodeError:
            raise ForensicToolError(
                code="NOT_TEXT_FILE",
                message="Invalid UTF-8 byte sequence after UTF-8 BOM.",
                rpc_call_id=rpc_call_id,
            ) from None
        encoding = "utf-8-sig"
    else:
        if b"\x00" in data[:4096]:
            raise ForensicToolError(
                code="NOT_TEXT_FILE",
                message="Binary content detected (null bytes without UTF-16 BOM).",
                rpc_call_id=rpc_call_id,
            )
        try:
            text = data.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            try:
                text = data.decode("cp1252")
                encoding = "cp1252"
            except UnicodeDecodeError:
                text = data.decode("latin-1")
                encoding = "latin-1"

    if text:
        disallowed_ctrl = sum(
            1 for ch in text if (ord(ch) < 0x20 and ch not in _ALLOWED_CTRL) or ord(ch) == 0x7F
        )
        if (disallowed_ctrl / len(text)) > 0.01:
            raise ForensicToolError(
                code="NOT_TEXT_FILE",
                message="Binary content detected (control characters exceed 1% threshold).",
                rpc_call_id=rpc_call_id,
            )

    return text, encoding


def parse_drwatson(
    text: str,
    *,
    source_inode: str,
    rpc_call_id: str = "",
) -> list[ActivityLogEntry]:
    """Parse Windows Dr. Watson (drwtsn32.log) crash records."""
    if "DrWtsn32" not in text[:1024]:
        raise ForensicToolError(
            code="LOG_FORMAT_MISMATCH",
            message="Content does not match Dr. Watson ('DrWtsn32') header signature.",
            rpc_call_id=rpc_call_id,
        )

    lines = text.splitlines()
    block_starts: list[int] = []
    for idx, raw_line in enumerate(lines):
        if raw_line.strip() == "Application exception occurred:":
            block_starts.append(idx)

    entries: list[ActivityLogEntry] = []
    for entry_idx, start_i in enumerate(block_starts):
        end_i = block_starts[entry_idx + 1] if (entry_idx + 1) < len(block_starts) else len(lines)
        block_text = "\n".join(lines[start_i:end_i])

        fields: dict[str, str] = {}
        app_m = _DRW_APP_RE.search(block_text)
        if app_m:
            fields["app"] = app_m.group(1).strip()
            fields["pid"] = app_m.group(2).strip()

        timestamp: str | None = None
        when_m = _DRW_WHEN_RE.search(block_text)
        if when_m:
            month, day, year, hh, mm, ss, ms = when_m.groups()
            base_iso = (
                f"{int(year):04d}-{int(month):02d}-{int(day):02d}"
                f"T{int(hh):02d}:{int(mm):02d}:{int(ss):02d}"
            )
            timestamp = f"{base_iso}.{ms}" if ms else base_iso

        exc_m = _DRW_EXC_RE.search(block_text)
        if exc_m:
            fields["exception_code"] = exc_m.group(1).lower()
            if exc_m.group(2) is not None:
                fields["exception_description"] = exc_m.group(2).strip()

        comp_m = _DRW_COMP_RE.search(block_text)
        if comp_m:
            fields["computer_name"] = comp_m.group(1).strip()

        user_m = _DRW_USER_RE.search(block_text)
        if user_m:
            fields["user_name"] = user_m.group(1).strip()

        entries.append(
            ActivityLogEntry(
                index=entry_idx,
                line_number=start_i + 1,
                timestamp=timestamp,
                timestamp_kind="local_naive" if timestamp is not None else None,
                event_type="application_exception",
                fields=fields,
                source_inode=source_inode,
            )
        )

    return entries


def parse_brndlog(
    text: str,
    *,
    source_inode: str,
    rpc_call_id: str = "",
) -> list[ActivityLogEntry]:
    """Parse Internet Explorer branding log (brndlog.txt)."""
    all_lines = text.splitlines()
    first_nonempty = [ln.strip() for ln in all_lines if ln.strip()][:20]
    if not any(_BRND_LINE_RE.match(ln) for ln in first_nonempty):
        raise ForensicToolError(
            code="LOG_FORMAT_MISMATCH",
            message="Content does not match brndlog timestamp format (MM/DD/YYYY HH:MM:SS).",
            rpc_call_id=rpc_call_id,
        )

    entries: list[ActivityLogEntry] = []
    for line_no, raw_line in enumerate(all_lines, start=1):
        if not raw_line.strip():
            continue
        m = _BRND_LINE_RE.match(raw_line)
        if m:
            mm, dd, yyyy, hh, mi, ss, rest = m.groups()
            after_sep = rest[1:] if rest.startswith(" ") else rest
            indent = len(after_sep) - len(after_sep.lstrip(" "))
            entries.append(
                ActivityLogEntry(
                    index=len(entries),
                    line_number=line_no,
                    timestamp=f"{yyyy}-{mm}-{dd}T{hh}:{mi}:{ss}",
                    timestamp_kind="local_naive",
                    event_type="brndlog_message",
                    fields={
                        "message": after_sep.strip(),
                        "indent": str(indent),
                    },
                    source_inode=source_inode,
                )
            )
        else:
            entries.append(
                ActivityLogEntry(
                    index=len(entries),
                    line_number=line_no,
                    timestamp=None,
                    timestamp_kind=None,
                    event_type="untimed_line",
                    fields={"message": raw_line.strip()},
                    source_inode=source_inode,
                )
            )

    return entries


def _normalize_two_or_four_year(raw_year: str) -> int:
    if len(raw_year) == 2:
        yr = int(raw_year)
        return (2000 + yr) if yr < 70 else (1900 + yr)
    return int(raw_year)


def parse_install_plain(
    text: str,
    *,
    source_inode: str,
    rpc_call_id: str = "",
) -> list[ActivityLogEntry]:
    """Parse plain Windows setup/maintenance logs (DETLOG.TXT, cleanup.log, FRUNLOG.TXT)."""
    entries: list[ActivityLogEntry] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        sec_m = _INST_SECTION_RE.match(stripped)
        if sec_m:
            section, mm, dd, yy, hh, mi, ss = sec_m.groups()
            yyyy = _normalize_two_or_four_year(yy)
            entries.append(
                ActivityLogEntry(
                    index=len(entries),
                    line_number=line_no,
                    timestamp=f"{yyyy:04d}-{int(mm):02d}-{int(dd):02d}T{hh}:{mi}:{ss}",
                    timestamp_kind="local_naive",
                    event_type="section_header",
                    fields={"section": section.strip(), "text": stripped},
                    source_inode=source_inode,
                )
            )
            continue

        start_m = _INST_START_RE.match(stripped)
        if start_m:
            _prefix, mm, dd, yyyy_s, hh, mi, ss = start_m.groups()
            entries.append(
                ActivityLogEntry(
                    index=len(entries),
                    line_number=line_no,
                    timestamp=f"{yyyy_s}-{mm}-{dd}T{hh}:{mi}:{ss}",
                    timestamp_kind="local_naive",
                    event_type="log_start",
                    fields={"text": stripped},
                    source_inode=source_inode,
                )
            )
            continue

        lead_m = _BRND_LINE_RE.match(stripped)
        if lead_m:
            mm, dd, yyyy_s, hh, mi, ss, rest = lead_m.groups()
            entries.append(
                ActivityLogEntry(
                    index=len(entries),
                    line_number=line_no,
                    timestamp=f"{yyyy_s}-{mm}-{dd}T{hh}:{mi}:{ss}",
                    timestamp_kind="local_naive",
                    event_type="timed_line",
                    fields={"text": rest.strip() or stripped},
                    source_inode=source_inode,
                )
            )
            continue

        pref_m = _INST_PREFIX_RE.match(stripped)
        if pref_m:
            key_raw, remainder = pref_m.groups()
            ev_type = key_raw.strip().lower()
            fields: dict[str, str] = {"text": stripped}
            tm = _INST_TIME_RE.match(remainder)
            if tm:
                fields["time"] = tm.group(1)
            entries.append(
                ActivityLogEntry(
                    index=len(entries),
                    line_number=line_no,
                    timestamp=None,
                    timestamp_kind=None,
                    event_type=ev_type,
                    fields=fields,
                    source_inode=source_inode,
                )
            )
            continue

        entries.append(
            ActivityLogEntry(
                index=len(entries),
                line_number=line_no,
                timestamp=None,
                timestamp_kind=None,
                event_type="line",
                fields={"text": stripped},
                source_inode=source_inode,
            )
        )

    return entries


TextLogParser = Callable[..., list[ActivityLogEntry]]


def _parse_evtexport_utc(raw_ts: str) -> str | None:
    m = _EVT_UTC_RE.match((raw_ts or "").strip())
    if not m:
        return None
    mon_abbr, dd, yyyy, hh, mi, ss = m.groups()
    mon = _MONTHS.get(mon_abbr)
    if mon is None:
        return None
    return f"{int(yyyy):04d}-{mon:02d}-{int(dd):02d}T{hh}:{mi}:{ss}Z"


def parse_evtexport_lines(
    lines: Sequence[str],
    *,
    source_inode: str,
) -> list[ActivityLogEntry]:
    """Normalize text lines produced by catalog script 'evt_export' (evtexport -m items)."""
    entries: list[ActivityLogEntry] = []
    current_start_line: int | None = None
    current_headers: dict[str, str] = {}
    current_strings: list[str] = []
    in_string = False

    def _flush() -> None:
        if current_start_line is None:
            return
        creation_iso = _parse_evtexport_utc(current_headers.get("Creation time", ""))
        written_iso = _parse_evtexport_utc(current_headers.get("Written time", ""))
        cleaned_strings = [s.strip() for s in current_strings]
        fields: dict[str, str] = {
            "event_number": current_headers.get("event_number", ""),
            "event_identifier": current_headers.get("Event identifier", ""),
            "event_type": current_headers.get("Event type", ""),
            "source_name": current_headers.get("Source name", ""),
            "computer_name": current_headers.get("Computer name", ""),
            "strings": " | ".join(cleaned_strings),
        }
        if written_iso or "Written time" in current_headers:
            fields["written_time_utc"] = written_iso or current_headers["Written time"]
        if "Event category" in current_headers:
            fields["event_category"] = current_headers["Event category"]
        if "User security identifier" in current_headers:
            fields["user_sid"] = current_headers["User security identifier"]

        entries.append(
            ActivityLogEntry(
                index=len(entries),
                line_number=current_start_line,
                timestamp=creation_iso,
                timestamp_kind="utc" if creation_iso is not None else None,
                event_type="evt_record",
                fields=fields,
                source_inode=source_inode,
            )
        )

    for line_no, raw_line in enumerate(lines, start=1):
        start_m = _EVT_RECORD_START_RE.match(raw_line)
        if start_m:
            _flush()
            current_start_line = line_no
            current_headers = {"event_number": start_m.group(1)}
            current_strings = []
            in_string = False
            continue

        if current_start_line is None:
            continue

        str_m = _EVT_STRING_RE.match(raw_line)
        if str_m:
            current_strings.append(str_m.group(2))
            in_string = True
            continue

        hdr_m = _EVT_HEADER_RE.match(raw_line)
        if hdr_m:
            key, val = hdr_m.groups()
            if key != "Data":
                current_headers[key] = val.strip()
            in_string = False
            continue

        if in_string and current_strings:
            current_strings[-1] = f"{current_strings[-1]}\n{raw_line}"

    _flush()
    return entries


TEXT_LOG_FORMATS: Mapping[str, TextLogParser] = MappingProxyType(
    {
        "drwatson": parse_drwatson,
        "brndlog": parse_brndlog,
        "install_plain": parse_install_plain,
    }
)
LOG_FORMATS = TEXT_LOG_FORMATS
SUPPORTED_LOG_FORMATS: tuple[str, ...] = (*TEXT_LOG_FORMATS.keys(), "evt")


def execute_parse_activity_log(
    image_path: Path,
    *,
    log_path: str,
    log_format: str,
    case_id: str,
    source_id: str,
    partition_offset: int | None = None,
    limit: int = DEFAULT_LOG_LIMIT,
    offset: int = 0,
    source_hash: str | None = None,
    evidence_root: Path | None = None,
    catalog: Catalog | None = None,
    tsk_adapter: TSKAdapter | None = None,
    path_resolver: PathResolver | None = None,
    rpc_call_id: str | None = None,
) -> ActivityLogResult:
    """Resolve, extract, decode, parse, and paginate a structured activity log."""
    call_id = rpc_call_id or new_rpc_call_id()

    if not isinstance(log_format, str) or log_format not in SUPPORTED_LOG_FORMATS:
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=(
                f"Unsupported log_format {log_format!r}. "
                f"Allowed formats: {list(SUPPORTED_LOG_FORMATS)}."
            ),
            rpc_call_id=call_id,
        )

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ForensicToolError(
            code="INVALID_INPUT",
            message="Parameter 'limit' must be an integer.",
            rpc_call_id=call_id,
        )
    if isinstance(offset, bool) or not isinstance(offset, int):
        raise ForensicToolError(
            code="INVALID_INPUT",
            message="Parameter 'offset' must be an integer.",
            rpc_call_id=call_id,
        )

    clamped_limit = max(1, min(limit, MAX_LOG_LIMIT))
    clamped_offset = max(0, offset)

    adapter = tsk_adapter or TSKAdapter()
    resolver = path_resolver or PathResolver()

    resolved_inode, maybe_offset, norm_path = resolver.resolve_for_inode(
        log_path,
        image_path=image_path,
        partition_offset=partition_offset,
        adapter=adapter,
        param_name="log_path",
        rpc_call_id=call_id,
    )
    effective_offset = (
        maybe_offset
        if maybe_offset is not None
        else adapter.get_default_partition_offset(image_path, rpc_call_id=call_id)
    )

    raw_bytes = adapter.read_inode_bytes(
        image_path,
        partition_offset=effective_offset,
        inode=resolved_inode,
        max_bytes=MAX_LOG_BYTES,
        rpc_call_id=call_id,
    )
    artifact_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    artifact_size_bytes = len(raw_bytes)

    if log_format == "evt":
        if len(raw_bytes) < 8 or raw_bytes[4:8] != _EVT_MAGIC:
            raise ForensicToolError(
                code="LOG_FORMAT_MISMATCH",
                message="Artifact does not carry legacy Windows Event Log ('LfLe') header magic.",
                rpc_call_id=call_id,
            )
        active_catalog = catalog or load_catalog(_DEFAULT_CATALOG_PATH)
        exec_out = run_catalog_script_execution(
            active_catalog,
            script_id="evt_export",
            params={"inode": resolved_inode},
            image_path=image_path,
            case_id=case_id,
            source_id=source_id,
            partition_offset=effective_offset,
            source_hash=source_hash,
            evidence_root=evidence_root,
            tsk_adapter=adapter,
            rpc_call_id=call_id,
        )
        encoding_detected = "binary-evt"
        all_entries = parse_evtexport_lines(
            exec_out.full_stdout_lines,
            source_inode=resolved_inode,
        )
    else:
        decoded_text, encoding_detected = decode_text_log(raw_bytes, rpc_call_id=call_id)
        parser = TEXT_LOG_FORMATS[log_format]
        all_entries = parser(decoded_text, source_inode=resolved_inode, rpc_call_id=call_id)

    total_entries = len(all_entries)
    paged_entries = all_entries[clamped_offset : clamped_offset + clamped_limit]
    has_more = (clamped_offset + clamped_limit) < total_entries
    next_offset = (clamped_offset + clamped_limit) if has_more else None

    basename: str | None = None
    if norm_path and norm_path != "/":
        basename = norm_path.rsplit("/", 1)[-1]
    else:
        try:
            meta = adapter.get_inode_metadata(
                image_path,
                partition_offset=effective_offset,
                inode=resolved_inode,
                rpc_call_id=call_id,
            )
            if meta.names:
                basename = meta.names[0]
        except ForensicToolError:
            basename = None

    name_part = f":{basename}" if basename else ""
    inodo_ruta = (
        f"offset:{effective_offset}:inode:{resolved_inode}{name_part}"
        f":format:{log_format}:paged[{clamped_offset}:{clamped_offset + clamped_limit}]"
    )

    image_digest = get_cached_or_compute_image_hash(
        image_path,
        provided_hash=source_hash,
        rpc_call_id=call_id,
    )

    provenance = Provenance(
        case_id=case_id,
        source_id=source_id,
        hash=image_digest,
        inodo_ruta=inodo_ruta,
        timestamp_utc=utc_now_iso(),
        rpc_call_id=call_id,
    )

    return ActivityLogResult(
        provenance=provenance,
        log_format=log_format,
        source_inode=resolved_inode,
        source_path=norm_path,
        encoding_detected=encoding_detected,
        artifact_sha256=artifact_sha256,
        artifact_size_bytes=artifact_size_bytes,
        total_entries=total_entries,
        offset=clamped_offset,
        limit=clamped_limit,
        has_more=has_more,
        next_offset=next_offset,
        entries=paged_entries,
    )
