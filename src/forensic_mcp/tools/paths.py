"""Bounded filesystem path normalization and session-scoped inode resolution (P1.2)."""

from __future__ import annotations

import re
from pathlib import Path

from forensic_mcp.adapters.tsk import TSKAdapter
from forensic_mcp.models import ForensicToolError

ROOT_SENTINEL = "ROOT"
MAX_PATH_LENGTH = 512
MAX_PATH_DEPTH = 32
MAX_CACHE_ENTRIES = 1024

_VALID_INODE_RE = re.compile(r"^(?:\d+|\d+-\d+-\d+)$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_FORBIDDEN_CHARS = frozenset('`<>"|?*')


def is_inode_identifier(value: str | int) -> bool:
    """Return True if value already matches a decimal inode or NTFS triplet (N-N-N)."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    return bool(_VALID_INODE_RE.match(str(value).strip()))


def normalize_image_path(
    raw: str,
    *,
    param_name: str = "path",
    rpc_call_id: str = "",
) -> str:
    """Normalize a Windows/POSIX path inside the image with strict bounds and character checks."""
    if not isinstance(raw, str):
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=f"Invalid {param_name}: expected string inode or path.",
            rpc_call_id=rpc_call_id,
        )

    text = raw.strip()
    if not text:
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=f"Invalid {param_name}: path or inode cannot be empty.",
            rpc_call_id=rpc_call_id,
        )

    if len(text) > MAX_PATH_LENGTH:
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=(
                f"Invalid {param_name}: length {len(text)} exceeds maximum "
                f"of {MAX_PATH_LENGTH} characters."
            ),
            rpc_call_id=rpc_call_id,
        )

    for ch in text:
        code_pt = ord(ch)
        if code_pt < 0x20 or code_pt == 0x7F or ch in _FORBIDDEN_CHARS:
            preview = text[:64].encode("unicode_escape").decode("ascii")
            raise ForensicToolError(
                code="INVALID_INPUT",
                message=(
                    f"Invalid {param_name} '{preview}': control characters, backticks, "
                    "and wildcard/shell characters (<>\"|?*) are forbidden."
                ),
                rpc_call_id=rpc_call_id,
            )

    text = _DRIVE_PREFIX_RE.sub("", text)
    if ":" in text:
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=f"Invalid {param_name}: unexpected ':' in path '{text[:64]}'.",
            rpc_call_id=rpc_call_id,
        )

    text = text.replace("\\", "/")
    text = re.sub(r"/+", "/", text)
    if not text.startswith("/"):
        text = "/" + text
    if len(text) > 1 and text.endswith("/"):
        text = text[:-1]

    if text == "/":
        return "/"

    parts = [seg for seg in text.split("/") if seg]
    if any(seg in (".", "..") for seg in parts):
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=f"Invalid {param_name}: relative segments '.' and '..' are forbidden.",
            rpc_call_id=rpc_call_id,
        )

    if len(parts) > MAX_PATH_DEPTH:
        raise ForensicToolError(
            code="INVALID_INPUT",
            message=(
                f"Invalid {param_name}: path depth {len(parts)} exceeds maximum "
                f"of {MAX_PATH_DEPTH} components."
            ),
            rpc_call_id=rpc_call_id,
        )

    return "/" + "/".join(parts)


class PathResolver:
    """Session-scoped path-to-inode resolver backed by TSK ifind with bounded caches."""

    def __init__(self, *, max_entries: int = MAX_CACHE_ENTRIES) -> None:
        self.max_entries = max_entries
        self._path_cache: dict[tuple[str, int, str], str] = {}
        self._dir_cache: dict[tuple[str, int, str], bool] = {}

    def _put_path(self, key: tuple[str, int, str], inode: str) -> None:
        if key not in self._path_cache and len(self._path_cache) >= self.max_entries:
            oldest = next(iter(self._path_cache))
            del self._path_cache[oldest]
        self._path_cache[key] = inode

    def _put_dir(self, key: tuple[str, int, str], is_dir: bool) -> None:
        if key not in self._dir_cache and len(self._dir_cache) >= self.max_entries:
            oldest = next(iter(self._dir_cache))
            del self._dir_cache[oldest]
        self._dir_cache[key] = is_dir

    def resolve(
        self,
        value: str,
        *,
        image_path: Path,
        partition_offset: int,
        adapter: TSKAdapter,
        param_name: str = "inode",
        rpc_call_id: str = "",
    ) -> str:
        """Resolve an inode or path; returns ROOT_SENTINEL for '/', or the resolved inode."""
        if is_inode_identifier(value):
            return str(value).strip()

        norm = normalize_image_path(value, param_name=param_name, rpc_call_id=rpc_call_id)
        if norm == "/":
            return ROOT_SENTINEL

        cache_key = (str(image_path.resolve()), partition_offset, norm.lower())
        if cache_key in self._path_cache:
            return self._path_cache[cache_key]

        inode = adapter.find_inode_by_path(
            image_path,
            partition_offset=partition_offset,
            path=norm,
            rpc_call_id=rpc_call_id,
        )
        self._put_path(cache_key, inode)
        return inode

    def is_directory(
        self,
        inode: str,
        *,
        image_path: Path,
        partition_offset: int,
        adapter: TSKAdapter,
        rpc_call_id: str = "",
    ) -> bool:
        """Return cached or freshly inspected directory flag for an inode."""
        cache_key = (str(image_path.resolve()), partition_offset, inode)
        if cache_key in self._dir_cache:
            return self._dir_cache[cache_key]

        meta = adapter.get_inode_metadata(
            image_path,
            partition_offset=partition_offset,
            inode=inode,
            rpc_call_id=rpc_call_id,
        )
        self._put_dir(cache_key, meta.is_directory)
        return meta.is_directory

    def resolve_for_directory(
        self,
        dir_inode: str | None,
        *,
        image_path: Path,
        partition_offset: int | None,
        adapter: TSKAdapter,
        rpc_call_id: str = "",
    ) -> tuple[str | None, int | None]:
        """Resolve dir_inode (inode or path) before list_directory, validating input before mmls."""
        if dir_inode is None:
            return None, partition_offset
        if is_inode_identifier(dir_inode):
            return str(dir_inode).strip(), partition_offset

        norm = normalize_image_path(dir_inode, param_name="dir_inode", rpc_call_id=rpc_call_id)
        if norm == "/":
            return None, partition_offset

        eff_offset = (
            partition_offset
            if partition_offset is not None
            else adapter.get_default_partition_offset(image_path, rpc_call_id=rpc_call_id)
        )
        resolved_inode = self.resolve(
            norm,
            image_path=image_path,
            partition_offset=eff_offset,
            adapter=adapter,
            param_name="dir_inode",
            rpc_call_id=rpc_call_id,
        )
        if not self.is_directory(
            resolved_inode,
            image_path=image_path,
            partition_offset=eff_offset,
            adapter=adapter,
            rpc_call_id=rpc_call_id,
        ):
            raise ForensicToolError(
                code="NOT_A_DIRECTORY",
                message=f"Path '{norm}' (inode {resolved_inode}) is not a directory.",
                rpc_call_id=rpc_call_id,
            )
        return resolved_inode, eff_offset

    def resolve_for_inode(
        self,
        inode_or_path: str,
        *,
        image_path: Path,
        partition_offset: int | None,
        adapter: TSKAdapter,
        param_name: str = "inode",
        rpc_call_id: str = "",
    ) -> tuple[str, int | None, str | None]:
        """Resolve inode_or_path (including '/' via ifind) to (inode, effective_offset, norm_path)."""
        if is_inode_identifier(inode_or_path):
            return str(inode_or_path).strip(), partition_offset, None

        norm = normalize_image_path(inode_or_path, param_name=param_name, rpc_call_id=rpc_call_id)
        eff_offset = (
            partition_offset
            if partition_offset is not None
            else adapter.get_default_partition_offset(image_path, rpc_call_id=rpc_call_id)
        )

        cache_key = (str(image_path.resolve()), eff_offset, norm.lower())
        if cache_key in self._path_cache:
            return self._path_cache[cache_key], eff_offset, norm

        resolved_inode = adapter.find_inode_by_path(
            image_path,
            partition_offset=eff_offset,
            path=norm,
            rpc_call_id=rpc_call_id,
        )
        self._put_path(cache_key, resolved_inode)
        return resolved_inode, eff_offset, norm
