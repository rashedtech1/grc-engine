"""Load, validate and fingerprint framework packs.

Hardening for untrusted YAML (framework imports come from admins' uploads):

* ``yaml.SafeLoader`` subclass that **rejects aliases/anchors** (billion-laughs) and
  non-standard tags,
* per-file and per-pack size limits, file-count limit, nesting-depth limit,
* only ``.yaml``/``.yml`` regular files; symlinks are refused,
* strict Pydantic schema validation (unknown keys are errors) + cross-reference checks,
* optional verification that every referenced ``check_id`` exists in the registry.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from grc_engine.crypto import canonical_json, sha256_hex
from grc_engine.schemas.framework_pack import (
    ChecksFile,
    ControlsFile,
    FrameworkMeta,
    FrameworkPack,
    QuestionGroup,
)

BUILTIN_PACKS_DIR = Path(__file__).resolve().parent
MAX_FILE_BYTES = 1024 * 1024
MAX_PACK_BYTES = 8 * 1024 * 1024
MAX_FILES = 200
MAX_DEPTH = 20
YAML_SUFFIXES = (".yaml", ".yml")


class PackError(ValueError):
    """A framework pack failed to load or validate. ``errors`` lists all problems."""

    def __init__(self, pack: str, errors: list[str]) -> None:
        self.pack = pack
        self.errors = errors
        super().__init__(f"{pack}: " + "; ".join(errors))


class _NoAliasSafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses anchors/aliases (prevents exponential expansion)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()  # type: ignore[no-untyped-call]
            raise yaml.composer.ComposerError(
                None, None, "YAML aliases are not allowed in framework packs", event.start_mark
            )
        return super().compose_node(parent, index)


def _depth(obj: Any, level: int = 0) -> int:
    if level > MAX_DEPTH:
        return level
    if isinstance(obj, dict):
        return max((_depth(v, level + 1) for v in obj.values()), default=level)
    if isinstance(obj, list):
        return max((_depth(v, level + 1) for v in obj), default=level)
    return level


def parse_yaml_bytes(data: bytes, name: str) -> Any:
    """Parse one YAML document from bytes with all safety limits applied."""
    if len(data) > MAX_FILE_BYTES:
        raise PackError(name, [f"file exceeds {MAX_FILE_BYTES} bytes"])
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PackError(name, ["file is not valid UTF-8"]) from exc
    try:
        # SafeLoader subclass
        obj = yaml.load(text, Loader=_NoAliasSafeLoader)  # noqa: S506  # nosec B506
    except yaml.YAMLError as exc:
        raise PackError(name, [f"invalid YAML: {exc}"]) from exc
    if _depth(obj) > MAX_DEPTH:
        raise PackError(name, [f"nesting deeper than {MAX_DEPTH} levels"])
    return obj


def _read_yaml(path: Path, root: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        raise PackError(root.name, [f"{path.relative_to(root)}: not a regular file"])
    return parse_yaml_bytes(path.read_bytes(), f"{root.name}/{path.relative_to(root)}")


def _format_validation_error(file: str, exc: ValidationError) -> list[str]:
    out = []
    for err in exc.errors(include_url=False, include_input=False):
        loc = ".".join(str(p) for p in err["loc"])
        out.append(f"{file}: {loc}: {err['msg']}" if loc else f"{file}: {err['msg']}")
    return out


@dataclass(frozen=True, slots=True)
class LoadedPack:
    """A validated pack plus its content fingerprint and origin."""

    pack: FrameworkPack
    sha256: str
    path: Path

    @property
    def key(self) -> str:
        return self.pack.meta.key

    @property
    def version(self) -> str:
        return self.pack.meta.version

    @property
    def pack_version(self) -> str:
        return self.pack.meta.pack_version


def pack_fingerprint(pack: FrameworkPack) -> str:
    """SHA-256 of the pack's canonical JSON form (independent of YAML formatting)."""
    return sha256_hex(canonical_json(pack.model_dump(mode="json")))


def load_pack(path: Path, *, known_check_ids: Collection[str] | None = None) -> LoadedPack:
    """Load and fully validate the pack in folder ``path``.

    Args:
        path: pack folder containing ``framework.yaml``.
        known_check_ids: if given, every referenced check must be in this collection.

    Raises:
        PackError: with every problem found (not just the first).
    """
    root = path.resolve()
    name = root.name
    if not (root / "framework.yaml").is_file():
        raise PackError(name, ["framework.yaml not found"])

    files = [p for p in root.rglob("*") if p.is_file() or p.is_symlink()]
    if len(files) > MAX_FILES:
        raise PackError(name, [f"more than {MAX_FILES} files"])
    if sum(p.stat().st_size for p in files if not p.is_symlink()) > MAX_PACK_BYTES:
        raise PackError(name, [f"pack exceeds {MAX_PACK_BYTES} bytes"])

    errors: list[str] = []

    def validate[T: BaseModel](model: type[T], rel: str) -> T | None:
        file = root / rel
        if not file.exists():
            errors.append(f"{rel}: missing")
            return None
        try:
            data = _read_yaml(file, root)
            return model.model_validate(data)
        except PackError as exc:
            errors.extend(exc.errors)
        except ValidationError as exc:
            errors.extend(_format_validation_error(rel, exc))
        return None

    meta = validate(FrameworkMeta, "framework.yaml")
    controls = validate(ControlsFile, "controls.yaml")
    checks = (
        validate(ChecksFile, "checks.yaml") if (root / "checks.yaml").exists() else ChecksFile()
    )

    groups: list[QuestionGroup] = []
    qdir = root / "questionnaires"
    if qdir.is_dir():
        for file in sorted(qdir.iterdir()):
            if file.suffix not in YAML_SUFFIXES:
                errors.append(f"questionnaires/{file.name}: unexpected file")
                continue
            group = validate(QuestionGroup, f"questionnaires/{file.name}")
            if group is not None:
                groups.append(group)

    if errors or meta is None or controls is None or checks is None:
        raise PackError(name, errors or ["pack incomplete"])

    try:
        pack = FrameworkPack(
            meta=meta, controls=controls.controls, mappings=checks.mappings, groups=groups
        )
    except ValidationError as exc:
        raise PackError(name, _format_validation_error("pack", exc)) from exc

    if known_check_ids is not None:
        unknown = sorted(pack.check_ids() - set(known_check_ids))
        if unknown:
            raise PackError(name, [f"checks.yaml: unknown check_id(s): {', '.join(unknown)}"])

    return LoadedPack(pack=pack, sha256=pack_fingerprint(pack), path=root)


def discover_pack_dirs(root: Path = BUILTIN_PACKS_DIR) -> Iterator[Path]:
    """Yield every pack folder (one containing ``framework.yaml``) below ``root``."""
    for fw in sorted(root.rglob("framework.yaml")):
        if not fw.is_symlink():
            yield fw.parent


def dump_pack(pack: FrameworkPack, dest: Path) -> None:
    """Export a pack back to the folder layout (used by ``framework export``)."""
    dest.mkdir(parents=True, exist_ok=False)

    def write(rel: str, data: Any) -> None:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8"
        )

    write("framework.yaml", pack.meta.model_dump(mode="json"))
    write("controls.yaml", {"controls": [c.model_dump(mode="json") for c in pack.controls]})
    write("checks.yaml", {"mappings": [m.model_dump(mode="json") for m in pack.mappings]})
    for g in pack.groups:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in g.ref.lower())
        write(f"questionnaires/{safe}.yaml", g.model_dump(mode="json"))
