from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest
import yaml

from grc_engine.frameworks.loader import (
    MAX_DEPTH,
    MAX_FILE_BYTES,
    PackError,
    discover_pack_dirs,
    dump_pack,
    load_pack,
    parse_yaml_bytes,
)
from grc_engine.schemas.framework_pack import FrameworkPack


@pytest.fixture
def pack_copy(tmp_path: Path, iso_pack_dir: Path) -> Path:
    dest = tmp_path / "pack"
    shutil.copytree(iso_pack_dir, dest)
    return dest


def _edit(path: Path, mutate: object) -> None:
    data = yaml.safe_load(path.read_text())
    mutate(data)  # type: ignore[operator]
    path.write_text(yaml.safe_dump(data, sort_keys=False))


def test_builtin_iso_pack_is_valid(iso_pack_dir: Path) -> None:
    lp = load_pack(iso_pack_dir)
    assert (lp.key, lp.version) == ("iso27001", "2022")
    assert len(lp.pack.controls) == 15
    assert len(lp.pack.groups) == 6
    assert len(lp.pack.check_ids()) == 19
    assert len(lp.sha256) == 64


def test_builtin_pack_licence_note_and_no_long_text(iso_pack_dir: Path) -> None:
    """Guard against pasting standard text: titles stay short."""
    pack = load_pack(iso_pack_dir).pack
    assert "copyright" in pack.meta.license_note.lower()
    assert all(len(c.title) <= 60 for c in pack.controls)


def test_every_mapped_control_and_question_refs_exist(iso_pack_dir: Path) -> None:
    pack = load_pack(iso_pack_dir).pack
    refs = {c.ref for c in pack.controls}
    assert {m.control for m in pack.mappings} <= refs
    for g in pack.groups:
        for q in g.questions:
            assert set(q.control_refs) <= refs
        for e in g.evidence_requests:
            assert set(e.control_refs) <= refs


def test_discover_finds_builtin_pack(iso_pack_dir: Path) -> None:
    assert iso_pack_dir in list(discover_pack_dirs(iso_pack_dir.parent))


def test_fingerprint_ignores_yaml_formatting(pack_copy: Path, iso_pack_dir: Path) -> None:
    original = load_pack(iso_pack_dir).sha256
    fw = pack_copy / "framework.yaml"
    fw.write_text("# a comment\n" + fw.read_text())
    assert load_pack(pack_copy).sha256 == original


def test_export_import_roundtrip(tmp_path: Path, iso_pack_dir: Path) -> None:
    lp = load_pack(iso_pack_dir)
    dump_pack(lp.pack, tmp_path / "out")
    assert load_pack(tmp_path / "out").sha256 == lp.sha256


def test_yaml_aliases_rejected() -> None:
    bomb = b'a: &a ["x","x"]\nb: &b [*a,*a]\nc: [*b,*b]\n'
    with pytest.raises(PackError, match="aliases"):
        parse_yaml_bytes(bomb, "bomb.yaml")


def test_python_tags_rejected() -> None:
    with pytest.raises(PackError, match="invalid YAML"):
        parse_yaml_bytes(b"x: !!python/object/apply:os.system ['id']\n", "evil.yaml")


def test_file_size_limit() -> None:
    with pytest.raises(PackError, match="exceeds"):
        parse_yaml_bytes(b"a: " + b"x" * MAX_FILE_BYTES, "big.yaml")


def test_depth_limit() -> None:
    doc = "a: " + "[" * (MAX_DEPTH + 5) + "]" * (MAX_DEPTH + 5)
    with pytest.raises(PackError, match="nesting"):
        parse_yaml_bytes(doc.encode(), "deep.yaml")


def test_non_utf8_rejected() -> None:
    with pytest.raises(PackError, match="UTF-8"):
        parse_yaml_bytes(b"\xff\xfe", "x.yaml")


def test_unknown_keys_rejected(pack_copy: Path) -> None:
    _edit(pack_copy / "framework.yaml", lambda d: d.update(unexpected=True))
    with pytest.raises(PackError, match="unexpected"):
        load_pack(pack_copy)


def test_unknown_control_in_checks(pack_copy: Path) -> None:
    _edit(pack_copy / "checks.yaml", lambda d: d["mappings"][0].update(control="A.99.99"))
    with pytest.raises(PackError, match=r"unknown control 'A\.99\.99'"):
        load_pack(pack_copy)


def test_unknown_control_in_questionnaire(pack_copy: Path) -> None:
    f = pack_copy / "questionnaires" / "backup.yaml"
    _edit(f, lambda d: d["questions"][0].update(control_refs=["NOPE"]))
    with pytest.raises(PackError, match="unknown control 'NOPE'"):
        load_pack(pack_copy)


def test_duplicate_control_refs(pack_copy: Path) -> None:
    _edit(
        pack_copy / "controls.yaml", lambda d: d["controls"].append(copy.deepcopy(d["controls"][0]))
    )
    with pytest.raises(PackError, match="duplicate control ref"):
        load_pack(pack_copy)


def test_duplicate_question_refs_across_groups(pack_copy: Path) -> None:
    f = pack_copy / "questionnaires" / "backup.yaml"
    _edit(f, lambda d: d["questions"][0].update(ref="Q-ACC-01"))
    with pytest.raises(PackError, match="duplicate question/evidence ref"):
        load_pack(pack_copy)


def test_choice_question_requires_options(pack_copy: Path) -> None:
    f = pack_copy / "questionnaires" / "access_control.yaml"
    _edit(f, lambda d: d["questions"][1].update(options=["only one"]))
    with pytest.raises(PackError, match="at least 2 options"):
        load_pack(pack_copy)


def test_options_forbidden_on_non_choice(pack_copy: Path) -> None:
    f = pack_copy / "questionnaires" / "access_control.yaml"
    _edit(f, lambda d: d["questions"][0].update(options=["a", "b"]))
    with pytest.raises(PackError, match="only allowed on choice"):
        load_pack(pack_copy)


def test_disallowed_upload_type(pack_copy: Path) -> None:
    f = pack_copy / "questionnaires" / "backup.yaml"
    _edit(f, lambda d: d["evidence_requests"][0].update(allowed_types=["exe"]))
    with pytest.raises(PackError, match="allowed_types"):
        load_pack(pack_copy)


def test_unknown_domain(pack_copy: Path) -> None:
    _edit(pack_copy / "controls.yaml", lambda d: d["controls"][0].update(domain="nope"))
    with pytest.raises(PackError, match="unknown domain"):
        load_pack(pack_copy)


def test_bad_check_id_format(pack_copy: Path) -> None:
    _edit(
        pack_copy / "checks.yaml", lambda d: d["mappings"][0]["checks"][0].update(check_id="Bad Id")
    )
    with pytest.raises(PackError, match="check_id"):
        load_pack(pack_copy)


def test_known_check_ids_enforced(iso_pack_dir: Path) -> None:
    with pytest.raises(PackError, match="unknown check_id"):
        load_pack(iso_pack_dir, known_check_ids={"iam.mfa_human_users"})
    ids = load_pack(iso_pack_dir).pack.check_ids()
    assert load_pack(iso_pack_dir, known_check_ids=ids)


def test_missing_framework_yaml(tmp_path: Path) -> None:
    with pytest.raises(PackError, match=r"framework\.yaml not found"):
        load_pack(tmp_path)


def test_symlinks_refused(pack_copy: Path, tmp_path: Path) -> None:
    target = tmp_path / "outside.yaml"
    target.write_text((pack_copy / "questionnaires" / "backup.yaml").read_text())
    (pack_copy / "questionnaires" / "backup.yaml").unlink()
    (pack_copy / "questionnaires" / "backup.yaml").symlink_to(target)
    with pytest.raises(PackError, match="not a regular file"):
        load_pack(pack_copy)


def test_unexpected_file_in_questionnaires(pack_copy: Path) -> None:
    (pack_copy / "questionnaires" / "notes.txt").write_text("hi")
    with pytest.raises(PackError, match="unexpected file"):
        load_pack(pack_copy)


def test_collects_multiple_errors(pack_copy: Path) -> None:
    _edit(pack_copy / "framework.yaml", lambda d: d.update(schema_version=2))
    (pack_copy / "controls.yaml").write_text("controls: []\n")
    with pytest.raises(PackError) as exc:
        load_pack(pack_copy)
    assert len(exc.value.errors) >= 2


def test_json_schema_export() -> None:
    schema = FrameworkPack.model_json_schema()
    assert "meta" in schema["properties"]
