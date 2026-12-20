"""Rule 13 checks both the repository and deliberately copied guest code."""

from pathlib import Path

from tools.boundary_static import check_guest_independence, main

REPOSITORY = Path(__file__).parents[3]


def _guests(root: Path) -> tuple[Path, Path]:
    guest = root / "apps/wwaaa_client/wwaaa_client"
    nomad = root / "apps/nomad_client/nomad_client"
    for directory in (guest, nomad):
        directory.mkdir(parents=True)
        (directory / "port.py").write_text(
            f'def {directory.name}():\n    """API"""\n    ...\n'
            f'def unused_{directory.name}(): pass\n'
            f'def docs_{directory.name}(): """Description"""\n',
            encoding="utf-8",
        )
    return guest, nomad


def test_current_guests_and_declaration_stubs_pass(tmp_path: Path) -> None:
    assert check_guest_independence(REPOSITORY) == []
    _guests(tmp_path)
    assert check_guest_independence(tmp_path) == []


def test_copied_template_at_different_path_fails_cli(tmp_path: Path) -> None:
    guest, nomad = _guests(tmp_path)
    (guest / "layout.html").write_bytes(b"<h1>Shared markup</h1>")
    (nomad / "renamed.html").write_bytes((guest / "layout.html").read_bytes())
    findings = check_guest_independence(tmp_path)
    assert len(findings) == 1
    assert "renamed.html:1: R13-FILE" in findings[0] and "layout.html" in findings[0]
    assert main([str(tmp_path), "--only", "guests"]) == 1


def test_renamed_nested_body_and_single_return_copy_fail(tmp_path: Path) -> None:
    guest, nomad = _guests(tmp_path)
    (guest / "a.py").write_text(
        'def fetch(client):\n    """First."""\n    row = client.read()\n    return row.id\n'
        'def describe(item): return item.title\n',
        encoding="utf-8",
    )
    (nomad / "b.py").write_text(
        'class Form:\n    @staticmethod\n    async def copy(client):\n'
        '        """Second."""\n        row=client.read()  # Retitled\n        return row.id\n'
        '    name = lambda item: item.title\n',
        encoding="utf-8",
    )
    findings = check_guest_independence(tmp_path)
    assert len(findings) == 2
    assert all("R13-BODY" in item and "a.py:" in item and "b.py:" in item for item in findings)
    assert main([str(tmp_path), "--only", "guests"]) == 1


def test_only_canonical_htmx_at_the_vendor_paths_is_exempt(tmp_path: Path) -> None:
    guest, nomad = _guests(tmp_path)
    canonical = tmp_path / "third_party/htmx/htmx.min.js"
    canonical.parent.mkdir(parents=True)
    canonical.write_bytes(b"vendor")
    for app in (guest, nomad):
        vendor = app / "static/vendor/htmx.min.js"
        vendor.parent.mkdir(parents=True)
        vendor.write_bytes(canonical.read_bytes())
    assert check_guest_independence(tmp_path) == []
    (nomad / "static/vendor/htmx.min.js").write_bytes(b"local replacement")
    assert "R13-SOURCE" in check_guest_independence(tmp_path)[0]
    (guest / "htmx.min.js").write_bytes(canonical.read_bytes())
    assert any("R13-FILE" in item for item in check_guest_independence(tmp_path))


def test_missing_unparseable_or_linked_sources_fail(tmp_path: Path) -> None:
    assert len(check_guest_independence(tmp_path)) == 2
    guest, nomad = _guests(tmp_path)
    (nomad / "bad.py").write_bytes(b"def broken(\n")
    (nomad / "null.py").write_bytes(b"\x00")
    (nomad / "borrowed").symlink_to(guest, target_is_directory=True)
    findings = check_guest_independence(tmp_path)
    assert len(findings) == 3
    assert any("bad.py:1: R13-SOURCE" in item for item in findings)
    assert any("null.py:1: R13-SOURCE" in item for item in findings)
    assert any("borrowed:1: R13-SOURCE" in item for item in findings)
