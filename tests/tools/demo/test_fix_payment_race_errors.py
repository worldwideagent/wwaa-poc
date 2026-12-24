"""The payment race runs only with the pinned SDK commit, and a failing step says why."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tools import t17_demo


def _sdk(tmp_path: Path) -> Path:
    module = tmp_path / "sdk/wwaa_core/commerce.py"
    module.parent.mkdir(parents=True)
    module.write_text("raise RuntimeError('this SDK is too old')\n", encoding="utf-8")
    (module.parent / "__init__.py").touch()
    return tmp_path / "sdk"


def test_failed_step_shows_the_reason_and_the_pinned_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(t17_demo, "SDK", _sdk(tmp_path))
    with pytest.raises(t17_demo.StepFailed) as caught:
        t17_demo.step(tmp_path, "start")
    text = str(caught.value)
    assert "The step start failed with the SDK at commit unknown" in text
    assert t17_demo.PINNED in text
    assert "Error" in text.splitlines()[-1]


def test_missing_checkout_ends_without_a_traceback(tmp_path: Path) -> None:
    run = subprocess.run(
        [sys.executable, "-B", str(t17_demo.ROOT / "tools/t17_demo.py"), "--check"],
        env={"WWAA_SDK_DIR": str(tmp_path), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert run.returncode == 1
    assert run.stderr.startswith("No public SDK at ")
    assert t17_demo.PINNED in run.stderr
    assert "Traceback" not in run.stderr


def _git(folder: Path, *args: str) -> str:
    who = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]
    clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(
        ["git", "-C", str(folder), *who, *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env=clean,
    ).stdout.strip()


@pytest.fixture
def checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A checkout with two commits. The second one is pinned and checked out."""
    sdk = _sdk(tmp_path)
    _git(sdk, "init", "-q")
    _git(sdk, "add", ".")
    _git(sdk, "commit", "-q", "-m", "old")
    (sdk / "wwaa_core/commerce.py").write_text("NEW = True\n", encoding="utf-8")
    _git(sdk, "commit", "-q", "-a", "-m", "pinned")
    monkeypatch.setattr(t17_demo, "SDK", sdk)
    monkeypatch.setattr(t17_demo, "PINNED", _git(sdk, "rev-parse", "HEAD"))
    return sdk


def test_the_pinned_commit_is_accepted(checkout: Path) -> None:
    (checkout / "note.txt").write_text("not part of the SDK\n", encoding="utf-8")
    t17_demo.require_pinned()


def test_an_old_checkout_is_no_evidence(checkout: Path) -> None:
    _git(checkout, "checkout", "-q", "--detach", "HEAD~1")
    old = _git(checkout, "rev-parse", "HEAD")
    with pytest.raises(t17_demo.StepFailed) as caught:
        t17_demo.require_pinned()
    assert old in str(caught.value)
    assert t17_demo.PINNED in str(caught.value)


def test_old_files_at_the_pinned_commit_are_no_evidence(checkout: Path) -> None:
    _git(checkout, "checkout", "-q", "HEAD~1", "--", ".")
    with pytest.raises(t17_demo.StepFailed, match="has local changes"):
        t17_demo.require_pinned()


def test_a_folder_without_git_is_no_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(t17_demo, "SDK", _sdk(tmp_path))
    with pytest.raises(t17_demo.StepFailed) as caught:
        t17_demo.require_pinned()
    assert t17_demo.PINNED in str(caught.value)


@pytest.mark.parametrize("args", [["--check"], []])
def test_the_program_ends_before_its_first_step(tmp_path: Path, args: list[str]) -> None:
    sdk = _sdk(tmp_path)
    _git(sdk, "init", "-q")
    _git(sdk, "add", ".")
    _git(sdk, "commit", "-q", "-m", "another commit")
    run = subprocess.run(
        [sys.executable, "-B", str(t17_demo.ROOT / "tools/t17_demo.py"), *args],
        env={"WWAA_SDK_DIR": str(sdk), "PATH": os.environ["PATH"], "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert run.returncode == 1
    assert _git(sdk, "rev-parse", "HEAD") in run.stderr
    assert t17_demo.PINNED in run.stderr
    assert "PASS" not in run.stdout and "Open http" not in run.stdout
