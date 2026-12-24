"""The payment race runs only with the pinned SDK commit, and a failing step says why."""

from __future__ import annotations

import os
import shutil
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


def _run_program(sdk: Path, path: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(t17_demo.ROOT / "tools/t17_demo.py"), *args],
        env={"WWAA_SDK_DIR": str(sdk), "PATH": path, "HOME": str(sdk.parent)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _answers(tmp_path: Path, commit: str, changes: str = "") -> str:
    """The folder of a stand-in for git that knows only these two answers. The image of this check has no git."""
    folder = tmp_path / "bin"
    folder.mkdir()
    program = folder / "git"
    program.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        f'  *" rev-parse HEAD") echo "{commit}" ;;\n'
        f'  *" status --porcelain --untracked-files=no") echo "{changes}" ;;\n'
        "  *) exit 64 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    program.chmod(0o755)
    return str(folder)


OLD = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    ("commit", "changes", "says"),
    [
        (t17_demo.PINNED, "", None),
        (OLD, "", OLD),
        (t17_demo.PINNED, " M wwaa_core/commerce.py", "has local changes"),
    ],
)
def test_only_the_pinned_commit_without_changes_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commit: str, changes: str, says: str | None
) -> None:
    monkeypatch.setattr(t17_demo, "SDK", _sdk(tmp_path))
    monkeypatch.setenv("PATH", _answers(tmp_path, commit, changes))
    if says is None:
        t17_demo.require_pinned()
        return
    with pytest.raises(t17_demo.StepFailed, match=says):
        t17_demo.require_pinned()


@pytest.mark.parametrize("args", [["--check"], []])
def test_the_program_ends_before_its_first_step(tmp_path: Path, args: list[str]) -> None:
    run = _run_program(_sdk(tmp_path), _answers(tmp_path, OLD), args)
    assert run.returncode == 1
    assert f"is at commit {OLD}. tools/ci/pins.json names commit" in run.stderr
    assert t17_demo.PINNED in run.stderr
    assert "PASS" not in run.stdout and "Open http" not in run.stdout


def test_without_git_the_program_ends_before_its_first_step(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    run = _run_program(_sdk(tmp_path), str(tmp_path / "empty"), ["--check"])
    assert run.returncode == 1
    assert "is at commit unknown" in run.stderr
    assert "Traceback" not in run.stderr


# The same questions to a real git, where there is one.
real_git = pytest.mark.skipif(shutil.which("git") is None, reason="there is no git here")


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


@real_git
def test_the_pinned_commit_is_accepted(checkout: Path) -> None:
    (checkout / "note.txt").write_text("not part of the SDK\n", encoding="utf-8")
    t17_demo.require_pinned()


@real_git
def test_an_old_checkout_is_no_evidence(checkout: Path) -> None:
    _git(checkout, "checkout", "-q", "--detach", "HEAD~1")
    old = _git(checkout, "rev-parse", "HEAD")
    with pytest.raises(t17_demo.StepFailed) as caught:
        t17_demo.require_pinned()
    assert old in str(caught.value)
    assert t17_demo.PINNED in str(caught.value)


@real_git
def test_old_files_at_the_pinned_commit_are_no_evidence(checkout: Path) -> None:
    _git(checkout, "checkout", "-q", "HEAD~1", "--", ".")
    with pytest.raises(t17_demo.StepFailed, match="has local changes"):
        t17_demo.require_pinned()


def test_a_folder_without_git_is_no_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(t17_demo, "SDK", _sdk(tmp_path))
    with pytest.raises(t17_demo.StepFailed) as caught:
        t17_demo.require_pinned()
    assert t17_demo.PINNED in str(caught.value)


@real_git
def test_the_program_refuses_a_real_checkout_at_another_commit(tmp_path: Path) -> None:
    sdk = _sdk(tmp_path)
    _git(sdk, "init", "-q")
    _git(sdk, "add", ".")
    _git(sdk, "commit", "-q", "-m", "another commit")
    run = _run_program(sdk, os.environ["PATH"], ["--check"])
    assert run.returncode == 1
    assert f"is at commit {_git(sdk, 'rev-parse', 'HEAD')}. tools/ci/pins.json names commit" in run.stderr
    assert t17_demo.PINNED in run.stderr
    assert "PASS" not in run.stdout
