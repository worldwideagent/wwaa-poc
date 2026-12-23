"""A failing payment race step says why, and which SDK commit the exercise needs."""

from __future__ import annotations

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
