"""The out-of-date SIFT tools warning: Volatility 3 that can't save symbols, no Hayabusa,
no Plaso.

A SANS OVA from April 2026 ships Volatility 3 2.27.0 in a root-owned folder,
so every Windows plugin fails with "Cannot write necessary symbol file", and
has no Hayabusa. Setup ended without saying so. These run the check against
stub tools in a scratch PATH and HOME: a stub Python prints what Volatility's
constants would (its version, then its symbol folders).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

import vhir_cli.commands.setup as setup
from tests import test_update
from tests.test_reconnect_hint import _run
from vhir_cli import human_steps, sift_tools
from vhir_cli.commands.update import cmd_update

TEXT = (
    "Some SIFT tools are out of date and parts of Valhuntir won't work with them "
    "({}). Update SIFT with: `sudo cast install teamdfir/sift` "
    "(15-20 minutes on the SANS OVA; if it reports failed states, run it again, "
    "since a download outage can cause them), then re-run "
    "`~/.vhir/src/sift-mcp/setup-sift.sh` "
    "with the same options you installed with (your shell history has the command)."
)
VOL = "Volatility 3 {}: memory analysis fails"
HAYABUSA = "Hayabusa missing: no event-log detections"
# Valhuntir's installer only; only when Hayabusa is missing
CHOICE = (
    " For Hayabusa, run `vhir setup hayabusa` (installs the current Hayabusa "
    "release; the current SIFT release doesn't include it)."
)
# Hayabusa the only problem: no SIFT update named
ONLY_HAYABUSA = HAYABUSA + "." + CHOICE
PLASO = "Plaso missing: no disk-image or container ingest"
# Plaso's own install guide; no install source picked
PLASO_CHOICE = (
    " For Plaso, install it as its own guide describes: "
    "https://plaso.readthedocs.io/en/latest/sources/user/Users-Guide.html"
)
ONLY_PLASO = PLASO + "." + PLASO_CHOICE


def _exe(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)
    return path


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A scratch HOME and a PATH holding only the stubs (plus the shell's own tools)."""
    home = tmp_path / "home"
    home.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin")
    # /usr/bin's own python3 and any hayabusa there must not be found
    monkeypatch.setattr(
        sift_tools,
        "_search_path",
        lambda: os.pathsep.join([str(home / ".local" / "bin"), str(bin_dir)]),
    )

    # Plaso is there unless a row takes it away
    _exe(bin_dir / "log2timeline.py", "#!/bin/sh\n")

    class Box:
        pass

    b = Box()
    b.home, b.bin, b.tmp = home, bin_dir, tmp_path
    return b


def _python(box, name: str, version: str, folders: list[Path], rc: int = 0) -> Path:
    """A stub interpreter that answers the constants probe (-E -c) and, running
    Volatility bare, prints its banner and exits 2 as Volatility 3 does."""
    lines = [" ".join(version.split("."))] + [str(f) for f in folders]
    body = "".join(f"echo '{ln}'\n" for ln in lines)
    return _exe(
        box.tmp / "py" / name / "python3",
        f'#!/bin/sh\nif [ "$1" = "-E" ]; then\n{body}exit {rc}\nfi\n'
        f"echo 'Volatility 3 Framework {version}' >&2\nexit 2\n",
    )


def _vol(box, name: str, interp: str) -> Path:
    return _exe(box.bin / name, f"#!{interp}\nimport sys\n")


def _locked(box, name: str) -> Path:
    """A symbols folder the user can't write (root-owned on SIFT)."""
    d = box.tmp / name / "symbols"
    d.mkdir(parents=True)
    d.chmod(0o555)
    return d


def _hayabusa(box, where: Path) -> None:
    _exe(where / "hayabusa", "#!/bin/sh\n")


def test_volatility_2_27_in_a_folder_the_user_cannot_write_is_named(box):
    py = _python(box, "opt", "2.27.0", [_locked(box, "a"), _locked(box, "b")])
    _vol(box, "vol", str(py))
    _hayabusa(box, box.bin)
    assert sift_tools.warning() == TEXT.format(VOL.format("2.27.0"))


def test_an_older_volatility_the_user_owns_is_not_named(box):
    # a pipx 2.26.2 in $HOME: it can save its own symbols
    own = box.home / ".local/share/pipx/venvs/volatility3/symbols"
    own.mkdir(parents=True)
    py = _python(box, "pipx", "2.26.2", [_locked(box, "a"), own])
    _vol(box, "vol", str(py))
    _hayabusa(box, box.bin)
    assert sift_tools.warning() is None


def test_a_symbols_folder_not_made_yet_counts_when_its_parent_is_writable(box):
    py = _python(box, "opt", "2.27.0", [_locked(box, "a"), box.home / "v" / "symbols"])
    _vol(box, "vol", str(py))
    assert sift_tools.volatility_problem() is None


def test_volatility_2_28_is_not_named_even_with_root_owned_folders(box):
    py = _python(box, "opt", "2.28.2", [_locked(box, "a"), _locked(box, "b")])
    _vol(box, "vol", str(py))
    _hayabusa(box, box.bin)
    assert sift_tools.warning() is None


def test_no_hayabusa_is_named(box):
    py = _python(box, "opt", "2.28.2", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    assert sift_tools.warning() == ONLY_HAYABUSA


def test_a_missing_hayabusa_alone_does_not_send_the_user_to_cast(box):
    # SANS's installer has no Hayabusa: updating SIFT would install nothing
    py = _python(box, "opt", "2.28.2", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    text = sift_tools.warning()
    assert "cast" not in text and "setup-sift.sh" not in text
    assert "`vhir setup hayabusa`" in text


def test_the_rerun_advice_keeps_the_install_flags(box):
    # Both `vhir update` and setup-sift.sh print this warning. A remote box
    # re-run flagless reconfigures the gateway as a local install, and the
    # manifest keeps no flags, so the advice sends the user to their history.
    py = _python(box, "opt", "2.27.0", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    text = sift_tools.warning()
    assert (
        "` with the same options you installed with "
        "(your shell history has the command). For Hayabusa" in text
    )
    assert "./setup-sift.sh" not in text and "5 minutes" not in text


def _manifest(home: Path, manifest) -> None:
    (home / ".vhir").mkdir(parents=True, exist_ok=True)
    text = manifest if isinstance(manifest, str) else json.dumps(manifest)
    (home / ".vhir" / "manifest.json").write_text(text)


def test_the_installer_is_named_from_the_manifests_source(box):
    # `--install-dir` moves the tree: source is the sift-mcp folder itself
    _manifest(box.home, {"source": "/srv/tools/sift-mcp", "venv": "/srv/venv"})
    assert sift_tools.installer() == "/srv/tools/sift-mcp/setup-sift.sh"
    _hayabusa(box, box.bin)
    py = _python(box, "opt", "2.27.0", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    text = sift_tools.warning()
    assert "then re-run `/srv/tools/sift-mcp/setup-sift.sh` with the same" in text
    assert "sift-mcp/sift-mcp" not in text and "~/.vhir" not in text


def test_an_installer_path_with_a_space_is_quoted_to_paste(box):
    _manifest(box.home, {"source": "/srv/my tools/sift-mcp"})
    assert sift_tools.installer() == "'/srv/my tools/sift-mcp/setup-sift.sh'"


@pytest.mark.parametrize(
    "manifest",
    [
        None,
        {"venv": "/srv/venv"},
        {"source": ""},
        {"source": "  "},
        {"source": 7},
        {"source": None},
        ["source"],
        "{not json",
        "",
    ],
)
def test_without_a_source_the_default_installer_is_named(box, manifest):
    if manifest is not None:
        _manifest(box.home, manifest)
    assert sift_tools.installer() == "~/.vhir/src/sift-mcp/setup-sift.sh"


def test_an_unreadable_manifest_names_the_default_installer(box):
    (box.home / ".vhir" / "manifest.json").mkdir(parents=True)  # read raises
    assert sift_tools.installer() == "~/.vhir/src/sift-mcp/setup-sift.sh"


def test_both_are_named_in_one_warning(box):
    py = _python(box, "opt", "2.27.0", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    assert (
        sift_tools.warning()
        == TEXT.format(f"{VOL.format('2.27.0')}; {HAYABUSA}") + CHOICE
    )


def test_the_hayabusa_choice_is_only_for_a_missing_hayabusa(box):
    py = _python(box, "opt", "2.27.0", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    _hayabusa(box, box.bin)
    text = sift_tools.warning()
    assert text == TEXT.format(VOL.format("2.27.0"))
    assert "vhir setup hayabusa" not in text


def test_no_plaso_is_named_with_what_needs_it_and_its_own_install_guide(box):
    py = _python(box, "opt", "2.28.2", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    _hayabusa(box, box.bin)
    (box.bin / "log2timeline.py").unlink()
    text = sift_tools.warning()
    assert text == ONLY_PLASO
    # no install source picked, nothing installed for the user
    assert "cast" not in text and "apt" not in text and "pip" not in text
    assert "setup-sift.sh" not in text and "vhir setup" not in text


def test_with_plaso_there_nothing_is_said_of_it(box):
    py = _python(box, "opt", "2.28.2", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    _hayabusa(box, box.bin)
    assert sift_tools.warning() is None
    assert not sift_tools.plaso_missing()


def test_plaso_and_hayabusa_missing_are_named_together_each_its_own_way(box):
    py = _python(box, "opt", "2.28.2", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    (box.bin / "log2timeline.py").unlink()
    assert sift_tools.warning() == (f"{HAYABUSA}; {PLASO}." + CHOICE + PLASO_CHOICE)


def test_a_sift_update_names_the_plaso_guide_after_its_own_step(box):
    py = _python(box, "opt", "2.27.0", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    _hayabusa(box, box.bin)
    (box.bin / "log2timeline.py").unlink()
    assert sift_tools.warning() == (
        TEXT.format(f"{VOL.format('2.27.0')}; {PLASO}") + PLASO_CHOICE
    )


def test_plaso_in_local_bin_counts_though_not_on_path(box):
    (box.bin / "log2timeline.py").unlink()
    _exe(box.home / ".local" / "bin" / "log2timeline.py", "#!/bin/sh\n")
    assert not sift_tools.plaso_missing()


def test_setup_sift_says_plaso_is_missing_only_on_a_box_without_it(box):
    # setup-sift.sh: `timeout 60 "$VENV_PYTHON" -m vhir_cli.sift_tools 2>/dev/null`
    _vol(box, "vol", str(_python(box, "opt", "2.28.2", [_locked(box, "a")])))
    _hayabusa(box, box.bin)
    src = str(Path(sift_tools.__file__).parents[1])
    paths = [src, os.environ.get("PYTHONPATH", "")]
    env = {
        **os.environ,
        "HOME": str(box.home),
        "PATH": str(box.bin),
        "PYTHONPATH": os.pathsep.join(p for p in paths if p),
    }

    def installer_says() -> str:
        run = subprocess.run(
            [sys.executable, "-m", "vhir_cli.sift_tools"],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=box.tmp,
            env=env,
        )
        assert run.returncode == 0, run.stderr
        return run.stdout

    assert installer_says() == ""
    (box.bin / "log2timeline.py").unlink()
    assert installer_says() == ONLY_PLASO + "\n"


def test_hayabusa_in_local_bin_counts_though_not_on_path(box):
    # cast links it into ~/.local/bin, on the login PATH only; the gateway adds it
    _hayabusa(box, box.home / ".local" / "bin")
    assert not sift_tools.hayabusa_missing()


def test_local_bin_is_searched_with_the_real_path(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".local" / "bin").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"/usr/bin{os.pathsep}/bin")
    assert sift_tools._search_path().split(os.pathsep) == [
        str(home / ".local" / "bin"),
        "/usr/bin",
        "/bin",
    ]


def test_local_bin_already_on_path_keeps_its_place(tmp_path, monkeypatch):
    # the gateway adds ~/.local/bin only when it's missing (prepend_local_bin)
    home = tmp_path / "home"
    local_bin = home / ".local" / "bin"
    local_bin.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    path = os.pathsep.join(["/opt/x/bin", str(local_bin), "/usr/bin"])
    monkeypatch.setenv("PATH", path)
    assert sift_tools._search_path() == path


def test_a_missing_local_bin_is_not_added(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PATH", f"/usr/bin{os.pathsep}/bin")
    assert sift_tools._search_path() == f"/usr/bin{os.pathsep}/bin"


def test_a_vol3_that_is_not_volatility_is_skipped_as_the_ingest_does(box):
    # the ingest runs each candidate bare and takes the first with the banner
    _exe(box.bin / "vol3", "#!/bin/sh\necho 'some other tool'\n")
    py = _python(box, "opt", "2.27.0", [_locked(box, "a")])
    _vol(box, "vol", str(py))
    assert sift_tools.volatility_problem() == "Volatility 3 2.27.0"


def test_a_writable_basepath_whose_windows_folder_is_not_is_named(box):
    # 2.27 saves a Windows kernel's symbols in <basepath>/windows/<pdb>/, and
    # Volatility ships framework/symbols/windows: the basepath alone can be writable
    base = box.tmp / "framework" / "symbols"
    (base / "windows").mkdir(parents=True)
    (base / "windows").chmod(0o555)
    py = _python(box, "opt", "2.27.0", [_locked(box, "a"), base])
    _vol(box, "vol", str(py))
    assert sift_tools.volatility_problem() == "Volatility 3 2.27.0"


def test_an_env_shebang_runs_the_python_on_path(box):
    py = _python(box, "env", "2.27.0", [_locked(box, "a")])
    _exe(box.bin / "python3", f'#!/bin/sh\nexec "{py}" "$@"\n')
    _vol(box, "vol", "/usr/bin/env python3")
    assert sift_tools.volatility_problem() == "Volatility 3 2.27.0"


def test_vol3_is_tried_before_vol_as_the_ingest_does(box):
    old = _python(box, "old", "2.27.0", [_locked(box, "a")])
    new = _python(box, "new", "2.28.2", [_locked(box, "b")])
    _vol(box, "vol3", str(new))
    _vol(box, "vol", str(old))
    assert sift_tools.volatility_problem() is None


def test_python_m_volatility3_is_the_last_resort(box):
    py = _python(box, "m", "2.27.0", [_locked(box, "a")])
    _exe(box.bin / "python3", f'#!/bin/sh\nexec "{py}" "$@"\n')
    assert sift_tools.volatility_problem() == "Volatility 3 2.27.0"


@pytest.mark.parametrize(
    "case",
    ["probe fails", "no volatility", "not a python script", "garbled version"],
)
def test_what_it_could_not_measure_is_not_named(box, case):
    if case == "probe fails":
        py = _python(box, "x", "2.27.0", [_locked(box, "a")], rc=1)
        _vol(box, "vol", str(py))
    elif case == "not a python script":
        _vol(box, "vol", "/bin/sh")
    elif case == "garbled version":
        py = _python(box, "x", "two.27", [_locked(box, "a")])
        _vol(box, "vol", str(py))
    assert sift_tools.volatility_problem() is None


def test_the_module_prints_the_warning_or_nothing(box, capsys):
    _hayabusa(box, box.bin)
    assert sift_tools.main() == 0 and capsys.readouterr().out == ""
    (box.bin / "hayabusa").unlink()
    assert sift_tools.main() == 0
    assert capsys.readouterr().out == ONLY_HAYABUSA + "\n"


def test_setup_test_prints_it_before_the_gateway_is_reached(monkeypatch, capsys):
    monkeypatch.setattr(sift_tools, "warning", lambda: "TOOLS ARE OLD")
    import vhir_cli.gateway as gateway

    def no_gateway():
        raise RuntimeError("no gateway here")

    monkeypatch.setattr(gateway, "get_local_gateway_url", no_gateway)
    with pytest.raises(RuntimeError):
        setup._run_connectivity_test()
    assert "\n  WARNING: TOOLS ARE OLD\n" in capsys.readouterr().out


def test_setup_test_can_leave_it_to_the_caller(monkeypatch, capsys):
    monkeypatch.setattr(sift_tools, "warning", lambda: "TOOLS ARE OLD")
    import vhir_cli.gateway as gateway

    def no_gateway():
        raise RuntimeError("no gateway here")

    monkeypatch.setattr(gateway, "get_local_gateway_url", no_gateway)
    with pytest.raises(RuntimeError):
        setup._run_connectivity_test(sift_tools=False)
    assert "TOOLS ARE OLD" not in capsys.readouterr().out


def test_a_check_that_breaks_is_reported_not_raised(monkeypatch, capsys):
    def broken():
        raise PermissionError("denied")

    monkeypatch.setattr(sift_tools, "warning", broken)
    setup._print_sift_tools_warning()
    assert capsys.readouterr().out == (
        "\n  SIFT tools: couldn't check (PermissionError: denied)\n"
    )


manifest_dir = test_update.manifest_dir  # the update tests' install layout


@pytest.mark.parametrize("no_restart", [False, True])
def test_vhir_update_ends_with_it_and_the_smoke_test_leaves_it_out(
    manifest_dir, capsys, monkeypatch, no_restart
):
    # The problem prints in the run's output, its fixing step in the block
    monkeypatch.setattr(
        sift_tools, "warning_parts", lambda: ("TOOLS ARE OLD", "UPDATE THEM")
    )
    with (
        patch("pathlib.Path.home", return_value=manifest_dir[0]),
        patch("subprocess.run", side_effect=_run(0)),
        patch("vhir_cli.commands.client_setup._deploy_claude_code_assets"),
        patch("vhir_cli.commands.setup._run_connectivity_test") as smoke,
        patch("time.sleep"),
    ):
        cmd_update(test_update._make_args(no_restart=no_restart), {})
    got = capsys.readouterr()
    out = got.out
    assert out.endswith("\n  WARNING: TOOLS ARE OLD\n")
    assert out.count("TOOLS ARE OLD") == 1
    assert "UPDATE THEM" not in out
    block = got.err[got.err.rindex(human_steps.OPEN) :]
    assert "\n  UPDATE THEM\n" in block
    smoke.assert_not_called()  # update no longer runs it


# A Volatility 2.27.0 that can't save its symbols, and no Hayabusa: the SIFT
# update, with its installer, is named only when a SIFT tool is out of date
BOTH = f"{VOL.format('2.27.0')}; {HAYABUSA}"


def _named(installer: str, problems: str) -> str:
    return TEXT.format(problems).replace(
        "`~/.vhir/src/sift-mcp/setup-sift.sh`", f"`{installer}`"
    )


def test_setup_sift_runs_the_module_and_gets_the_manifests_installer(box):
    # setup-sift.sh: `timeout 60 "$VENV_PYTHON" -m vhir_cli.sift_tools 2>/dev/null`
    _manifest(box.home, {"source": "/opt/ir/sift-mcp"})
    _vol(box, "vol", str(_python(box, "opt", "2.27.0", [_locked(box, "a")])))
    src = str(Path(sift_tools.__file__).parents[1])
    paths = [src, os.environ.get("PYTHONPATH", "")]
    env = {
        **os.environ,
        "HOME": str(box.home),
        "PATH": str(box.bin),  # the stub Volatility only: no Hayabusa
        "PYTHONPATH": os.pathsep.join(p for p in paths if p),
    }
    run = subprocess.run(
        [sys.executable, "-m", "vhir_cli.sift_tools"],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=box.tmp,
        env=env,
    )
    assert run.returncode == 0
    want = _named("/opt/ir/sift-mcp/setup-sift.sh", BOTH) + CHOICE + "\n"
    assert run.stdout == want


def test_setup_test_prints_the_manifests_installer(box, capsys):
    _manifest(box.home, {"source": "/opt/ir/sift-mcp"})
    _vol(box, "vol", str(_python(box, "opt", "2.27.0", [_locked(box, "a")])))
    setup._print_sift_tools_warning()
    want = _named("/opt/ir/sift-mcp/setup-sift.sh", BOTH) + CHOICE
    assert capsys.readouterr().out == "\n  WARNING: " + want + "\n"


def test_vhir_update_names_the_installer_it_updated_from(
    manifest_dir, capsys, monkeypatch
):
    monkeypatch.setattr(sift_tools, "volatility_problem", lambda: "Volatility 3 2.27.0")
    monkeypatch.setattr(sift_tools, "hayabusa_missing", lambda: True)
    # Plaso is there, whatever the machine running the tests has
    monkeypatch.setattr(sift_tools, "plaso_missing", lambda: False)
    home = manifest_dir[0]
    with (
        patch("pathlib.Path.home", return_value=home),
        patch("subprocess.run", side_effect=_run(0)),
        patch("vhir_cli.commands.client_setup._deploy_claude_code_assets"),
        patch("vhir_cli.commands.setup._run_connectivity_test"),
        patch("time.sleep"),
    ):
        cmd_update(test_update._make_args(), {})
    installer = str(home / ".vhir" / "src" / "sift-mcp" / "setup-sift.sh")
    problem, step = _named(installer, BOTH).split(" Update SIFT with: ")
    got = capsys.readouterr()  # the problem prints here, the step in the block
    assert got.out.endswith("\n  WARNING: " + problem + "\n")
    block = got.err[got.err.rindex(human_steps.OPEN) :]
    assert f"\n  Update SIFT with: {step}{CHOICE}\n" in block
