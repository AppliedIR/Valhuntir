# ruff: noqa: F401, F811 - the fixtures imported below
"""One Valhuntir block at the top of each installed shell's startup file:
~/.bashrc when bash is on PATH, ~/.zshenv when zsh is (never from $SHELL).
It holds PATH, VHIR_CASES_DIR, VHIR_EXAMINER and Codex's CA, single-quoted,
is written last and only when it changes, and replaces the old scattered
lines. The CA-only remover cleans every candidate file. Under tmp_path."""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vhir_cli.commands import client_setup as cs

from .test_codex_setup import _setup, box, tls_box

BEGIN = "# BEGIN Valhuntir managed block (vhir setup client)"
END = "# END Valhuntir managed block"
SKEL = (
    "# ~/.bashrc\ncase $- in\n    *i*) ;;\n      *) return;;\nesac\nalias ll='ls -l'\n"
)
ZSHRC = "export USER_ZSH_LINE=1\n"
OLD = (
    '\n# Valhuntir Platform\nexport VHIR_EXAMINER="old"\n'
    'export PATH="/opt/old/bin:$PATH"  # vhir-path\nexport VHIR_CASES_DIR="/old/cases"\n'
    'eval "$(register-python-argcomplete vhir)"\n'
    "export CODEX_CA_CERTIFICATE=/old/ca.pem  # vhir-gateway-ca\n"
)
SHOW = 'command -v vhir; printf "%s|%s|%s" "$VHIR_CASES_DIR" "$VHIR_EXAMINER" "$CODEX_CA_CERTIFICATE"'
ZSH = shutil.which(
    "zsh"
)  # a real zsh runs the zsh -c legs; without one they're NOT-RUN-HERE
RUN = subprocess.run  # the box fixture fakes subprocess.run for setup's own git calls


def _exe(path: Path, body="exit 0\n"):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


@pytest.fixture
def sh(tls_box, tmp_path, monkeypatch):
    """A TLS SIFT box with bash on the stub PATH, no shell file yet, and the
    venv whose vhir runs setup; a decoy vhir for the env -i checks."""
    b = tls_box
    b.rc.unlink()
    b.bin, b.venv, b.decoy = (tmp_path / d for d in ("stub-bin", "venv/bin", "decoy"))
    for d in (b.bin, b.venv, b.decoy):
        d.mkdir(parents=True)
    for tool in ("bash", "git"):
        (b.bin / tool).symlink_to(shutil.which(tool))
    _exe(b.venv / "vhir")
    _exe(b.decoy / "vhir")
    monkeypatch.setattr(sys, "executable", str(b.venv / "python"))
    monkeypatch.setenv("PATH", str(b.bin))
    b.cases = str(tmp_path / "cases")
    monkeypatch.setenv("VHIR_CASES_DIR", b.cases)
    b.zshenv, b.zshrc = b.home / ".zshenv", b.home / ".zshrc"
    return b


def _zsh(b, bash=True):
    """zsh installed (the real one when there is one); bash too unless not."""
    (b.bin / "zsh").symlink_to(ZSH) if ZSH else _exe(b.bin / "zsh")
    if not bash:
        (b.bin / "bash").unlink()


def _src(b, shell="/bin/bash", rc="~/.bashrc", show=SHOW):
    r = RUN(
        [shell, "-c", f". {rc}; {show}"],
        env={"HOME": str(b.home), "PATH": f"{b.decoy}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=30,
    )
    return r.stdout


def _block(path: Path) -> list[str]:
    """The block, which must be the file's first lines and its only one."""
    lines = path.read_text().splitlines()
    assert lines[0] == BEGIN and lines.count(BEGIN) == 1 and END in lines
    return lines[: lines.index(END) + 1]


def _want(b, examiner="steve"):
    return f"{b.venv}/vhir\n{b.cases}|{examiner}|{b.ca}"


@pytest.mark.parametrize("on_path", [False, True], ids=["vhir", "setup-sift"])
def test_a_non_interactive_bash_gets_every_value(sh, monkeypatch, on_path):  # 003a
    sh.rc.write_text(SKEL)
    if on_path:  # setup-sift.sh puts the venv first on PATH, then runs vhir
        monkeypatch.setenv("PATH", f"{sh.venv}:{sh.bin}")
    _setup(sift="https://127.0.0.1:4508")
    assert _src(sh) == _want(sh)
    assert sh.rc.read_text().endswith("\n" + SKEL) and not sh.zshenv.exists()


def test_zsh_alone_gets_its_zshenv(sh):  # 003b
    _zsh(sh, bash=False)
    sh.zshrc.write_text(ZSHRC)
    _setup(sift="https://127.0.0.1:4508")
    assert f"export CODEX_CA_CERTIFICATE='{sh.ca}'" in _block(sh.zshenv)
    assert not sh.rc.exists() and sh.zshrc.read_text() == ZSHRC
    if ZSH:
        show = 'command -v vhir; printf "%s" "$CODEX_CA_CERTIFICATE"'
        assert _src(sh, ZSH, "/dev/null", show) == f"{sh.venv}/vhir\n{sh.ca}"


@pytest.mark.parametrize("before", [None, ""], ids=["no-file", "empty"])
def test_an_empty_or_missing_bashrc_becomes_the_block(sh, before):  # 003c
    if before is not None:
        sh.rc.write_text(before)
    _setup(sift="https://127.0.0.1:4508")
    assert sh.rc.read_text().splitlines() == _block(sh.rc)


def test_an_old_install_moves_into_one_block_first(sh):  # 003d
    sh.rc.write_text(SKEL + OLD)
    _setup(sift="https://127.0.0.1:4508")
    rest = sh.rc.read_text().splitlines()[len(_block(sh.rc)) :]
    assert (
        "\n".join(rest) + "\n"
        == SKEL + '\neval "$(register-python-argcomplete vhir)"\n'
    )
    assert _src(sh) == _want(sh)


COL0 = 'if [ -n "${SUDO_USER:-}" ]; then\nexport VHIR_EXAMINER="$SUDO_USER"\nfi\n'
DUP = 'export VHIR_EXAMINER="old"\n'


def test_a_users_own_line_stays_and_a_copied_old_line_goes(sh):  # 003d-own
    sh.rc.write_text(SKEL + DUP + COL0 + DUP)
    _setup(sift="https://127.0.0.1:4508")
    rest = sh.rc.read_text().splitlines()[len(_block(sh.rc)) :]
    assert "\n".join(rest) + "\n" == SKEL + COL0


def test_a_rerun_with_nothing_new_does_not_touch_the_file(sh):  # 003e
    sh.rc.write_text(SKEL)
    _setup(sift="https://127.0.0.1:4508")
    st, text = sh.rc.stat(), sh.rc.read_bytes()
    _setup(sift="https://127.0.0.1:4508")
    again = sh.rc.stat()
    assert sh.rc.read_bytes() == text and _block(sh.rc)
    assert (again.st_ino, again.st_mtime_ns, again.st_ctime_ns) == (
        st.st_ino,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_both_shells_get_the_same_block(sh, monkeypatch, platform):  # 003o
    monkeypatch.setattr(cs.sys, "platform", platform)
    _zsh(sh)
    sh.rc.write_text(SKEL)
    sh.zshrc.write_text(ZSHRC)
    _setup(sift="https://127.0.0.1:4508")
    assert _block(sh.rc) == _block(sh.zshenv)
    assert sh.zshrc.read_text() == ZSHRC and sh.zshenv.read_text().count("\n") == len(
        _block(sh.zshenv)
    )


def _lines(b):
    files = (b.rc, b.zshenv, b.zshrc)
    return [x for f in files if f.exists() for x in f.read_text().splitlines()]


def test_a_changed_value_rewrites_the_one_block(sh, monkeypatch):  # 003q
    _zsh(sh)
    sh.rc.write_text(SKEL)
    _setup(examiner="ex1")  # plain http: no CA
    assert not [x for x in _lines(sh) if "CODEX_CA_CERTIFICATE" in x]
    _setup(examiner="ex2", sift="https://127.0.0.1:4508")
    monkeypatch.setenv("VHIR_CASES_DIR", sh.cases + "2")
    _setup(examiner="ex2", sift="https://127.0.0.1:4508")
    for f in (sh.rc, sh.zshenv):
        block = _block(f)
        assert "export VHIR_EXAMINER='ex2'" in block
        assert f"export VHIR_CASES_DIR='{sh.cases}2'" in block
        assert f"export CODEX_CA_CERTIFICATE='{sh.ca}'" in block
    assert not [x for x in _lines(sh) if "ex1" in x or f"'{sh.cases}'" in x]
    _setup(examiner="ex2")  # run 4: http again drops the CA
    for f in (sh.rc, sh.zshenv):
        _block(f)
    assert not [
        x for x in _lines(sh) if "CODEX_CA_CERTIFICATE" in x or "vhir-gateway-ca" in x
    ]


def test_linked_files_are_written_through_their_links(sh, monkeypatch):  # 003r
    _zsh(sh)
    dot = sh.home / "dot"
    dot.mkdir()
    for link, name, text in ((sh.rc, "bashrc", SKEL), (sh.zshenv, "zshenv", ZSHRC)):
        (dot / name).write_text(text)
        link.symlink_to(dot / name)
    _setup(sift="https://127.0.0.1:4508")
    for link, name in ((sh.rc, "bashrc"), (sh.zshenv, "zshenv")):
        assert link.is_symlink() and link.resolve() == dot / name
        _block(dot / name)
    monkeypatch.setattr(cs, "_prompt_yn_strict", lambda *a, **k: True)
    cs._uninstall_codex_ca()
    assert sh.rc.is_symlink() and sh.zshenv.is_symlink()
    assert not [x for x in _lines(sh) if "CODEX_CA_CERTIFICATE" in x]


def test_special_characters_round_trip_and_never_run(sh, monkeypatch):  # 003s
    cases = f"{sh.home}/a b$c'd\"e`touch {sh.home}/pwned`"
    monkeypatch.setenv("VHIR_CASES_DIR", cases)
    _zsh(sh)
    _setup(examiner="o'brien $x", sift="https://127.0.0.1:4508")
    show = 'printf "%s|%s" "$VHIR_CASES_DIR" "$VHIR_EXAMINER"'
    assert _src(sh, show=show) == f"{cases}|o'brien $x"
    if ZSH:
        assert _src(sh, ZSH, "~/.zshenv", show) == f"{cases}|o'brien $x"
    assert not (sh.home / "pwned").exists()
    assert RUN(["/bin/bash", "-n", str(sh.rc)]).returncode == 0


OLD_CA = "export VHIR_EXAMINER=ex1\nexport CODEX_CA_CERTIFICATE=/old/ca.pem  # vhir-gateway-ca\n"
ORDERS = [
    ("rc", "zshrc", "zshenv"),
    ("zshrc", "zshenv", "rc"),
    ("zshenv", "rc", "zshrc"),
]


@pytest.mark.parametrize(
    "order,link", [(o, False) for o in ORDERS] + [(ORDERS[0], True)]
)
def test_the_ca_remover_cleans_every_file(sh, monkeypatch, order, link):  # 003p
    _zsh(sh)
    block = f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\nexport CODEX_CA_CERTIFICATE='{sh.ca}'\n{END}\n"
    for name in order:  # old lines with no "Valhuntir" text, and a block in ~/.zshenv
        f = getattr(sh, name)
        f.write_text((block if name == "zshenv" else "") + OLD_CA)
    if link:
        target = sh.home / "dot-zshrc"
        sh.zshrc.rename(target)
        sh.zshrc.symlink_to(target)
    monkeypatch.setattr(cs, "_prompt_yn_strict", lambda *a, **k: True)
    cs._uninstall_codex_ca()
    lines = _lines(sh)
    assert not [
        x for x in lines if "CODEX_CA_CERTIFICATE" in x or "vhir-gateway-ca" in x
    ]
    assert lines.count("export VHIR_EXAMINER=ex1") == 3 and lines.count(BEGIN) == 1
    assert sh.zshrc.is_symlink() == link


# --- 003t: the block is the last thing setup writes ---------------------------

STEPS = {
    "codex": ["_generate_config", "deploy_codex_assets", "_deploy_copy", "_write_codex_profile",
              "_codex_config_conflicts", "_codex_gateway_ca", "_record_client"],
    "claude-code": ["_generate_config", "_merge_and_write", "_deploy_claude_code_assets",
                    "_deploy_copy", "_record_client"],
}  # fmt: skip
NET = "  Internet MCPs"


def _begun(b):
    return BEGIN in _lines(b)


@pytest.mark.parametrize("client", list(STEPS))
def test_the_block_is_written_after_every_other_step(sh, monkeypatch, client):  # i-a
    _zsh(sh)
    sh.rc.write_text(SKEL)
    early = []

    def spy(name, fn):
        def w(*a, **k):
            if _begun(sh) and (name != "print" or (a and str(a[0]).startswith(NET))):
                early.append(name)
            return fn(*a, **k)

        return w

    for name in {n for steps in STEPS.values() for n in steps}:
        monkeypatch.setattr(cs, name, spy(name, getattr(cs, name)))
    monkeypatch.setattr(cs, "print", spy("print", print), raising=False)
    _setup(client=client, sift="https://127.0.0.1:4508")
    assert _begun(sh) and early == []


@pytest.mark.parametrize(
    "client,step", [(c, s) for c, steps in STEPS.items() for s in steps]
)
def test_a_failed_step_leaves_no_block(sh, monkeypatch, client, step):  # i-b
    _zsh(sh)
    sh.rc.write_text(SKEL)
    raised = []

    def fail(*a, **k):
        raised.append(step)
        raise OSError(f"forced: {step}")

    monkeypatch.setattr(cs, step, fail)
    with pytest.raises((SystemExit, OSError)) as e:
        _setup(client=client, sift="https://127.0.0.1:4508")
    assert raised and getattr(e.value, "code", 1) not in (0, None)
    assert not _begun(sh)


def test_a_missing_ca_still_gets_the_block(sh):  # i-c
    sh.ca.unlink()
    _setup(sift="https://127.0.0.1:4508")
    assert not [x for x in _block(sh.rc) if "CODEX_CA_CERTIFICATE" in x]


def test_a_kept_profile_still_gets_the_block(sh, monkeypatch):  # i-c
    monkeypatch.setattr(cs, "_write_codex_profile", lambda *a, **k: "kept")
    _setup(sift="https://127.0.0.1:4508")
    _block(sh.rc)


def test_no_endpoints_writes_no_block(sh, monkeypatch):  # i-c
    sh.rc.write_text(SKEL)
    monkeypatch.setattr(cs, "_resolve_sift", lambda *a: None)
    monkeypatch.setattr(cs, "_resolve_internet_mcps", lambda *a: (False, False))
    _setup(sift="https://127.0.0.1:4508")
    assert sh.rc.read_text() == SKEL


@pytest.mark.parametrize(
    "path",
    [
        "src/vhir_cli/commands/client_setup.py",
        "setup-client-linux.sh",
        "setup-client-macos.sh",
    ],
)
def test_the_markers_are_the_same_text_everywhere(path):  # 003n
    lines = (Path(__file__).parent.parent / path).read_text().splitlines()
    assert lines.count(BEGIN) >= 1 and lines.count(END) >= 1


# --- an update from an install with no block keeps the examiner ----------------


@pytest.mark.parametrize("source", ["env", "config"])
def test_an_update_keeps_the_old_installs_examiner(sh, monkeypatch, source):
    _setup(sift="https://127.0.0.1:4508")
    sh.rc.write_text(SKEL + OLD.replace('"old"', '"alice"'))  # the old version's lines
    for var in ("VHIR_EXAMINER", "VHIR_ANALYST"):
        monkeypatch.delenv(var, raising=False)
    if source == "env":  # the old line, read by the terminal vhir update runs in
        monkeypatch.setenv("VHIR_EXAMINER", "alice")
    else:
        (sh.home / ".vhir").mkdir(exist_ok=True)
        (sh.home / ".vhir" / "config.yaml").write_text("examiner: alice\n")
    cs.deploy_codex_assets()
    assert "export VHIR_EXAMINER='alice'" in _block(sh.rc)
    assert 'export VHIR_EXAMINER="alice"' not in sh.rc.read_text()


def test_an_update_with_no_examiner_set_keeps_the_blocks_line(sh, monkeypatch):
    _setup(examiner="ex1", sift="https://127.0.0.1:4508")
    for var in ("VHIR_EXAMINER", "VHIR_ANALYST"):
        monkeypatch.delenv(var, raising=False)
    cs.deploy_codex_assets()
    assert "export VHIR_EXAMINER='ex1'" in _block(sh.rc)


@pytest.mark.parametrize("link", [False, True], ids=["file", "linked-to-zshenv"])
def test_an_older_installs_zshrc_lines_go_and_it_gets_no_block(sh, link):
    _zsh(sh)
    if link:  # one file: it holds the block, and the block stays
        sh.zshrc.symlink_to(sh.zshenv)
    sh.zshrc.write_text(ZSHRC + OLD)
    _setup(sift="https://127.0.0.1:4508")
    if link:
        assert f"export CODEX_CA_CERTIFICATE='{sh.ca}'" in _block(sh.zshenv)
    else:
        rest = ZSHRC + '\neval "$(register-python-argcomplete vhir)"\n'
        assert sh.zshrc.read_text() == rest and _block(sh.zshenv)


@pytest.mark.parametrize("where", [".bashrc", ".zshrc"])
def test_an_update_keeps_the_old_installs_cases_folder(sh, monkeypatch, where):
    _setup(sift="https://127.0.0.1:4508")
    _zsh(sh)
    sh.rc.write_text(SKEL)
    (sh.home / where).write_text((SKEL if where == ".bashrc" else ZSHRC) + OLD)
    monkeypatch.delenv("VHIR_CASES_DIR")  # the old line is all that names it
    cs.deploy_codex_assets()
    for rc in (sh.rc, sh.zshenv):
        assert 'export VHIR_CASES_DIR="/old/cases"' in _block(rc)
    assert "VHIR_CASES_DIR" not in (sh.home / where).read_text().split(END)[-1]
    assert _src(sh).splitlines()[1].startswith("/old/cases|")


# --- Claude Code's CA line is vhir's too: carried, never dropped or added ------

# the base installer's line
NODE_OLD = "export NODE_EXTRA_CA_CERTS=/old/ca.pem  # vhir-gateway-ca\n"
CODEX_OLD = "export CODEX_CA_CERTIFICATE=/old/ca.pem  # vhir-gateway-ca\n"
NODE_KEPT = NODE_OLD.split("  #")[0]  # the line carried as it was, its mark gone


def _node(path: Path) -> list[str]:
    return [x for x in path.read_text().splitlines() if "NODE_EXTRA_CA_CERTS" in x]


@pytest.mark.parametrize("before", [".bashrc", ".zshrc", "block"])
def test_vhirs_claude_code_ca_line_stays_in_the_block_with_the_ca_now(sh, before):
    """An older install's line (either file) moves into each block; a block's
    line (the bash installer's) stays; both name the gateway's CA now."""
    _zsh(sh)
    sh.rc.write_text(SKEL)
    if before == "block":
        line = "export NODE_EXTRA_CA_CERTS='/old/ca.pem'"
        for f in (sh.rc, sh.zshenv):
            f.write_text(f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{line}\n{END}\n" + SKEL)
    else:
        old = SKEL if before == ".bashrc" else ZSHRC
        (sh.home / before).write_text(old + NODE_OLD)
    _setup(sift="https://127.0.0.1:4508")
    for rc in (sh.rc, sh.zshenv):
        assert _node(rc) == [f"export NODE_EXTRA_CA_CERTS='{sh.ca}'"], rc.read_text()
        assert _node(rc)[0] in _block(rc)
    assert not [x for x in _lines(sh) if "vhir-gateway-ca" in x]
    assert _src(sh, show='printf "%s" "$NODE_EXTRA_CA_CERTS"') == str(sh.ca)


def test_no_claude_code_ca_line_is_added_where_vhir_wrote_none(sh):
    sh.rc.write_text(SKEL)
    _setup(sift="https://127.0.0.1:4508")
    assert sh.ca.is_file() and _node(sh.rc) == []


def test_a_users_own_node_line_is_left_alone(sh):
    own = "export NODE_EXTRA_CA_CERTS=/my/bundle.pem\n"
    sh.rc.write_text(SKEL + own)
    _setup(sift="https://127.0.0.1:4508")
    assert sh.rc.read_text().endswith("\n" + SKEL + own)
    assert _node(sh.rc) == [own.strip()]


@pytest.mark.parametrize("rerun", [False, True], ids=["old-lines", "after-setup"])
def test_removing_codexs_ca_leaves_claude_codes(sh, monkeypatch, rerun):
    sh.rc.write_text(SKEL + NODE_OLD + CODEX_OLD)
    if rerun:
        _setup(sift="https://127.0.0.1:4508")
    monkeypatch.setattr(cs, "_prompt_yn_strict", lambda *a, **k: True)
    cs._uninstall_codex_ca()
    assert "CODEX_CA_CERTIFICATE" not in sh.rc.read_text()
    if rerun:
        assert _node(sh.rc) == [f"export NODE_EXTRA_CA_CERTS='{sh.ca}'"]
        assert _node(sh.rc)[0] in _block(sh.rc)
    else:
        assert _node(sh.rc) == [NODE_OLD.rstrip("\n")]


@pytest.mark.parametrize("ca", ["", None], ids=["no-ca", "none"])
@pytest.mark.parametrize("before", [".bashrc", "block"])
def test_with_no_ca_the_claude_code_line_is_kept_as_it_was(sh, before, ca):
    """ca "" (an http gateway, or no CA found) or None (keep the block's): the
    line vhir wrote is carried into the block as it was."""
    if before == "block":
        line = "export NODE_EXTRA_CA_CERTS='/old/ca.pem'"
        sh.rc.write_text(f"{BEGIN}\n{line}\n{END}\n" + SKEL)
    else:
        line = NODE_KEPT
        sh.rc.write_text(SKEL + NODE_OLD)
    cs._write_shell_block("ex1", ca)
    assert _node(sh.rc) == [line] and line in _block(sh.rc)
    assert "vhir-gateway-ca" not in sh.rc.read_text()


@pytest.mark.parametrize("ca", [True, False], ids=["ca", "no-ca"])
def test_an_update_carries_the_claude_code_line_into_the_block(sh, ca):
    _setup(sift="https://127.0.0.1:4508")
    sh.rc.write_text(sh.rc.read_text() + NODE_OLD)  # the base installer's line
    if not ca:
        sh.ca.unlink()
    cs.deploy_codex_assets()
    want = f"export NODE_EXTRA_CA_CERTS='{sh.ca}'" if ca else NODE_KEPT
    assert _node(sh.rc) == [want] and want in _block(sh.rc)
    assert "vhir-gateway-ca" not in sh.rc.read_text()


def test_claude_code_setup_carries_the_line_as_it_was(sh):
    sh.rc.write_text(SKEL + NODE_OLD)
    _setup(client="claude-code", sift="https://127.0.0.1:4508")
    assert _node(sh.rc) == [NODE_KEPT] and NODE_KEPT in _block(sh.rc)
    assert "vhir-gateway-ca" not in sh.rc.read_text()
    assert _src(sh, show='printf "%s" "$NODE_EXTRA_CA_CERTS"') == "/old/ca.pem"


# --- a write failing partway: the files as they were, and a rerun moves the lines --

FAULTS = ["write", "rename"]


def _fault(monkeypatch, name: str, how: str):
    """The write of ~/name fails partway: its new text half written and then
    the disk full, or the rename over it refused. Returns what ends the fault."""
    on = [True]
    if how == "write":
        real_write = Path.write_bytes

        def write_bytes(self, data):
            if on[0] and self.name == name + ".vhir-new":
                real_write(self, data[: len(data) // 2])
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_write(self, data)

        monkeypatch.setattr(Path, "write_bytes", write_bytes)
    else:
        real_replace = os.replace

        def replace(src, dst, *a, **k):
            if on[0] and Path(dst).name == name:
                raise OSError(errno.EBUSY, "Device or resource busy")
            return real_replace(src, dst, *a, **k)

        monkeypatch.setattr(os, "replace", replace)
    return lambda: on.clear() or on.append(False)


def _bytes(path: Path) -> bytes | None:
    return path.read_bytes() if path.exists() else None


@pytest.mark.parametrize("how", FAULTS)
def test_a_write_failing_partway_leaves_the_shell_file_as_it_was(sh, monkeypatch, how):
    """The old lines move into the block in one write of the file: when it
    fails, the file is byte for byte as before, and a rerun moves them."""
    sh.rc.write_text(SKEL + OLD + NODE_OLD)
    before = sh.rc.read_bytes()
    stop = _fault(monkeypatch, ".bashrc", how)
    cs._write_shell_block("ex1", str(sh.ca))
    assert sh.rc.read_bytes() == before
    stop()
    cs._write_shell_block("ex1", str(sh.ca))
    assert _node(sh.rc) == [f"export NODE_EXTRA_CA_CERTS='{sh.ca}'"]
    assert _node(sh.rc)[0] in _block(sh.rc)
    assert "vhir-gateway-ca" not in sh.rc.read_text()


@pytest.mark.parametrize("how", FAULTS)
@pytest.mark.parametrize("failing", [".bashrc", ".zshenv"])
def test_a_failed_block_write_leaves_the_old_lines_where_they_were(
    sh, monkeypatch, failing, how
):
    """An older install's lines in ~/.zshrc move into each block. When a
    block's write fails partway (bash alone, or zsh too), ~/.zshrc and the
    failing file are byte for byte as before: the lines aren't dropped from
    every file a shell reads. A rerun moves them."""
    if failing == ".zshenv":
        _zsh(sh)
    blocks = [sh.rc, sh.zshenv] if failing == ".zshenv" else [sh.rc]
    sh.rc.write_text(SKEL)
    sh.zshrc.write_text(ZSHRC + OLD + NODE_OLD)
    before = {p: _bytes(p) for p in (sh.zshrc, sh.home / failing)}
    stop = _fault(monkeypatch, failing, how)
    cs._write_shell_block("ex1", str(sh.ca))
    assert {p: _bytes(p) for p in before} == before
    stop()
    cs._write_shell_block("ex1", str(sh.ca))
    rest = ZSHRC + '\neval "$(register-python-argcomplete vhir)"\n'
    assert sh.zshrc.read_text() == rest
    for rc in blocks:
        assert _node(rc) == [f"export NODE_EXTRA_CA_CERTS='{sh.ca}'"], rc
        assert _node(rc)[0] in _block(rc)


@pytest.mark.parametrize("unlink", [True, False], ids=["removed", "unlink-fails"])
@pytest.mark.parametrize("how", FAULTS)
def test_a_failed_block_write_leaves_zshrc_and_no_temp_file(
    sh, monkeypatch, capsys, how, unlink
):
    """A failed block write leaves ~/.zshrc byte for byte as it was, and the
    note names the file that failed and says nothing moved. Our temp file is
    removed, or the note says it couldn't be."""
    sh.rc.write_text(SKEL)
    sh.zshrc.write_text(ZSHRC + OLD + NODE_OLD)
    before = sh.zshrc.read_bytes()
    rc, zshrc = (Path(os.path.realpath(p)) for p in (sh.rc, sh.zshrc))
    tmp = rc.with_name(".bashrc.vhir-new")
    if not unlink:
        real_unlink = Path.unlink

        def refuse(self, *a, **k):
            if self.name == tmp.name:
                raise OSError(errno.EACCES, "Permission denied")
            return real_unlink(self, *a, **k)

        monkeypatch.setattr(Path, "unlink", refuse)
    _fault(monkeypatch, ".bashrc", how)
    capsys.readouterr()
    cs._write_shell_block("ex1", str(sh.ca))
    out = capsys.readouterr().out
    assert sh.zshrc.read_bytes() == before
    assert f"Note: nothing moved from {zshrc}: {rc} couldn't be changed." in out
    assert tmp.exists() is not unlink
    assert (f"Note: {tmp} couldn't be removed" in out) is not unlink
