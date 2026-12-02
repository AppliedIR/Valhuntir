# ruff: noqa: F401, F811 - the fixtures imported below
"""The Linux and macOS client scripts keep VHIR_EXAMINER and the gateway's CA
(Codex's and Claude Code's) in the one Valhuntir block at the top of each
installed shell's file, and their uninstall removes it from every candidate,
with or without ~/vhir. Only the script's own blocks run, in a scratch HOME."""

from __future__ import annotations

import shlex
import shutil

import pytest

from .test_client_scripts_codex import (
    SCRIPTS,
    TOKEN,
    _ca,
    _claude_block,
    _codex_block,
    run,
)
from .test_shell_block import (
    BEGIN,
    END,
    NODE_OLD,
    RUN,
    SKEL,
    ZSH,
    ZSHRC,
    _block,
    _exe,
    _node,
)

VHIR = ("VHIR_", "CODEX_CA", "NODE_EXTRA", "vhir-gateway-ca", "Valhuntir")


def _examiner(text):
    start = text.index('if [[ -z "$EXAMINER_NAME" ]]; then')
    end = 'export VHIR_EXAMINER="$EXAMINER_NAME"\n'
    return text[start : text.index(end, start) + len(end)]


def _uninstall(text):
    start = text.index("if $UNINSTALL; then")
    return text[start : text.index("\nfi\n", text.index("Uninstall complete.")) + 4]


def _shells(run, bash=True, zsh=False):
    b = run.home.parent / "bin"
    for name, want, real in (("bash", bash, shutil.which("bash")), ("zsh", zsh, ZSH)):
        (b / name).unlink(missing_ok=True)
        if want:
            (b / name).symlink_to(real) if real else _exe(b / name)


def _install(
    run, script, examiner="ex1", url="https://sift.example:4508", answer="", claude=True
):
    """The examiner step, then Codex's block, then Claude Code's CA block (claude)."""
    (run.home / ".vhir").mkdir(exist_ok=True)
    text = SCRIPTS[script]
    head = (
        f'EXAMINER_NAME="{examiner}"\nValhuntir_CONFIG="$HOME/.vhir/config.yaml"\n'
        f"prompt() {{ printf '%s' {shlex.quote(answer)}; }}\n"
        f'GATEWAY_URL="{url}"\nGATEWAY_TOKEN="{TOKEN}"\nBACKENDS="forensic-mcp\ncase-mcp"\n'
        "CA_CERT=\n"
    )
    body = head + _examiner(text) + "CLIENT=codex\n" + _codex_block(text)
    body += ("CLIENT=claude-code\n" + _claude_block(text)) if claude else ""
    code, out = run.go(script, body)
    assert code == 0, out
    return out


def _remove(run, script):
    code, out = run.go(script, "UNINSTALL=true\n" + _uninstall(SCRIPTS[script]))
    assert code == 0, out
    return out


def _env(run, rc="~/.bashrc", shell="/bin/bash"):
    show = 'printf "%s|%s|%s" "$VHIR_EXAMINER" "$CODEX_CA_CERTIFICATE" "$NODE_EXTRA_CA_CERTS"'
    r = RUN([shell, "-c", f". {rc}; {show}"], env={"HOME": str(run.home), "PATH": "/usr/bin:/bin"},
            capture_output=True, text=True, timeout=30)  # fmt: skip
    return r.stdout


def _vhir_lines(run):
    names = (".bashrc", ".zshenv", ".zshrc")
    files = [run.home / n for n in names if (run.home / n).exists()]
    return [
        x
        for f in files
        for x in f.read_text().splitlines()
        if any(v in x for v in VHIR)
    ]


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_bash_gets_the_examiner_and_both_cas_first(run, script):  # 003g
    _shells(run)
    rc = run.home / ".bashrc"
    rc.write_text(SKEL)
    ca = _ca(run.home)
    _install(run, script)
    assert _env(run) == f"ex1|{ca}|{ca}" and rc.read_text().endswith("\n" + SKEL)


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_zsh_alone_gets_its_zshenv(run, script):  # 003h
    _shells(run, bash=False, zsh=True)
    (run.home / ".zshrc").write_text(ZSHRC)
    ca = _ca(run.home)
    _install(run, script)
    assert "export VHIR_EXAMINER='ex1'" in _block(run.home / ".zshenv")
    assert (run.home / ".zshrc").read_text() == ZSHRC and not (
        run.home / ".bashrc"
    ).exists()
    if ZSH:
        assert _env(run, "~/.zshenv", ZSH) == f"ex1|{ca}|{ca}"


@pytest.mark.parametrize("before", [None, ""], ids=["003j-no-file", "003i-empty"])
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_an_empty_or_missing_bashrc_becomes_the_block(run, script, before):
    _shells(run)
    rc = run.home / ".bashrc"
    if before is not None:
        rc.write_text(before)
    _ca(run.home)
    _install(run, script)
    assert rc.read_text().splitlines() == _block(rc)


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_an_old_install_moves_into_one_block_first(run, script):  # 003k
    _shells(run)
    rc = run.home / ".bashrc"
    rc.write_text(SKEL + 'export VHIR_EXAMINER="old"\nexport Valhuntir_EXAMINER="old"\n'
                  "export CODEX_CA_CERTIFICATE=/old/ca.pem  # vhir-gateway-ca\n")  # fmt: skip
    ca = _ca(run.home)
    _install(run, script)
    block = _block(rc)
    assert (
        rc.read_text() == "\n".join(block) + "\n" + SKEL
        and _env(run) == f"ex1|{ca}|{ca}"
    )


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_rerun_does_not_touch_the_file(run, script):  # 003l
    _shells(run)
    rc = run.home / ".bashrc"
    rc.write_text(SKEL)
    _ca(run.home)
    _install(run, script)
    st, text = rc.stat(), rc.read_bytes()
    _install(run, script)
    again = rc.stat()
    assert rc.read_bytes() == text and _block(rc)
    assert (again.st_ino, again.st_mtime_ns, again.st_ctime_ns) == (
        st.st_ino,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )


@pytest.mark.parametrize("workspace", [False, True], ids=["003m-no-vhir", "with-vhir"])
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_both_shells_get_one_block_and_uninstall_leaves_nothing(
    run, script, workspace
):  # 003o
    _shells(run, zsh=True)
    rc, zshrc, zshenv = (run.home / n for n in (".bashrc", ".zshrc", ".zshenv"))
    rc.write_text(SKEL)
    zshrc.write_text(ZSHRC)
    _ca(run.home)
    _install(run, script)
    assert _block(rc) == _block(zshenv) and zshrc.read_text() == ZSHRC
    if workspace:
        (run.home / "vhir").mkdir()
    _remove(run, script)
    assert (
        rc.read_text() == SKEL and zshrc.read_text() == ZSHRC and _vhir_lines(run) == []
    )


OLD = "export CODEX_CA_CERTIFICATE=/old/ca.pem  # vhir-gateway-ca\nexport VHIR_EXAMINER=ex1\n"
ORDERS = [(".bashrc", ".zshrc", ".zshenv"), (".zshrc", ".zshenv", ".bashrc"),
          (".zshenv", ".bashrc", ".zshrc")]  # fmt: skip


@pytest.mark.parametrize(
    "order,link", [(o, False) for o in ORDERS] + [(ORDERS[0], True)]
)
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_uninstall_cleans_every_file_in_any_order(run, script, order, link):  # 003p
    block = f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{END}\n"
    for name in order:  # no "Valhuntir" text in the old lines
        (run.home / name).write_text(
            block if name == ".zshenv" else "alias x=y\n" + OLD
        )
    if link:
        (run.home / ".zshrc").rename(run.home / "dot-zshrc")
        (run.home / ".zshrc").symlink_to(run.home / "dot-zshrc")
    _remove(run, script)
    assert _vhir_lines(run) == [] and (run.home / ".zshrc").is_symlink() == link
    assert (run.home / ".bashrc").read_text() == "alias x=y\n"


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_begin_with_no_end_leaves_that_file_and_warns(run, script):
    # the user's lines after it would go with it: nothing in that file changes
    rc, zshenv = run.home / ".bashrc", run.home / ".zshenv"
    broken = SKEL + f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n" + "alias x=y\n" + OLD
    rc.write_text(broken)
    zshenv.write_text(f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{END}\n" + ZSHRC)
    out = _remove(run, script)
    assert rc.read_text() == broken
    assert zshenv.read_text() == ZSHRC  # a whole block elsewhere still goes
    line = SKEL.count("\n") + 1
    msg = "has no END line: this file is left unchanged; remove the block by hand"
    want = f"WARN {rc} line {line}: '{BEGIN[:31]}' {msg}"
    assert [x for x in out.splitlines() if "has no END" in x] == [want], out


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_whole_block_then_one_with_no_end_leaves_the_file_and_warns(run, script):
    # the warning names the BEGIN left open, not the whole block's before it
    rc = run.home / ".bashrc"
    whole = f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{END}\n"
    broken = whole + SKEL + f"{BEGIN}\nexport VHIR_EXAMINER='ex2'\n" + "alias x=y\n"
    rc.write_text(broken)
    out = _remove(run, script)
    assert rc.read_bytes() == broken.encode()
    line = (whole + SKEL).count("\n") + 1
    msg = "has no END line: this file is left unchanged; remove the block by hand"
    want = f"WARN {rc} line {line}: '{BEGIN[:31]}' {msg}"
    assert [x for x in out.splitlines() if "has no END" in x] == [want], out


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_changed_value_rewrites_the_one_block(run, script):  # 003q
    _shells(run, zsh=True)
    (run.home / ".bashrc").write_text(SKEL)
    ca = _ca(run.home)
    files = [run.home / ".bashrc", run.home / ".zshenv"]
    _install(run, script, url="http://sift.example:4508")
    _install(run, script, examiner="ex2")
    for f in files:
        assert {"export VHIR_EXAMINER='ex2'", f"export CODEX_CA_CERTIFICATE='{ca}'",
                f"export NODE_EXTRA_CA_CERTS='{ca}'"} <= set(_block(f))  # fmt: skip
    assert not [x for x in _vhir_lines(run) if "ex1" in x]
    _install(run, script, examiner="ex2", url="http://sift.example:4508")  # run 4
    for f in files:
        _block(f)
    assert not [
        x for x in _vhir_lines(run) if "_CA_CERT" in x or "vhir-gateway-ca" in x
    ]


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_linked_files_are_written_through_their_links(run, script):  # 003r
    _shells(run, zsh=True)
    dot = run.home / "dot"
    dot.mkdir()
    pairs = (
        (run.home / ".bashrc", dot / "bashrc", SKEL),
        (run.home / ".zshenv", dot / "zshenv", ZSHRC),
    )
    for link, target, text in pairs:
        target.write_text(text)
        link.symlink_to(target)
    _ca(run.home)
    _install(run, script)
    for link, target, _ in pairs:
        assert link.is_symlink() and link.resolve() == target and _block(target)
    _remove(run, script)
    for link, target, text in pairs:
        assert link.is_symlink() and target.read_text() == text


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_the_writer_keeps_a_raw_value_byte_exact(run, script):  # 003s-w
    _shells(run)
    code, out = run.go(script, 'vhir_block VHIR_EXAMINER "o\'brien \\$x"\n')
    assert code == 0, out
    assert _env(run).split("|")[0] == "o'brien $x"
    assert RUN(["/bin/bash", "-n", str(run.home / ".bashrc")]).returncode == 0


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_the_prompt_answer_is_slugged_and_never_runs(run, script):  # 003s-f
    _shells(run)
    _install(run, script, examiner="", answer="o'brien $x")
    assert _env(run).split("|")[0] == "o-brien--x" and not (run.home / "pwned").exists()


@pytest.mark.parametrize("link", [False, True], ids=["file", "linked-to-zshenv"])
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_an_older_installs_zshrc_lines_go_and_it_gets_no_block(run, script, link):
    _shells(run, zsh=True)
    zshrc = run.home / ".zshrc"
    if link:  # one file: it holds the block, and the block stays
        zshrc.symlink_to(run.home / ".zshenv")
    zshrc.write_text(ZSHRC + OLD)
    _install(run, script)
    if link:
        assert "export VHIR_EXAMINER='ex1'" in _block(run.home / ".zshenv")
    else:
        assert zshrc.read_text() == ZSHRC and _block(run.home / ".zshenv")


@pytest.mark.parametrize("before", [".bashrc", ".zshrc", "block"])
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_codex_rerun_keeps_claude_codes_ca_line_in_the_block(run, script, before):
    """An older install's line (either file) moves into each block; a block's
    line (the Python writer's) stays."""
    _shells(run, zsh=True)
    rc, zshenv = run.home / ".bashrc", run.home / ".zshenv"
    rc.write_text(SKEL)
    want = "export NODE_EXTRA_CA_CERTS=/old/ca.pem"
    if before == "block":
        want = "export NODE_EXTRA_CA_CERTS='/py/ca.pem'"
        for f in (rc, zshenv):
            f.write_text(f"{BEGIN}\nexport VHIR_EXAMINER='ex0'\n{want}\n{END}\n" + SKEL)
    else:
        old = SKEL if before == ".bashrc" else ZSHRC
        (run.home / before).write_text(old + NODE_OLD)
    _ca(run.home)
    _install(run, script, claude=False)
    for f in (rc, zshenv):
        assert _node(f) == [want] and want in _block(f), f.read_text()
    assert not [x for x in _vhir_lines(run) if "vhir-gateway-ca" in x]
    assert _env(run).split("|")[2] == want.split("=", 1)[1].strip("'")


@pytest.mark.parametrize("own", ["", "export NODE_EXTRA_CA_CERTS=/my/bundle.pem\n"])
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_codex_run_adds_no_node_line_and_leaves_the_users(run, script, own):
    _shells(run)
    rc = run.home / ".bashrc"
    rc.write_text(SKEL + own)
    _ca(run.home)
    _install(run, script, claude=False)
    assert rc.read_text().endswith("\n" + SKEL + own)
    assert _node(rc) == own.split("\n")[:-1]


@pytest.mark.parametrize("before", ["", NODE_OLD], ids=["new", "older-install"])
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_claude_codes_ca_line_is_the_blocks_last(run, script, before):
    """Last, as vhir setup client writes it. An older install's line moves in at
    the examiner step, before Codex's line is there."""
    _shells(run, zsh=True)
    rc, zshenv = run.home / ".bashrc", run.home / ".zshenv"
    rc.write_text(SKEL + before)
    ca = _ca(run.home)
    want = [BEGIN, "export VHIR_EXAMINER='ex1'", f"export CODEX_CA_CERTIFICATE='{ca}'"]
    want += [f"export NODE_EXTRA_CA_CERTS='{ca}'", END]
    for _ in range(2):  # the install, then a rerun
        _install(run, script)
        for f in (rc, zshenv):
            assert _block(f) == want, f.read_text()


@pytest.mark.parametrize("claude", [True, False], ids=["all-steps", "no-claude-step"])
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_blocks_node_line_before_codexs_moves_last(run, script, claude):
    # as an earlier install or a hand edit left it
    _shells(run, zsh=True)
    rc, zshenv = run.home / ".bashrc", run.home / ".zshenv"
    ca = _ca(run.home)
    node = f"export NODE_EXTRA_CA_CERTS='{ca}'"
    codex = f"export CODEX_CA_CERTIFICATE='{ca}'"
    ex = "export VHIR_EXAMINER='ex1'"
    for f in (rc, zshenv):
        f.write_text("\n".join([BEGIN, ex, node, codex, END]) + "\n" + SKEL)
    want = [BEGIN, ex, codex, node, END]
    for _ in range(2):  # the install, then a rerun
        _install(run, script, claude=claude)
        for f in (rc, zshenv):
            assert _block(f) == want, f.read_text()
