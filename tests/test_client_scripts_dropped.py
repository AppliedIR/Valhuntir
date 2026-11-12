"""Open WebUI and Other / manual are gone from the client scripts.

Each menu asks again on a dropped or unknown answer, and Linux's remote mode
refuses a preset --client=other or open-webui before the join. Only the menu
blocks run, over a read that counts its answers, or the whole Linux script in a
scratch HOME with a curl that logs its calls. Every value is synthetic.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).parent.parent
TEXT = {
    n: (REPO / f"setup-client-{n}").read_text()
    for n in ("linux.sh", "macos.sh", "windows.ps1")
}
PWSH = shutil.which("pwsh")
END = "# ---- Write client-specific config ----"
MENUS = {  # where each menu block starts and ends
    "linux.sh": ("# ---- Phase 4: LLM Client Selection ----", 'ok "Client: $CLIENT"'),
    "macos.sh": ('echo "  Which LLM client?"', END),
}
READ = (  # counted; a read past the last answer stops the whole script
    "TOP=$$; ASK_FD=0; AUTO_YES=false; BOLD=; NC=; CLIENT=\n"
    'warn() { echo "WARN $*"; }; header() { :; }\nread() {\n'
    '    local a=($ANSWERS) n; echo x >> "$COUNT"; n=$(wc -l < "$COUNT")\n'
    '    (( n <= ${#a[@]} )) || { kill -TERM "$TOP"; exit 99; }\n'
    '    printf -v "${!#}" "%s" "${a[n-1]}"\n}\n'
)
WIN_READ = (
    "$script:reads = 0; $answers = @('4', '9', '2')\n"
    "function Read-Host { param($Prompt) $script:reads++\n"
    "    if ($script:reads -gt $answers.Count) { throw 'stub exhausted' }\n"
    "    $answers[$script:reads - 1] }\n"
)


def _fn(text, head):
    at = text.index(f"\n{head}") + 1
    return text[at : text.index("\n}\n", at) + 3]


@pytest.mark.parametrize("name", sorted(TEXT))
def test_no_script_offers_other(name):
    for gone in ("4. Other", 'CLIENT="other"', '{ "other" }'):
        assert gone not in TEXT[name]


@pytest.mark.parametrize("name", sorted(MENUS))
def test_the_menu_asks_again_on_a_dropped_or_unknown_answer(tmp_path, name):
    text, (start, end) = TEXT[name], MENUS[name]
    no_tty = next(ln for ln in text.splitlines() if ln.startswith("no_tty() {"))
    script = tmp_path / "menu.sh"
    script.write_text(
        READ + no_tty + "\n" + _fn(text, "prompt() {")
        + text[text.index(start) : text.index(end)] + 'echo "CLIENT=$CLIENT"\n'
    )  # fmt: skip
    p = subprocess.run(
        ["/bin/bash", str(script)], capture_output=True, text=True, timeout=30,
        env={"PATH": "/usr/bin:/bin", "ANSWERS": "4 9 2",
             "COUNT": str(tmp_path / "count")},
    )  # fmt: skip
    reads = (tmp_path / "count").read_text().split()
    assert "CLIENT=codex" in p.stdout and len(reads) == 3, p.stdout + p.stderr


@pytest.mark.skipif(not PWSH, reason="pwsh not installed")
def test_the_windows_menu_asks_again_on_a_dropped_or_unknown_answer(tmp_path):
    text = TEXT["windows.ps1"]
    block = text[text.index('Write-Host "  Which LLM client?"') : text.index(END)]
    script = tmp_path / "menu.ps1"
    script.write_text(
        WIN_READ + block + 'Write-Output "CLIENT=$clientType reads=$script:reads"\n'
    )
    p = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        capture_output=True, text=True, timeout=60,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
    )  # fmt: skip
    assert "CLIENT=codex reads=3" in p.stdout, p.stdout + p.stderr


@pytest.mark.parametrize(
    "client,line",
    [("other", "Other / manual client setup is no longer supported as of 0.6.6.2."),
     ("open-webui", "Open WebUI is no longer supported as of 0.6.6.2.")],
)  # fmt: skip
def test_linux_remote_mode_refuses_a_dropped_client_before_the_join(
    tmp_path, client, line
):
    home, bin_ = tmp_path / "home", tmp_path / "bin"
    home.mkdir()
    bin_.mkdir()
    for name in ("curl", "claude", "codex", "vhir"):  # each logs its call
        (bin_ / name).write_text(f'#!/bin/bash\necho "$*" >> "{tmp_path}/{name}.log"\n')
        (bin_ / name).chmod(0o755)
    p = subprocess.run(
        ["/bin/bash", str(REPO / "setup-client-linux.sh"),
         "--sift=https://gw.example:4508", "--code=ABC123", f"--client={client}",
         "--examiner=ex1", "-y"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        env={"HOME": str(home), "PATH": f"{bin_}:/usr/bin:/bin"}, cwd=home,
    )  # fmt: skip
    assert p.returncode != 0 and line in p.stdout + p.stderr
    assert not list(tmp_path.glob("*.log")) and not list(home.rglob("*"))
