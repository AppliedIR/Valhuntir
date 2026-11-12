"""Run a piece of an installer script under bash, in a scratch folder.

cut() lifts a block out of the script text and fn() one shell function.
COUNTED_READ stands in for bash's read: each read takes the next word of
$ANSWERS and is logged, and a read past the last answer stops the whole
script, so "asked again" is a count.
"""

import subprocess

COUNTED_READ = (
    "TOP=$$\nread() {\n"
    '    local a=($ANSWERS) n; echo x >> "$COUNT"; n=$(wc -l < "$COUNT")\n'
    '    (( n <= ${#a[@]} )) || { kill -TERM "$TOP"; exit 99; }\n'
    '    printf -v "${!#}" "%s" "${a[n-1]}"\n}\n'
)


def cut(text, start, end, keep_end=False):
    """From start up to end (the first end after start), end kept if asked."""
    at = text.index(start)
    stop = text.index(end, at)
    return text[at : stop + len(end) if keep_end else stop]


def fn(text, head):
    """The function whose first line starts with head, through its closing }."""
    at = text.index(f"\n{head}") + 1
    return text[at : text.index("\n}\n", at) + 3]


def run(tmp_path, script, env=(), answers=None, timeout=30):
    """Run script under /bin/bash; returns (process, reads). With answers,
    COUNTED_READ goes first and reads is the number of reads made."""
    count, path = tmp_path / "count", tmp_path / "rig.sh"
    path.write_text(("" if answers is None else COUNTED_READ) + script)
    env = {"PATH": "/usr/bin:/bin", **dict(env)}
    if answers is not None:
        env.update(ANSWERS=answers, COUNT=str(count))
    p = subprocess.run(
        ["/bin/bash", str(path)], env=env, capture_output=True, text=True,
        timeout=timeout,
    )  # fmt: skip
    return p, len(count.read_text().split()) if count.exists() else 0
