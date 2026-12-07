"""defang's fold table is a literal, so no run scans Unicode to build it. This
file derives the table the way defang once did at run time, from the running
Python's case data, which can differ by version. The literal is the union of
the tables of the Pythons it names, so each of them must find its own table
inside it, every entry with the same target. Run this file as a script on a
Python to print the literal with that Python's table added:

    python tests/test_defang_fold_table.py
"""

from __future__ import annotations

import sys
import unicodedata

from vhir_cli import defang


def derive() -> dict[int, str]:
    """str.translate table that, followed by lower(), sends every two
    characters re.I treats as equal to one character, one for one. lower()
    alone parts some (K and the Kelvin sign meet, but s and the long s do not)
    and writes U+0130 as two characters. Each character goes to the least of
    the lowercase forms sharing its uppercase; capital sigma is mapped too, so
    lower() never reads its neighbours to choose a final sigma."""

    def lower(c: str) -> str:
        s = c.lower()
        return s if len(s) == 1 else ("i" if c == "\u0130" else c)

    chars = [chr(n) for n in range(0x10000) if not 0xD800 <= n <= 0xDFFF]
    group: dict[str, set[str]] = {}
    for c in chars:
        group.setdefault(lower(c).upper(), set()).add(lower(c))
    least = {low: min(g) for g in group.values() for low in g}
    return {
        ord(c): least[lower(c)]
        for c in chars
        if least[lower(c)] != c.lower() or c == "\u03a3"
    }


def made_on() -> str:
    return f"Python {sys.version.split()[0]}, Unicode {unicodedata.unidata_version}"


def test_the_fold_literal_holds_what_this_python_derives():
    off = {k: v for k, v in derive().items() if defang._FOLD.get(k) != v}
    assert off == {}, (
        f"defang._FOLD was made on {', '.join(defang._FOLD_MADE_ON)}; this is "
        f"{made_on()}. If no entry above is in defang._FOLD with another target, "
        "add this Python's table with python tests/test_defang_fold_table.py."
    )


def test_every_two_characters_with_one_fold_are_equal_to_re_i():
    """The other way: defang finds an IOC where its fold occurs, so two
    characters with one fold must be ones re.I matches, or it would find an
    occurrence re.I doesn't. All of Unicode, on the running Python."""
    import re

    group: dict[str, list[str]] = {}
    for n in range(0x110000):
        if not 0xD800 <= n <= 0xDFFF:
            group.setdefault(defang._folded(chr(n)), []).append(chr(n))
    apart = [
        f"U+{ord(a):04X} U+{ord(b):04X}"
        for g in group.values()
        if len(g) > 1
        for a in g
        for b in g
        if a != b and not re.fullmatch(re.escape(a), b, re.I)
    ]
    assert apart == [], f"one fold, not equal to re.I on {made_on()}"


def _literal(s: str) -> str:
    """`s` as an ASCII string literal, each other character as a \\u escape."""

    def one(c: str) -> str:
        return c if " " <= c <= "~" and c not in '"\\' else f"\\u{ord(c):04x}"

    return '"' + "".join(map(one, s)) + '"'


if __name__ == "__main__":
    fold = dict(defang._FOLD)
    for k, v in derive().items():
        if fold.setdefault(k, v) != v:
            sys.exit(
                f"0x{k:04X}: {_literal(fold[k])} in the literal, {_literal(v)} here"
            )
    print("_FOLD_MADE_ON = (")
    for made in sorted({*defang._FOLD_MADE_ON, made_on()}):
        print(f'    "{made}",')
    print(")")
    print("_FOLD = {")
    for k, v in sorted(fold.items()):
        print(f"    0x{k:04X}: {_literal(v)},  # {unicodedata.name(chr(k), '?')}")
    print("}")
