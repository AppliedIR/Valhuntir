"""defang's fold table is a literal, so no run scans Unicode to build it. This
file derives it the way defang once did at run time and checks the literal
against that on the running interpreter, whose case data may differ by
version. Run it as a script to print a new literal:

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


def test_the_fold_literal_is_what_this_python_derives():
    assert derive() == defang._FOLD, (
        f"defang._FOLD was made on {defang._FOLD_MADE_ON}; this is {made_on()}. "
        "If this Python's case data is newer, print a new literal with "
        "python tests/test_defang_fold_table.py."
    )


def _literal(s: str) -> str:
    """`s` as an ASCII string literal, each other character as a \\u escape."""

    def one(c: str) -> str:
        return c if " " <= c <= "~" and c not in '"\\' else f"\\u{ord(c):04x}"

    return '"' + "".join(map(one, s)) + '"'


if __name__ == "__main__":
    print(f'_FOLD_MADE_ON = "{made_on()}"')
    print("_FOLD = {")
    for k, v in sorted(derive().items()):
        print(f"    0x{k:04X}: {_literal(v)},  # {unicodedata.name(chr(k), '?')}")
    print("}")
