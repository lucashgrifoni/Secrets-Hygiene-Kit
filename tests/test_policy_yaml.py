"""The review of a waiver file or a rule catalog approves what the file shows.

A file that can mean something else than it shows is refused. The effect on the gate is
covered in test_hostile_input.py and test_catalog.py.
"""

from __future__ import annotations

import pytest
import yaml

from secguard.core.policy_yaml import PolicyTextError, load_policy_yaml

# Default_Ignorable_Code_Point and White_Space in the Unicode 18.0 data files, except the
# ordinary space, and the signs with BLANK, FILLER or NULL in the name that have no mark.
SHOWS_NOTHING = (
    "0009-000D 0085 00A0 00AD 034F 061C 115F-1160 1680 17B4-17B5 180B-180F 2000-200F 2028-202F "
    "205F-206F 2800 3000 3164 FE00-FE0F FEFF FFA0 FFF0-FFF8 13441-13442 16FE4 1BCA0-1BCA3 1D159 "
    "1D173-1D17A E0000-E0FFF"
)


def test_a_key_cannot_hold_a_character_that_does_not_show():
    """`gitleaks` with such a character is another key, and nothing says that it does not count."""
    accepted = []
    for part in SHOWS_NOTHING.split():
        first, _, last = part.partition("-")
        for code in range(int(first, 16), int(last or first, 16) + 1):
            try:
                load_policy_yaml(f"git{chr(code)}leaks: 1".encode())
            except (PolicyTextError, yaml.YAMLError):
                continue
            accepted.append(f"U+{code:04X}")

    assert accepted == []


def test_the_message_names_the_character():
    """Nobody can look for a character that does not show without its number."""
    with pytest.raises(PolicyTextError, match=r"line 2 has a key with a .* not show: U\+200B$"):
        load_policy_yaml("a: 1\ngit\u200bleaks\u00a0: 2\n".encode())


@pytest.mark.parametrize("key", ["'gitleaks '", "' gitleaks'"])
def test_a_key_cannot_have_a_space_around_it(key):
    """The rule catalog drops it, and then two different keys are one."""
    with pytest.raises(PolicyTextError, match="line 2 has a key with a space at its start or end"):
        load_policy_yaml(f"a: 1\n{key}: 2\n".encode())


@pytest.mark.parametrize(
    "text",
    [
        "x: !!binary YXBwLyoq",
        "x: !!null critical",
        "x: !!bool x",
        "x: ! x",
        "x: !<tag:yaml.org,2002:binary> YXBwLyoq",
        "? !!str {=: x}\n: 1",
        "!!map {x: 1}",
        "x: [!!str x]",
    ],
)
def test_a_tag_is_refused(text):
    """It can decode, drop or convert the text after it. No file that secguard writes has one."""
    with pytest.raises(PolicyTextError, match="line 1 has a YAML tag"):
        load_policy_yaml(text.encode())


def test_a_tag_is_refused_under_another_name():
    with pytest.raises(PolicyTextError, match="line 3 has a YAML tag"):
        load_policy_yaml(b"%TAG !e! tag:yaml.org,2002:\n---\nx: !e!binary YXBwLyoq\n")


@pytest.mark.parametrize(
    "text",
    [
        'title: "x\nrules: 1\n# note"\n',
        "title: 'x\nrules: 1\n# note'\n",
        'title: "x\n\ty"\n',
        'type:\n  title: "x\n  severity: high\n    y"\n',
        '- title: "x\n- title: y"\n',
        '{title: "x,\n  # note", path: app}\n',
        'list: [{title: "x\n      y"}]\n',
    ],
    ids=["double", "single", "tab", "same level", "next item", "note that is text", "brackets"],
)
def test_a_quote_cannot_take_in_the_lines_after_it(text):
    """PyYAML does not check their indentation, so two quotes can remove what is between them."""
    with pytest.raises(PolicyTextError, match="line . opens a quote that takes in the lines after"):
        load_policy_yaml(text.encode())


def test_spaces_before_the_colon_are_not_a_part_of_the_key():
    assert load_policy_yaml(b"a   : 1\nlong: 2\n") == {"a": 1, "long": 2}


def test_a_quoted_text_can_go_on_in_an_indented_line():
    """`waivers add` writes a long reason this way."""
    text = b'- reason: "see\n    #4821"\n  path: x\n- "y\n\n  z"\n'
    assert load_policy_yaml(text) == [{"reason": "see #4821", "path": "x"}, "y\nz"]


@pytest.mark.parametrize("merge", ["{<<: [*a, *b]}", "\n  <<: [*a]", "\n  <<:\n  - *b\n  - *a"])
def test_a_merge_of_a_list_is_refused(merge):
    """PyYAML 6.0.3, 6.0.4 and 6.0.5 do not agree on the mapping that wins."""
    with pytest.raises(PolicyTextError, match="line . merges a list, which PyYAML versions read"):
        load_policy_yaml(f"a: &a {{x: 1}}\nb: &b {{x: 2}}\nc: {merge}\n".encode())


def test_an_anchor_without_a_value_is_refused():
    """`severity: &critical` shows a severity and has none."""
    message = "line 2 has an anchor without a value; write the value without the &$"
    with pytest.raises(PolicyTextError, match=message):
        load_policy_yaml(b"type: x\nseverity: &critical\n")


def test_a_repeated_key_is_on_its_own_line_when_it_is_an_alias():
    with pytest.raises(PolicyTextError, match="line 3 gives a key a second time"):
        load_policy_yaml(b"reason: &k path\npath: x\n*k : y\n")


def test_a_key_that_is_a_list_is_refused():
    with pytest.raises(PolicyTextError, match="line 1 has a key that is not plain text"):
        load_policy_yaml(b"? [x]\n: 1\n")


@pytest.mark.parametrize(
    "key",
    ["AWS Access Key", "generic-api-key", "'a: b'", "c\u00f3digo", "\u65e5\u672c\u8a9e", "#x", "1"],
)
def test_an_ordinary_key_is_read(key):
    assert list(load_policy_yaml(f"a: 1\n'{key.strip(chr(39))}': 2\n".encode()).values()) == [1, 2]
