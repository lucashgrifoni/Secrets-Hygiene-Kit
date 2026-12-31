"""Read a YAML policy file as the person who reviews it sees it.

A waiver file or a rule catalog can arrive in a pull request, and the review of that pull
request is the control. YAML, and more so PyYAML, accepts what such a review can miss: text
that does not show, a value that another one replaces, and one that is not what it looks like.
"""

from __future__ import annotations

import re

import yaml

# YAML also ends a line at these characters. Git and grep do not, so an entry after one of
# them looks like the rest of a comment.
_HIDDEN_LINE_BREAK = re.compile("\r(?!\n)|[\x85\u2028\u2029]")

# What shows nothing although str.isprintable() accepts it: the rest of the characters that
# Unicode calls default ignorable, and the signs that it defines without a mark, such as the
# empty Braille pattern.
_BLANK = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0"
    "\U00013441\U00013442\U00016fe4\U0001d159\U000e0100-\U000e01ef]"
)


class PolicyTextError(ValueError):
    """Raised for a policy file that can mean something else than it shows."""


def shows_nothing(char: str) -> bool:
    """Return whether a character, other than a plain space, has no mark or is not printable."""
    return not char.isprintable() or bool(_BLANK.match(char))


class _Loader(yaml.SafeLoader):
    """Refuse the YAML that can mean something else than it shows."""

    def scan_flow_scalar(self, style: str) -> yaml.ScalarToken:
        token = super().scan_flow_scalar(style)
        start = token.start_mark
        below = start.buffer[start.pointer : token.end_mark.pointer].split("\n")[1:]
        # YAML asks for more indentation in these lines than the entry has. PyYAML does not
        # check it, so a quote that is left open can take in the entries after it. Between
        # brackets there is no indentation to check.
        if any(
            self.flow_level or len(line) - len(line.lstrip(" ")) <= self.indent
            for line in below
            if line.strip()
        ):
            raise PolicyTextError(
                f"line {start.line + 1} opens a quote that takes in the lines after it"
            )
        return token

    def compose_node(self, parent: yaml.Node | None, index: object) -> yaml.Node | None:
        event = self.peek_event()
        line = event.start_mark.line + 1
        # A tag can decode, drop or convert the text after it. An alias has no tag.
        if getattr(event, "tag", None):
            raise PolicyTextError(f"line {line} has a YAML tag; write the value without it")
        # `severity: &critical` is a name for an empty value.
        if isinstance(event, yaml.ScalarEvent) and event.anchor and not event.value:
            raise PolicyTextError(
                f"line {line} has an anchor without a value; write the value without the &"
            )
        node = super().compose_node(parent, index)
        # An alias gives the node of its anchor, which is on another line.
        if isinstance(event, yaml.AliasEvent) and isinstance(node, yaml.ScalarNode):
            return yaml.ScalarNode(node.tag, node.value, event.start_mark)
        return node

    def compose_mapping_node(self, anchor: str | None) -> yaml.MappingNode:
        node = super().compose_mapping_node(anchor)
        seen: set[str] = set()
        for key, value in node.value:
            line = key.start_mark.line + 1
            if not isinstance(key, yaml.ScalarNode):
                raise PolicyTextError(f"line {line} has a key that is not plain text")
            # The first mapping should win. In PyYAML 6.0.4 and 6.0.5 another one can.
            if key.tag == "tag:yaml.org,2002:merge" and isinstance(value, yaml.SequenceNode):
                raise PolicyTextError(
                    f"line {line} merges a list, which PyYAML versions read in different ways"
                )
            name = key.value
            unseen = next(filter(shows_nothing, name), None)
            if unseen:
                raise PolicyTextError(
                    f"line {line} has a key with a character that does not show: "
                    f"U+{ord(unseen):04X}"
                )
            # The rule catalog drops the spaces around a key, so two keys could become one.
            if name != name.strip():
                raise PolicyTextError(f"line {line} has a key with a space at its start or end")
            # YAML would keep only the last value.
            if name in seen:
                raise PolicyTextError(f"line {line} gives a key a second time")
            seen.add(name)
        return node


def load_policy_yaml(content: bytes) -> object:
    """Parse a policy file.

    It takes bytes, because reading a file as text turns a lone carriage return into an
    ordinary line feed.
    """
    text = content.decode("utf-8")
    hidden = _HIDDEN_LINE_BREAK.search(text)
    if hidden:
        line = text.count("\n", 0, hidden.start()) + 1
        raise PolicyTextError(
            f"line {line} has a line break that Git does not show: U+{ord(hidden[0]):04X}"
        )
    loader = _Loader(text)
    try:
        return loader.get_single_data()
    except OverflowError as exc:  # a number such as 1:0:0:0, with very many parts
        raise ValueError("a number is too large") from exc
    finally:
        loader.dispose()
