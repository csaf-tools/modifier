# SPDX-FileCopyrightText: 2026 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
# Software-Engineering: 2026 Intevation GmbH <https://intevation.de>
#
# SPDX-License-Identifier: Apache-2.0

"""
Neutralises raw HTML in the string values of a CSAF document.

https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html#8-safety-security-and-data-protection-considerations
> CSAF producers SHOULD NOT emit messages that contain
> HTML [...] To include HTML, source code, or any other content that may be
> interpreted or executed by a CSAF consumer [...] the issuing party SHALL use
> Markdown's fenced code blocks or inline code option.

markdown-it-py detects whether a value contains raw HTML.
Such a value is wrapped as a whole into inline code, or into a fenced code block.
"""

import re
from logging import getLogger

from markdown_it import MarkdownIt

logger = getLogger(__name__)

# GitHub Flavored Markdown tables can split a code span into cells
MD = MarkdownIt("commonmark").enable("table")
HTML_TOKENS = {"html_inline", "html_block"}
BACKTICKS_RE = re.compile(r"`+")
# backtick runs at the start of a line, which could close a fenced code block
LINE_START_BACKTICKS_RE = re.compile(r"(?:^|[\r\n])[ \t]*(`+)")


def contains_html(text: str) -> bool:
    """
    Check if a Markdown renderer would treat parts of text as raw HTML

    >>> contains_html("<strong>bold</strong>")
    True
    >>> contains_html("`<strong>` and <https://example.com>")
    False
    """
    for token in MD.parse(text):
        if token.type in HTML_TOKENS:
            return True
        if any(child.type in HTML_TOKENS for child in token.children or ()):
            return True
    return False


def wrap_inline_code(text: str) -> str:
    """
    Wrap text into a code span
    The fence is one backtick longer than the longest run of backticks in text

    >>> wrap_inline_code("See <strong>x</strong>")
    '`See <strong>x</strong>`'
    >>> wrap_inline_code("`a` <strong>")
    '`` `a` <strong> ``'
    """
    longest = max((len(run) for run in BACKTICKS_RE.findall(text)), default=0)
    fence = "`" * (longest + 1)
    if text.startswith("`") or text.endswith("`"):
        text = f" {text} "
    return f"{fence}{text}{fence}"


def wrap_fenced_code(text: str) -> str:
    """
    Wraps text into a fenced code block
    The fence is longer than the backticks at a line start in text

    >>> wrap_fenced_code("<strong>x</strong>\\n\\n<i>y</i>")
    '```\\n<strong>x</strong>\\n\\n<i>y</i>\\n```'
    """
    longest = max((len(run) for run in LINE_START_BACKTICKS_RE.findall(text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def neutralize_html(text: str) -> str:
    """
    Wrap text containing raw HTML into inline code or a code block

    >>> neutralize_html("No HTML here")
    'No HTML here'
    >>> neutralize_html("See <strong>x</strong>")
    '`See <strong>x</strong>`'
    """
    if "<" not in text or not contains_html(text):
        return text
    inline = wrap_inline_code(text)
    if _is_one_code_span(inline):
        return inline
    return wrap_fenced_code(text)


def _is_one_code_span(text: str) -> bool:
    """
    Check if text is one code span.
    A blank line, list item or other block breaks it, and a fence of three or more backticks opens a fenced code block instead.
    """
    tokens = MD.parse(text)
    return [token.type for token in tokens] == ["paragraph_open", "inline", "paragraph_close"] \
        and [child.type for child in tokens[1].children] == ["code_inline"]


def _escape_pointer(key) -> str:
    # RFC 6901 section 3
    return str(key).replace("~", "~0").replace("/", "~1")


def apply_html_sanitizing(csaf_doc: dict) -> (dict, list):
    """
    Neutralises raw HTML in all string values of the document, in place.

    Returns the document and the JSON pointers of the changed values.
    """
    changed = []

    def walk(node, pointer):
        items = node.items() if isinstance(node, dict) else enumerate(node)
        for key, value in items:
            child_pointer = f"{pointer}/{_escape_pointer(key)}"
            if isinstance(value, str):
                new_value = neutralize_html(value)
                if new_value != value:
                    node[key] = new_value
                    changed.append(child_pointer)
            elif isinstance(value, (dict, list)):
                walk(value, child_pointer)

    walk(csaf_doc, "")
    for pointer in changed:
        logger.warning("Wrapped HTML at %s.", pointer)
    return csaf_doc, changed
