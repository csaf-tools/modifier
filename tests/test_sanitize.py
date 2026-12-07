# SPDX-FileCopyrightText: 2026 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
# Software-Engineering: 2026 Intevation GmbH <https://intevation.de>
#
# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
from json import load as json_load
import random
from pathlib import Path

import pytest

from csaf_modifier.cli import main
from csaf_modifier.modifier import describe_html_sanitizing
from csaf_modifier.sanitize import apply_html_sanitizing, contains_html, neutralize_html

BASIC = json_load((Path(__file__).parent / "csaf_documents/basic.json").open())

INLINE = [
    ("See <b>x</b>", "`See <b>x</b>`"),
    ("<script>alert(1)</script>", "`<script>alert(1)</script>`"),
    ('<a href="javascript:x">y</a>', '`<a href="javascript:x">y</a>`'),
    ("a <!-- c --> b", "`a <!-- c --> b`"),
    ('<span title="a > b">x</span>', '`<span title="a > b">x</span>`'),
    # a code span can contain line endings
    ("<img\nsrc=x\nonerror=alert(1)>", "`<img\nsrc=x\nonerror=alert(1)>`"),
    ("<div\nx", "`<div\nx`"),
    # fence must be longer than the backtick run inside
    ("a `x` <b>y</b>", "``a `x` <b>y</b>``"),
    ("<a title='``'>x</a>", "```<a title='``'>x</a>```"),
    # a backtick at the start or end needs a space between it and the fence
    ("`a` <b>", "`` `a` <b> ``"),
    # the backtick adds a header cell, so the cell counts differ and this is no table
    ("| x |\n| - |\n| <b>a</b> |", "`| x |\n| - |\n| <b>a</b> |`"),
]

FENCED = [
    ("<b>x</b>\n\n<i>y</i>", "```\n<b>x</b>\n\n<i>y</i>\n```"),
    ("<b>x</b>\n- item", "```\n<b>x</b>\n- item\n```"),
    # the fence is longer than the backtick fence inside
    # inline code needs a ```` fence, which opens a fenced code block
    ("<b>x</b>\n```\n<i>y</i>\n```", "````\n<b>x</b>\n```\n<i>y</i>\n```\n````"),
    # GitHub Flavored Markdown table splits inline code into cells
    ("x | y\n--- | ---\n<b>a</b> | b", "```\nx | y\n--- | ---\n<b>a</b> | b\n```"),
    # with \r as line ending
    ("<b>x</b>\r````\r<i>y</i>\r````", "`````\n<b>x</b>\r````\r<i>y</i>\r````\n`````"),
]

UNCHANGED = [
    "plain text",
    "a < b > c",
    "https://example.com",
    "<https://example.com>",
    "<security@example.com>",
    "`<b>bold</b>`",
    "```\n<script>alert(1)</script>\n```",
    "~~~html\n<script>alert(1)</script>\n~~~",
    "```\n<script>alert(1)</script>",  # unclosed fence runs to the end
    "text\n\n    <script>alert(1)</script>\n",  # indented code block
    "\\<b>",
]


@pytest.mark.parametrize("text, expected", INLINE + FENCED)
def test_neutralize_html_wraps(text, expected):
    assert contains_html(text)
    result = neutralize_html(text)
    assert result == expected
    assert not contains_html(result)


@pytest.mark.parametrize("text", UNCHANGED)
def test_neutralize_html_unchanged(text):
    assert not contains_html(text)
    assert neutralize_html(text) == text


def test_apply_html_sanitizing_reports_pointers():
    doc = {
        "document": {
            "title": "<b>Title</b>",
            "notes": [{"category": "summary", "text": "safe"},
                      {"category": "details", "text": "<i>x</i>"}],
        },
        "vulnerabilities": [{"notes": [{"text": "`<b>` only code"}],
                             "a/b~c": "<u>y</u>"}],
    }
    expected = deepcopy(doc)

    _, changed = apply_html_sanitizing(doc)

    assert changed == ["/document/title", "/document/notes/1/text",
                       "/vulnerabilities/0/a~1b~0c"]
    expected["document"]["title"] = "`<b>Title</b>`"
    expected["document"]["notes"][1]["text"] = "`<i>x</i>`"
    expected["vulnerabilities"][0]["a/b~c"] = "`<u>y</u>`"
    assert doc == expected


def test_apply_html_sanitizing_basic_unchanged():
    doc = deepcopy(BASIC)
    _, changed = apply_html_sanitizing(doc)
    assert changed == []
    assert doc == BASIC


def test_cli_wraps_html_and_describes_it(tmp_path, monkeypatch):
    # the legal disclaimer is set by the last step before sanitizing
    output = tmp_path / "out.json"
    monkeypatch.setattr("sys.argv", [
        "csaf-modifier", str(Path(__file__).parent / "csaf_documents/basic.json"),
        "--no-validation", "-o", str(output), "--legal-disclaimer", "<b>x</b>"])

    main()

    doc = json_load(output.open())
    assert doc["document"]["notes"][-1]["text"] == "`<b>x</b>`"
    assert doc["document"]["tracking"]["revision_history"][-1]["summary"] \
        == "legal disclaimer set, HTML wrapped in code in /document/notes/0/text"


def test_describe_html_sanitizing():
    doc = {"document": {"tracking": {"revision_history": [{"summary": "1 note added"}]}}}

    describe_html_sanitizing(doc, [])
    assert doc["document"]["tracking"]["revision_history"][-1]["summary"] == "1 note added"

    describe_html_sanitizing(doc, ["/document/title", "/document/notes/0/text"])
    assert doc["document"]["tracking"]["revision_history"][-1]["summary"] \
        == "1 note added, HTML wrapped in code in /document/title, /document/notes/0/text"


def test_neutralize_html_random_input():
    """
    No generated mix of HTML and Markdown syntax keeps raw HTML.
    Tests for an edge cases that are not covered by specific unit tests.
    """
    parts = ["<b>", "</b>", "<a href='`'>", "<a title='<b>'>", "<div", "<script\n", "<!--",
             "-->", "<?", "<!X", "x", " ", "`", "``", "\n", "\n\n", "\r\n", "```\n", "~~~\n",
             "    ", "- ", "> ", "1. ", "\\", "<https://e.com>", "<a@b.c>", "a < b", "*",
             # GitHub Flavored Markdown tables, task lists and strikethrough
             " | ", "|", "---", ":--", "- [ ] ", "~~"]
    rng = random.Random(0)
    for _ in range(3000):
        text = "".join(rng.choice(parts) for _ in range(rng.randint(1, 14)))
        assert not contains_html(neutralize_html(text)), repr(text)
