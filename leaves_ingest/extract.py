"""Turn HTML pages into plain markdown-ish text for the LLM."""
from __future__ import annotations

import re

from bs4 import BeautifulSoup
from markdownify import markdownify

_DROP_TAGS = ["script", "style", "nav", "header", "footer", "aside", "form", "noscript", "iframe", "svg"]


def html_to_text(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for t in soup(_DROP_TAGS):
        t.decompose()
    return clean(markdownify(str(soup), heading_style="ATX"))


def main_content_text(html: str) -> str:
    """Best-effort main article text for an arbitrary blog page.

    GUESS: prefers <article>, then <main>, then the element holding the most
    <p>/<pre> text. Good enough for most static blogs; JS-rendered sites will
    come back short and get dropped by the length filter.
    """
    soup = BeautifulSoup(html, "html.parser")
    for t in soup(_DROP_TAGS):
        t.decompose()
    node = soup.find("article") or soup.find("main")
    if node is None:
        best, best_len = soup.body or soup, 0
        for cand in soup.find_all(["div", "section"]):
            n = sum(len(x.get_text()) for x in cand.find_all(["p", "pre", "li"], recursive=True))
            if n > best_len:
                best, best_len = cand, n
        node = best
    return clean(markdownify(str(node), heading_style="ATX"))


def clean(text: str) -> str:
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text)  # images carry no text for us
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def word_count(text: str) -> int:
    return len(re.findall(r"\w+", text))


def github_blob_to_raw(url: str) -> str:
    """github.com/o/r/blob/branch/path -> raw.githubusercontent.com/o/r/branch/path"""
    m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/blob/(.+)", url)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    return url
