"""CTFtime writeups: https://ctftime.org/writeup/<id>.

CTFtime's robots.txt (checked 2026-12-09) sets Crawl-delay: 10 and
`Content-signal: search=yes, ai-train=no, use=reference`. The fetcher obeys the
delay; the signal is copied into every note so training use can be filtered out.

GUESS: the page parser works on the text layout (breadcrumb title, "Tags:",
"Rating:", "Original writeup", "Comments") rather than CSS classes, because the
raw HTML could not be inspected from the build machine. Check it on a few live
pages before a big run.
"""
from __future__ import annotations

import re
from bs4 import BeautifulSoup

from ..extract import github_blob_to_raw, html_to_text, main_content_text, word_count
from ..fetch import PoliteFetcher
from ..models import RawWriteup

BASE = "https://ctftime.org"


def parse_writeup_page(html: str, url: str) -> RawWriteup:
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(strip=True) if soup.title else ""
    # "CTFtime.org / NahamCon CTF 2024 / All About Robots / Writeup"
    parts = [p.strip() for p in title.split(" / ")]
    event = parts[1] if len(parts) >= 4 else ""
    challenge = parts[2] if len(parts) >= 4 else ""
    year_m = re.search(r"(20\d\d)", event)

    original = ""
    for a in soup.find_all("a"):
        if a.get_text(strip=True).lower() == "original writeup" and a.get("href"):
            original = a["href"]
            break

    author = ""
    for a in soup.find_all("a", href=re.compile(r"^/(team|user)/\d+")):
        author = a.get_text(strip=True)
        break

    text = html_to_text(html)
    tags: list[str] = []
    m = re.search(r"\*\*Tags:\*\*\s*(.+)", text)
    if m:
        tags = [t.strip() for t in re.split(r"[\s,]+", re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", m.group(1))) if t.strip()]

    # body = everything after the "Rating:" line up to "Comments"
    body = text
    r = re.search(r"^Rating:.*$", body, flags=re.M)
    if r:
        body = body[r.end():]
    c = re.search(r"^#*\s*Comments\s*$", body, flags=re.M)
    if c:
        body = body[:c.start()]
    body = re.sub(r"\[Original writeup\]\([^)]*\)\s*(\([^)]*\))?", "", body).strip()

    return RawWriteup(source="ctftime", url=url, text=body, event=event,
                      year=year_m.group(1) if year_m else "", challenge=challenge,
                      author=author, tags=tags, original_url=original)


def latest_writeup_id(fetcher: PoliteFetcher) -> int | None:
    html = fetcher.get(f"{BASE}/writeups", use_cache=False)
    if not html:
        return None
    ids = [int(x) for x in re.findall(r"/writeup/(\d+)", html)]
    return max(ids) if ids else None


def iter_writeups(fetcher: PoliteFetcher, cfg: dict, seen_url, min_words: int):
    """Yield RawWriteup objects, newest first (or downward from start_id)."""
    start = cfg.get("start_id") or latest_writeup_id(fetcher)
    if not start:
        return
    produced = 0
    wid = int(start)
    while wid > 0 and produced < cfg.get("max_writeups", 50):
        url = f"{BASE}/writeup/{wid}"
        wid -= 1
        if seen_url(url):
            continue
        html = fetcher.get(url)
        if not html:
            yield RawWriteup(source="ctftime", url=url, text="")  # lets the pipeline log the skip
            continue
        w = parse_writeup_page(html, url)
        w.content_signal = fetcher.content_signal(url)
        if word_count(w.text) < min_words and w.original_url and cfg.get("follow_original_link", True):
            target = github_blob_to_raw(w.original_url)
            page = fetcher.get(target)
            if page:
                ext = page if "raw.githubusercontent.com" in target else main_content_text(page)
                if word_count(ext) > word_count(w.text):
                    w.text = ext
                    # the external site's own signals apply to its text
                    w.content_signal = fetcher.content_signal(target)
        produced += 1
        yield w
