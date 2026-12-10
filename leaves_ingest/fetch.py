"""A polite HTTP fetcher: obeys robots.txt (Allow/Disallow and Crawl-delay),
reads Content-Signal lines, spaces requests per host, and backs off on 429/503."""
from __future__ import annotations

import hashlib
import logging
import time
import urllib.robotparser
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import requests

log = logging.getLogger(__name__)


@dataclass
class HostPolicy:
    parser: urllib.robotparser.RobotFileParser | None  # None = everything allowed
    deny_all: bool = False
    crawl_delay: float | None = None
    content_signal: dict[str, str] = field(default_factory=dict)


def parse_content_signal(robots_text: str) -> dict[str, str]:
    """Collect `Content-Signal: search=yes, ai-train=no` style lines.

    GUESS: this reads every Content-Signal line in the file rather than only the
    group that matches our user agent. That is stricter, never looser, for us.
    """
    signals: dict[str, str] = {}
    for line in robots_text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line.lower().startswith("content-signal:"):
            continue
        for part in line.split(":", 1)[1].split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                k, v = k.strip().lower(), v.strip().lower()
                # if two lines disagree keep the more restrictive "no"
                if signals.get(k) != "no":
                    signals[k] = v
    return signals


def policy_from_robots(status: int, text: str, user_agent: str) -> HostPolicy:
    if status in (401, 403):
        return HostPolicy(parser=None, deny_all=True)
    if status >= 400:  # 404 etc: no robots file means no restrictions
        return HostPolicy(parser=None)
    rp = urllib.robotparser.RobotFileParser()
    rp.parse(text.splitlines())
    delay = rp.crawl_delay(user_agent)
    return HostPolicy(
        parser=rp,
        crawl_delay=float(delay) if delay is not None else None,
        content_signal=parse_content_signal(text),
    )


class PoliteFetcher:
    def __init__(self, user_agent: str, min_delay: float = 3.0, timeout: float = 30,
                 cache_dir: str | Path | None = None, session: requests.Session | None = None,
                 sleep=time.sleep, clock=time.monotonic):
        self.user_agent = user_agent
        self.min_delay = min_delay
        self.timeout = timeout
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.session = session or requests.Session()
        self.session.headers["User-Agent"] = user_agent
        self._policies: dict[str, HostPolicy] = {}
        self._last_hit: dict[str, float] = {}
        self._sleep = sleep
        self._clock = clock

    # ---- robots -------------------------------------------------------
    def policy(self, url: str) -> HostPolicy:
        parts = urlsplit(url)
        host = f"{parts.scheme}://{parts.netloc}"
        if host not in self._policies:
            robots_url = f"{host}/robots.txt"
            try:
                self._wait(parts.netloc, self.min_delay)
                r = self.session.get(robots_url, timeout=self.timeout)
                self._policies[host] = policy_from_robots(r.status_code, r.text, self.user_agent)
            except requests.RequestException as e:
                # can't read robots.txt: be conservative and skip the host this run
                log.warning("robots.txt unreachable for %s (%s); skipping host", host, e)
                self._policies[host] = HostPolicy(parser=None, deny_all=True)
        return self._policies[host]

    def allowed(self, url: str) -> bool:
        p = self.policy(url)
        if p.deny_all:
            return False
        return True if p.parser is None else p.parser.can_fetch(self.user_agent, url)

    def content_signal(self, url: str) -> dict[str, str]:
        return dict(self.policy(url).content_signal)

    # ---- fetching -----------------------------------------------------
    def _wait(self, netloc: str, delay: float) -> None:
        last = self._last_hit.get(netloc)
        if last is not None:
            remaining = delay - (self._clock() - last)
            if remaining > 0:
                self._sleep(remaining)
        self._last_hit[netloc] = self._clock()

    def _cache_path(self, url: str) -> Path | None:
        if not self.cache_dir:
            return None
        return self.cache_dir / (hashlib.sha256(url.encode()).hexdigest() + ".html")

    def get(self, url: str, use_cache: bool = True) -> str | None:
        """Return the body text, or None if robots forbids it or the fetch failed."""
        cp = self._cache_path(url)
        if use_cache and cp and cp.exists():
            return cp.read_text(errors="replace")
        if not self.allowed(url):
            log.info("skipping %s: robots.txt disallows it or could not be read", url)
            return None
        netloc = urlsplit(url).netloc
        delay = max(self.min_delay, self.policy(url).crawl_delay or 0)
        for attempt in range(4):
            self._wait(netloc, delay)
            try:
                r = self.session.get(url, timeout=self.timeout)
            except requests.RequestException as e:
                log.warning("fetch failed %s: %s", url, e)
                return None
            if r.status_code in (429, 503):
                retry_after = r.headers.get("Retry-After", "")
                wait = float(retry_after) if retry_after.isdigit() else delay * (2 ** (attempt + 1))
                log.info("%s from %s, backing off %.0fs", r.status_code, netloc, wait)
                self._sleep(wait)
                continue
            if r.status_code != 200:
                log.info("HTTP %s for %s", r.status_code, url)
                return None
            if cp:
                cp.parent.mkdir(parents=True, exist_ok=True)
                cp.write_text(r.text)
            return r.text
        return None
