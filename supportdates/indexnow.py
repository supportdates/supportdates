"""Tell IndexNow (Bing, Yandex, Seznam, Naver, ...) which published pages are new or changed.

    python -m supportdates.indexnow --site site --state work/indexnow-state.json [--dry-run]

Run it only after the site is live (the engines fetch the key file and the pages). URLs come from site/sitemap.xml;
a URL is sent when its file's SHA-256 differs from the last accepted submission. Only the URL list leaves the
machine. At most --limit URLs per run, most important first: on 2026-11-10 the endpoint took 100 URLs from the new
key but answered 403 to 500, so a backlog goes out over several days. Only accepted URLs (HTTP 200 or 202) are
recorded in the state, so the rest follow on the next run.
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .cli import SITE_URL, VERIFY_DIR, is_indexnow_key

ENDPOINT = "https://api.indexnow.org/indexnow"
MAX_URLS = 10_000                      # protocol limit per POST
DEFAULT_LIMIT = 100                    # per run; larger batches got 403 for the new key (2026-11-10)
USER_AGENT = "supportdates-indexnow/1"


def sitemap_urls(xml: str) -> list[str]:
    return re.findall(r"<loc>([^<]+)</loc>", xml)


def page_hashes(site: Path, urls: list[str], base: str) -> dict[str, str]:
    """URL -> SHA-256 of its file under site/, for URLs below base whose file exists."""
    out = {}
    for url in urls:
        if not url.startswith(base):
            continue
        rel = url[len(base):] or "index.html"
        path = site / rel
        if path.is_file():
            out[url] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def priority(url: str, base: str) -> tuple[int, str]:
    """Home, edge-fixes and its CVE pages, the BMS page, then everything else; alphabetical inside each."""
    rel = url[len(base):] if url.startswith(base) else url
    rank = 0 if rel in ("", "index.html", "edge-fixes.html") else 1 if rel.startswith("cve-") else \
        2 if rel == "bms.html" else 3
    return rank, rel


def changed(previous: dict[str, str], now: dict[str, str], base: str = "") -> list[str]:
    return sorted((url for url, sha in now.items() if previous.get(url) != sha), key=lambda u: priority(u, base))


def payloads(base: str, key: str, urls: list[str]) -> list[dict]:
    host = urllib.parse.urlsplit(base).hostname
    return [{"host": host, "key": key, "keyLocation": f"{base}{key}.txt", "urlList": urls[i:i + MAX_URLS]}
            for i in range(0, len(urls), MAX_URLS)]


def find_key(folder: Path) -> str | None:
    keys = sorted(p.stem for p in folder.glob("*.txt") if is_indexnow_key(p)) if folder.is_dir() else []
    return keys[0] if keys else None


def post(payload: dict) -> int:
    req = urllib.request.Request(ENDPOINT, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def main(argv=None, send=post) -> int:
    p = argparse.ArgumentParser(prog="supportdates.indexnow", description=__doc__)
    p.add_argument("--site", default="site")
    p.add_argument("--state", default="work/indexnow-state.json")
    p.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help="max URLs sent per run")
    p.add_argument("--dry-run", action="store_true", help="print what would be sent, send nothing")
    args = p.parse_args(argv)
    key = find_key(VERIFY_DIR)
    if not key:
        print("no IndexNow key file in brand/verify", file=sys.stderr)
        return 1
    site, state = Path(args.site), Path(args.state)
    if not (site / f"{key}.txt").is_file():
        print(f"{key}.txt is not in {site}; build the site first", file=sys.stderr)
        return 1
    now = page_hashes(site, sitemap_urls((site / "sitemap.xml").read_text()), SITE_URL)
    previous = json.loads(state.read_text()) if state.exists() else {}
    pending = changed(previous, now, SITE_URL)
    urls = pending[:args.limit]
    print(f"{len(pending)} of {len(now)} sitemap URLs new or changed; sending {len(urls)}")
    if not urls or args.dry_run:
        for url in urls[:20]:
            print(" ", url)
        return 0
    rc = 0
    for batch in payloads(SITE_URL, key, urls):
        status = send(batch)
        print(f"IndexNow: {len(batch['urlList'])} URLs -> HTTP {status}")
        if status not in (200, 202):
            rc = 1                         # not recorded: these URLs go out again next run
            break
        previous.update({url: now[url] for url in batch["urlList"]})
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps(previous, indent=0, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
