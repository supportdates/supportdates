"""Fixed versions per release branch for edge-appliance advisories, with a dated history.

The value is the history: a vendor can later declare a fix incomplete (MikroTik CVE-2026-67278: 7.24.2 -> 7.24.3)
or raise the minimum fixed build. Only someone who snapshotted before the change can show that a device marked
"patched" was not. Facts only: each record quotes its advisory; no exposure or risk statement is made.

    python -m supportdates.fixes --data DIR [--day YYYY-MM-DD]

DIR gets fixes/<day>.json (records + sha256 per source document), fix_changes.jsonl and raw/<sha256>.
Standard library only; network I/O stays in collect().
"""

import argparse
import hashlib
import html
import json
import re
import time
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path

import csv
import io

from .cli import DATA_LICENCE, ICON_LINK, SITE_CONFIG, configured, fetch_retry

MIKROTIK_ADVISORIES = ["https://mikrotik.com/supportsec/september-2026-vulnerability"]
PALOALTO_JSON = "https://security.paloaltonetworks.com/json/"
FORTINET_RSS = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
KEV_JSON = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_RECORD = "https://cveawg.mitre.org/api/cve/{cve}"
KEV_CNA_VENDORS = {"Ivanti": "Ivanti", "Citrix": "Citrix (NetScaler)", "SonicWall": "SonicWall"}     # KEV vendorProject -> vendor name; CNA records give fixed builds
KEV_SINCE = "2025-01-01"
EDGE_KEV_VENDORS = {"Cisco", "Fortinet", "Ivanti", "Citrix", "SonicWall", "Palo Alto Networks", "MikroTik", "F5",
                    "Zyxel", "D-Link", "Juniper", "Check Point", "Sophos", "WatchGuard", "TP-Link", "DrayTek"}
SOURCE_VENDOR = {"Fortinet": "Fortinet", "Ivanti": "Ivanti", "Citrix": "Citrix (NetScaler)", "SonicWall": "SonicWall",
                 "Palo Alto Networks": "Palo Alto Networks", "MikroTik": "MikroTik"}   # KEV name -> our vendor name


@dataclass(frozen=True)
class Fix:
    vendor: str
    cve: str
    branch: str            # release branch the minimum applies to ('7.24', 'PAN-OS 12.1')
    fixed_in: str          # minimum fixed build(s), comma-separated, as the vendor states them
    status: str            # fixed | not affected | no fix listed
    superseded: str        # earlier builds the vendor now calls an incomplete fix ('' if none)
    advisory: str
    published: str         # YYYY-MM-DD ('' if not stated)
    evidence: str          # short quote from the advisory


def _text(page: str) -> str:
    page = re.sub(r"<script.*?</script>|<style.*?</style>", " ", page, flags=re.S)
    page = html.unescape(re.sub(r"<[^>]+>", " ", page))
    return re.sub(r"\s+", " ", page)


def _branch(version: str) -> str:
    return ".".join(version.split(".")[:2])


def parse_mikrotik(page: str, source: str) -> list[Fix]:
    """MikroTik supportsec page: 'CVE-… – Area. … Fixed in 7.24.2, 7.23.4 and 6.49.21.' and an optional
    '(the fix in 7.24.2 / 7.23.4 was incomplete)'. One record per CVE and branch."""
    text = _text(page)
    published = ""
    m = re.search(r"\b([A-Z][a-z]{2}) (\d{1,2}), (20\d\d)\b", text)
    if m:
        months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
        if m.group(1) in months:
            published = f"{m.group(3)}-{months.index(m.group(1)) + 1:02d}-{int(m.group(2)):02d}"
    out = {}
    for cve, body in re.findall(r"(CVE-\d{4}-\d{4,})\s*\W?\s*(.+?)(?=CVE-\d{4}-\d{4,}\s*\W\s*[A-Z]|If your router|$)", text):
        fixed = re.search(r"Fixed in ([\d.,\sand]+?)(?:\s*\(|\.\s|\.$)", body)
        if not fixed:
            continue
        versions = re.findall(r"\d+\.\d+(?:\.\d+)?", fixed.group(1))
        incomplete = re.search(r"the fix in ([\d.\s/,and]+?) was incomplete", body)
        old = re.findall(r"\d+\.\d+(?:\.\d+)?", incomplete.group(1)) if incomplete else []
        quote = body.strip()[:150]
        for v in versions:
            sup = ", ".join(o for o in old if _branch(o) == _branch(v))
            out[(cve, _branch(v))] = Fix("MikroTik", cve, _branch(v), v, "fixed", sup, source, published, quote)
    return [out[k] for k in sorted(out)]


def parse_paloalto(doc: str, source: str = PALOALTO_JSON) -> list[Fix]:
    """Palo Alto security advisories JSON: per entry, aligned 'version' and 'fixed' lists per branch."""
    out = []
    for item in json.loads(doc):
        cve, versions, fixed = item.get("ID", ""), item.get("version", []), item.get("fixed", [])
        published = (item.get("date") or "")[:10]
        for branch, fx in zip(versions, fixed):
            branch, fx = branch.strip(), (fx or "").strip()
            if not branch or not cve:
                continue
            parts = [x.strip() for x in fx.split(",") if x.strip()]
            if fx.lower() == "all":
                status, mins = "not affected", ""
            elif parts and all(re.match(r"All\b", x) for x in parts):   # 'All on macOS, All on Windows'
                status, mins = "not affected", ", ".join(parts)
            elif fx.lower() in ("", "none"):
                status, mins = "no fix listed", ""
            else:
                status, mins = "fixed", ", ".join(x.strip().lstrip(">= ").strip() for x in fx.split(","))
            out.append(Fix("Palo Alto Networks", cve, branch, mins, status, "", source, published,
                           (item.get("title") or "")[:150]))
    return sorted(out, key=lambda f: (f.cve, f.branch))


FORTINET_LINE = re.compile(r"^(?P<product>.+?) (?P<branch>\d+(?:\.\d+)*): (?P<action>.+)$")


def fortinet_csaf_urls(rss: str) -> list[str]:
    """FortiGuard PSIRT RSS -> per-advisory CSAF JSON URLs (deduplicated, in feed order)."""
    return list(dict.fromkeys(re.findall(r"https?://[^<\" ]+/csaf_[^<\" ]+\.json", rss)))


def parse_fortinet_csaf(doc: str, source: str) -> list[Fix]:
    """Fortinet CSAF advisory: vendor_fix remediation lines such as 'FortiOS 7.4: Upgrade to 7.4.11 or above',
    'Upgrade to upcoming 7.6.8 or above' (announced, not released), 'Migrate to a fixed release' (no fix on
    this branch), 'Not Applicable'. Virtual-patch notes are not fixes and are skipped."""
    d = json.loads(doc)
    published = (d.get("document", {}).get("tracking", {}).get("initial_release_date") or "")[:10]
    out = {}
    for vuln in d.get("vulnerabilities", []):
        cve = vuln.get("cve", "")
        for rem in vuln.get("remediations", []):
            if rem.get("category") != "vendor_fix":
                continue
            for line in (rem.get("details") or "").splitlines():
                m = FORTINET_LINE.match(line.strip())
                if not m or not cve:
                    continue
                action = re.sub(r"\s+", " ", m.group("action")).strip()
                up = re.fullmatch(r"Upgrade to (upcoming )?(branch )?(\S+) or above", action)
                if up and up.group(2):
                    status, fixed = "no fix on branch", f"branch {up.group(3)}"
                elif up:
                    status, fixed = ("fix announced" if up.group(1) else "fixed"), up.group(3)
                elif action.startswith("Migrate to a fixed release"):
                    status, fixed = "no fix on branch", ""
                elif action.startswith("Not Applicable"):
                    status, fixed = "not affected", ""
                else:
                    status, fixed = "unparsed", action[:60]
                branch = f"{m.group('product')} {m.group('branch')}"
                out[(cve, branch)] = Fix("Fortinet", cve, branch, fixed, status, "", source, published, line.strip()[:150])
    return [out[k] for k in sorted(out)]


def kev_cves(kev_json: str, vendors: dict[str, str], since: str = KEV_SINCE) -> list[tuple[str, str]]:
    """(vendor, CVE) for KEV entries of the given vendorProjects added on or after `since`."""
    return sorted({(vendors[v["vendorProject"]], v["cveID"]) for v in json.loads(kev_json)["vulnerabilities"]
                   if v.get("vendorProject") in vendors and v.get("dateAdded", "") >= since})


BRANCH_PREFIX = re.compile(r"^[Rr]?(\d+)\.(\d+)")
OLDER = re.compile(r"\b(?:and|or) (?:older|earlier)\b", re.I)


def _cna_fixed(v: dict) -> tuple[str, str] | None:
    """(fixed build, branch label suffix) from one CVE JSON 5 version entry, or None if it states no fix.
    Handles 'unaffected' versions, plain 'lessThan' bounds, and Citrix-style entries where 'version' is the
    branch ('14.1', '13.1 FIPS and NDcPP') and 'lessThan' only the build ('43.56' -> '14.1-43.56')."""
    version, below = (v.get("version") or "").strip(), (v.get("lessThan") or "").strip()
    if v.get("status") == "unaffected" and version:
        return version, ""
    if not below or below in ("*", "0"):
        return None
    m = BRANCH_PREFIX.match(version)
    if m and version not in ("0",) and not below.startswith(m.group(1)):
        return f"{m.group(1)}.{m.group(2)}-{below}", version[m.end():].strip()
    return below, ""


def parse_cve_record(doc: str, vendor: str, source: str) -> list[Fix]:
    """CVE JSON 5 record from the vendor's own CNA -> minimum fixed build per product branch (lowest stated
    build wins). Entries that only say 'X and older versions' become 'no fixed build stated' records: the CNA
    record itself names no fix, which is a fact worth keeping."""
    d = json.loads(doc)
    cve = d.get("cveMetadata", {}).get("cveId", "")
    published = (d.get("cveMetadata", {}).get("datePublished") or "")[:10]
    stated: dict[str, set[str]] = {}
    unstated: dict[str, str] = {}
    for aff in d.get("containers", {}).get("cna", {}).get("affected", []):
        product = (aff.get("product") or "").strip()
        for v in aff.get("versions", []):
            got = _cna_fixed(v)
            if got is None:
                text = (v.get("version") or "").strip()
                last = (v.get("lessThanOrEqual") or "").strip()             # last affected build, no fix stated
                m = BRANCH_PREFIX.match(last or text)
                if v.get("status") == "affected" and m and (last or OLDER.search(text)):
                    unstated[f"{product} {m.group(1)}.{m.group(2)}"] = (f"{text} through {last}" if last else text)[:80]
                continue
            fixed, extra = got
            m = BRANCH_PREFIX.match(fixed)
            tail = re.sub(r"^[Rr]?\d+\.\d+[\w.\-]*", "", fixed).strip()     # e.g. 'FIPS' after the build
            label = " ".join(x for x in (extra, tail) if x)
            branch = (f"{product} {m.group(1)}.{m.group(2)}" + (f" {label}" if label else "")) if m \
                else f"{product} ({fixed[:40]})"                                 # free text ('2022 SU6 ...')
            stated.setdefault(branch, set()).add(fixed)
    # several stated builds on one branch (e.g. a FIPS series without a label) are all kept: no guessing
    best = {b: ", ".join(sorted(f, key=_vkey)) for b, f in stated.items()}
    out = [Fix(vendor, cve, b, f, "fixed", "", source, published, f"CNA record: {b} fixed in {f}")
           for b, f in sorted(best.items())]
    out += [Fix(vendor, cve, b, "", "no fixed build stated", "", source, published, f"CNA record: affected {t}")
            for b, t in sorted(unstated.items()) if b not in best]
    return out


def _vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v))


def diff(old: list[Fix], new: list[Fix]) -> list[dict]:
    """Events between two snapshots. 'fix superseded' = the minimum fixed build moved up (the earlier fix is no
    longer enough); 'fix declared incomplete' = the vendor started naming superseded builds."""
    key = lambda f: (f.vendor, f.cve, f.branch)            # noqa: E731
    a, b = {key(f): f for f in old}, {key(f): f for f in new}
    out = []
    for k in sorted(b.keys() - a.keys()):
        out.append({"change": "added", "vendor": k[0], "cve": k[1], "branch": k[2], "fixed_in": b[k].fixed_in,
                    "status": b[k].status})
    for k in sorted(a.keys() - b.keys()):
        out.append({"change": "removed", "vendor": k[0], "cve": k[1], "branch": k[2], "fixed_in": a[k].fixed_in})
    for k in sorted(a.keys() & b.keys()):
        x, y = a[k], b[k]
        if x.fixed_in != y.fixed_in:
            up = bool(x.fixed_in and y.fixed_in and _vkey(y.fixed_in) > _vkey(x.fixed_in))
            out.append({"change": "fix superseded" if up else "fixed_in changed", "vendor": k[0], "cve": k[1],
                        "branch": k[2], "old": x.fixed_in, "new": y.fixed_in})
        if not x.superseded and y.superseded:
            out.append({"change": "fix declared incomplete", "vendor": k[0], "cve": k[1], "branch": k[2],
                        "superseded": y.superseded, "fixed_in": y.fixed_in})
        if x.status != y.status:
            out.append({"change": "status changed", "vendor": k[0], "cve": k[1], "branch": k[2], "old": x.status,
                        "new": y.status})
    return out


def edge_kev(kev_json: str, since: str = KEV_SINCE) -> dict[str, dict]:
    """KEV entries of edge-appliance vendors added on or after `since`: cve -> vendorProject, product, dateAdded."""
    return {v["cveID"]: {"vendorProject": v["vendorProject"], "product": v.get("product", ""), "dateAdded": v["dateAdded"]}
            for v in json.loads(kev_json)["vulnerabilities"]
            if v.get("vendorProject") in EDGE_KEV_VENDORS and v.get("dateAdded", "") >= since}


def edge_rows(records: list[Fix], kev: dict[str, dict]) -> list[dict]:
    """One row per exploited edge CVE: KEV facts plus our per-branch records (empty if the vendor is not covered)."""
    by_cve: dict[str, list[Fix]] = {}
    for r in records:
        by_cve.setdefault(r.cve, []).append(r)
    rows = []
    for cve, k in sorted(kev.items(), key=lambda x: (x[1]["dateAdded"], x[0]), reverse=True):
        rows.append({"cve": cve, **k, "covered": k["vendorProject"] in SOURCE_VENDOR,
                     "fixes": sorted(by_cve.get(cve, []), key=lambda f: f.branch)})
    return rows


def records_csv(records: list[Fix]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["vendor", "cve", "branch", "fixed_in", "status", "superseded", "published", "advisory"])
    for r in sorted(records, key=lambda r: (r.vendor, r.cve, r.branch)):
        w.writerow([r.vendor, r.cve, r.branch, r.fixed_in, r.status, r.superseded, r.published, r.advisory])
    return out.getvalue()


def _fix_cell(f: Fix) -> str:
    e = html.escape
    if f.status == "fixed":
        text = f"<strong>{e(f.fixed_in)}</strong>"
        if f.superseded:
            text += f" <span class=warn>(earlier fix {e(f.superseded)} declared incomplete)</span>"
    elif f.status == "fix announced":
        text = f"announced: {e(f.fixed_in)} <span class=warn>(not yet released)</span>"
    else:
        text = f"<span class=mut>{e(f.status)}{(': ' + e(f.fixed_in)) if f.fixed_in else ''}</span>"
    return f"<li>{e(f.branch)}: {text} (<a href='{e(f.advisory)}'>source</a>)</li>"


def edge_page(day: str, records: list[Fix], kev: dict[str, dict], events: list[dict], cfg: dict = SITE_CONFIG) -> str:
    """Static page: exploited edge-appliance CVEs with minimum fixed builds per branch and superseded fixes.
    Facts and links only; vendor advisory text is not reproduced."""
    e = html.escape
    rows = edge_rows(records, kev)
    covered = [r for r in rows if r["covered"]]
    with_fix = [r for r in covered if r["fixes"]]
    missing = sorted({r["vendorProject"] for r in rows if not r["covered"]})
    superseded = [f for f in records if f.superseded]
    body = []
    for r in rows:
        if r["fixes"]:
            cell = "<ul>" + "".join(_fix_cell(f) for f in r["fixes"]) + "</ul>"
        elif r["covered"]:
            cell = "<span class=mut>no branch data in the vendor's machine-readable sources yet</span>"
        else:
            cell = "<span class=mut>vendor not covered yet</span>"
        body.append(f"<tr><td>{e(r['dateAdded'])}</td><td><a href='https://www.cve.org/CVERecord?id={e(r['cve'])}'>{e(r['cve'])}</a></td>"
                    f"<td>{e(r['vendorProject'])}<br><span class=mut>{e(r['product'])}</span></td><td>{cell}</td></tr>")
    sup = "".join(f"<li>{e(f.vendor)} {e(f.cve)}, {e(f.branch)}: {e(f.superseded)} → <strong>{e(f.fixed_in)}</strong> "
                  f"(<a href='{e(f.advisory)}'>advisory</a>)</li>" for f in superseded) or "<li>None recorded yet.</li>"
    ev = "".join(f"<li>{e(x['day'])}: {e(x['vendor'])} {e(x['cve'])} {e(x['branch'])}: {e(x['change'])} "
                 f"{e(str(x.get('old', '')))} → {e(str(x.get('new', x.get('fixed_in', ''))))}</li>" for x in reversed(events[-50:])) \
        or "<li>No changes recorded yet: the history starts with the first daily snapshot.</li>"
    if configured(cfg.get("checkout_edge_alerts", "")):
        offer = (f"<p><strong>Fleet alerts, €49/month</strong> (founding price): upload your list of appliance models and "
                 f"versions; get an email when a fix you rely on is superseded, a branch loses its fix, or a new exploited "
                 f"CVE hits it. <a href='{e(cfg['checkout_edge_alerts'])}'>Reserve a founding place</a>.</p>")
    else:
        offer = (f"<p><strong>Fleet alerts</strong> (planned, €49/month): an email when a fix your appliances rely on is "
                 f"superseded or a branch loses its fix. In preparation; interested? "
                 f"<a href='mailto:{e(cfg.get('services_contact', ''))}?subject=Edge%20fix%20alerts'>tell us</a>.</p>")
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
<title>Exploited edge CVEs: fixed builds per branch</title>{ICON_LINK}
<meta name=description content="Minimum fixed build per release branch for edge-appliance CVEs in CISA KEV, with fixes the vendor later declared incomplete. Sourced, archived daily."><style>
:root{{--bg:#fff;--fg:#1b1f24;--mut:#5b6470;--line:#d9dee4;--acc:#0b6bcb;--warn:#a15c00}}
@media (prefers-color-scheme:dark){{:root:not([data-theme=light]){{--bg:#111418;--fg:#e6e9ed;--mut:#9aa4af;--line:#2b323a;--acc:#5aa9ff;--warn:#f0a24a}}}}
body{{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;max-width:980px;margin:0 auto;padding:16px}}
a{{color:var(--acc)}}table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}}
th,.mut{{color:var(--mut)}}.warn{{color:var(--warn)}}ul{{margin:0;padding-left:18px}}.wrap{{overflow-x:auto}}</style></head><body>
<h1>Exploited edge CVEs: fixed builds per branch</h1>
<p class=mut>Snapshot {e(day)}. CVEs of edge-appliance vendors in the <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV catalog</a>
added since {KEV_SINCE}: {len(rows)} CVEs, {len(covered)} from vendors we read, {len(with_fix)} with branch data.
Not covered yet: {e(", ".join(missing)) or "none"}. Minimum fixed builds as each vendor states them (advisory, CSAF document or
its own CVE record). "Patched" is only true for the build the vendor names on your branch.</p>
{offer}
<h2>Fixes the vendor later declared incomplete</h2><ul>{sup}</ul>
<h2>Exploited CVEs, newest first</h2>
<div class=wrap><table><tr><th>Added to KEV</th><th>CVE</th><th>Vendor / product</th><th>Minimum fixed build per branch</th></tr>
{"".join(body)}</table></div>
<p><a href="edge-fixes.csv">All {len(records)} records as CSV</a> (all advisories read, not only KEV).</p>
<h2>Change log</h2><ul>{ev}</ul>
<p class=mut>Facts with sources only; no recommendations or exposure statements. Check your vendor's advisory before acting.
Vendor and product names identify the products the facts refer to.
<a href="{e(cfg.get('imprint_url', ''))}">Imprint</a> · <a href="{e(cfg.get('privacy_url', ''))}">Privacy</a></p>
<p class=mut>{DATA_LICENCE}</p></body></html>"""


# ---------- I/O edge ----------

def collect(fetch=fetch_retry, pause=time.sleep) -> tuple[list[Fix], dict[str, str], dict[str, bytes], list[str],
                                                         dict[str, dict]]:
    records, hashes, raw, errors = [], {}, {}, []
    sources = [(u, parse_mikrotik, False) for u in MIKROTIK_ADVISORIES] + [(PALOALTO_JSON, parse_paloalto, False)]
    try:                                                    # one CSAF document per Fortinet advisory
        sources += [(u, parse_fortinet_csaf, True) for u in fortinet_csaf_urls(fetch(FORTINET_RSS))]
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{FORTINET_RSS}: {exc}")
    kev: dict[str, dict] = {}
    try:                                                    # exploited CVEs of CNA vendors -> their CVE records
        kev_doc = fetch(KEV_JSON)
        kev = edge_kev(kev_doc)
        for vendor, cve in kev_cves(kev_doc, KEV_CNA_VENDORS):
            sources.append((CVE_RECORD.format(cve=cve), lambda doc, url, v=vendor: parse_cve_record(doc, v, url), True))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{KEV_JSON}: {exc}")
    for url, parse, may_be_empty in sources:   # per-advisory documents may hold no fix lines (e.g. not affected)
        pause(0.3)                                          # polite: dozens of small documents per run
        try:
            doc = fetch(url)
            data = doc.encode()
            sha = hashlib.sha256(data).hexdigest()
            hashes[url], raw[sha] = sha, data
            got = parse(doc, url)
            if not got and not may_be_empty:
                errors.append(f"{url}: no records (format change?)")
            records.extend(got)
        except Exception as exc:  # noqa: BLE001 - one source failing must not stop the others
            errors.append(f"{url}: {exc}")
    # second pass: exploited CVEs of covered vendors that the feeds no longer list (RSS and JSON hold recent
    # advisories only) -> the vendor's own CVE record, if the vendor is the CNA
    have = {r.cve for r in records}
    for cve, k in sorted(kev.items()):
        vendor = SOURCE_VENDOR.get(k["vendorProject"])
        if not vendor or cve in have:
            continue
        url = CVE_RECORD.format(cve=cve)
        pause(0.3)
        try:
            doc = fetch(url)
            sha = hashlib.sha256(doc.encode()).hexdigest()
            hashes[url], raw[sha] = sha, doc.encode()
            records.extend(parse_cve_record(doc, vendor, url))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")
    return records, hashes, raw, errors, kev


def write_site(out: Path, day: str, records: list[Fix], kev: dict[str, dict], events: list[dict]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "edge-fixes.html").write_text(edge_page(day, records, kev, events))
    (out / "edge-fixes.csv").write_text(records_csv(records))
    print(f"wrote {out / 'edge-fixes.html'} and edge-fixes.csv")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--day", default=date.today().isoformat())
    ap.add_argument("--site", type=Path, help="also write edge-fixes.html and edge-fixes.csv to this directory")
    ap.add_argument("--offline", action="store_true", help="no collection: render --site from the day's snapshot")
    args = ap.parse_args(argv)
    if args.offline:
        snap = json.loads((args.data / "fixes" / f"{args.day}.json").read_text())
        log = args.data / "fix_changes.jsonl"
        events = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        write_site(args.site, args.day, [Fix(**r) for r in snap["records"]], snap.get("kev", {}), events)
        return 0
    snaps = args.data / "fixes"
    snaps.mkdir(parents=True, exist_ok=True)
    (args.data / "raw").mkdir(exist_ok=True)
    records, hashes, raw, errors, kev = collect()
    for sha, data in raw.items():
        (args.data / "raw" / sha).write_bytes(data)
    previous = sorted(p for p in snaps.glob("*.json") if p.stem < args.day)
    old = [Fix(**r) for r in json.loads(previous[-1].read_text())["records"]] if previous else []
    events = diff(old, records) if previous else []
    (snaps / f"{args.day}.json").write_text(json.dumps({"day": args.day, "documents": hashes, "kev": kev,
                                                        "records": [asdict(r) for r in records]}, indent=1))
    with (args.data / "fix_changes.jsonl").open("a") as log:
        for e in events:
            log.write(json.dumps({"day": args.day, **e}) + "\n")
    if args.site:
        log = args.data / "fix_changes.jsonl"
        write_site(args.site, args.day, records, kev, [json.loads(x) for x in log.read_text().splitlines()])
    print(f"{len(records)} fix records, {len(events)} changes, {len(errors)} errors")
    for e in errors:
        print("  error:", e)
    return 1 if errors and not records else 0


if __name__ == "__main__":
    raise SystemExit(main())
