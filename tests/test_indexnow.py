"""IndexNow change detection and payloads (supportdates.indexnow); nothing is sent."""
import tempfile
import unittest
from pathlib import Path

from supportdates.cli import verification_files
import json

from supportdates import indexnow
from supportdates.indexnow import changed, find_key, page_hashes, payloads, sitemap_urls

BASE = "https://supportdates.com/"
KEY = "0123456789abcdef0123456789abcdef"


class IndexNow(unittest.TestCase):
    def test_only_new_or_changed_urls(self):
        with tempfile.TemporaryDirectory() as d:
            site = Path(d)
            (site / "index.html").write_text("a")
            (site / "x.html").write_text("b")
            urls = sitemap_urls(f"<urlset><url><loc>{BASE}index.html</loc></url><url><loc>{BASE}x.html</loc></url>"
                                f"<url><loc>{BASE}gone.html</loc></url><url><loc>https://other.com/y</loc></url></urlset>")
            first = page_hashes(site, urls, BASE)
            self.assertEqual(sorted(first), [f"{BASE}index.html", f"{BASE}x.html"])
            self.assertEqual(changed({}, first), sorted(first))
            (site / "x.html").write_text("c")
            self.assertEqual(changed(first, page_hashes(site, urls, BASE)), [f"{BASE}x.html"])

    def test_payload_shape_and_batching(self):
        urls = [f"{BASE}{i}.html" for i in range(10_001)]
        out = payloads(BASE, KEY, urls)
        self.assertEqual([len(p["urlList"]) for p in out], [10_000, 1])
        self.assertEqual(out[0]["host"], "supportdates.com")
        self.assertEqual(out[0]["keyLocation"], f"{BASE}{KEY}.txt")

    def test_key_file_is_published_only_if_it_holds_its_own_name(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / f"{KEY}.txt").write_text(KEY)
            (folder / "fedcba9876543210fedcba9876543210.txt").write_text("something else")
            self.assertEqual(find_key(folder), KEY)
            self.assertEqual(list(verification_files(folder)), [f"{KEY}.txt"])

    def test_priority_order(self):
        now = {f"{BASE}{n}": "h" for n in ("a.html", "bms.html", "cve-1.html", "", "edge-fixes.html")}
        self.assertEqual(changed({}, now, BASE), [BASE, f"{BASE}edge-fixes.html", f"{BASE}cve-1.html",
                                                  f"{BASE}bms.html", f"{BASE}a.html"])

    def test_limit_and_partial_state(self):
        with tempfile.TemporaryDirectory() as d:
            site, verify, state = Path(d) / "site", Path(d) / "verify", Path(d) / "state.json"
            site.mkdir(); verify.mkdir()
            (verify / f"{KEY}.txt").write_text(KEY)
            (site / f"{KEY}.txt").write_text(KEY)
            names = [f"p{i}.html" for i in range(5)]
            for n in names:
                (site / n).write_text(n)
            (site / "sitemap.xml").write_text("".join(f"<loc>{indexnow.SITE_URL}{n}</loc>" for n in names))
            sent = []
            old = indexnow.VERIFY_DIR
            indexnow.VERIFY_DIR = verify
            try:
                args = ["--site", str(site), "--state", str(state), "--limit", "2"]
                self.assertEqual(indexnow.main(args, send=lambda p: sent.append(p["urlList"]) or 202), 0)
                self.assertEqual(len(json.loads(state.read_text())), 2)
                self.assertEqual(indexnow.main(args, send=lambda p: 403), 1)
                self.assertEqual(len(json.loads(state.read_text())), 2)    # failed batch not recorded
                indexnow.main(args, send=lambda p: sent.append(p["urlList"]) or 202)
                self.assertEqual([len(b) for b in sent], [2, 2])
                self.assertNotEqual(sent[0], sent[1])
            finally:
                indexnow.VERIFY_DIR = old


if __name__ == "__main__":
    unittest.main()
