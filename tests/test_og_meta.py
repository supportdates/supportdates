"""Open Graph / Twitter preview tags (supportdates.cli.og_meta)."""
import unittest

from supportdates.cli import SITE_URL, og_meta


class OgMeta(unittest.TestCase):
    def test_required_tags_and_absolute_urls(self):
        m = og_meta("Embedded Support Dates", "Dates & sources", "edge-fixes.html")
        for prop in ("og:title", "og:description", "og:url", "og:image", "og:type"):
            self.assertIn(f'property="{prop}"', m)
        self.assertIn(f'content="{SITE_URL}edge-fixes.html"', m)
        self.assertIn(f'content="{SITE_URL}social.png"', m)
        self.assertIn('name="twitter:card" content="summary"', m)

    def test_escapes_quotes_and_ampersands(self):
        m = og_meta('A "quoted" title', "x & y")
        self.assertIn("A &quot;quoted&quot; title", m)
        self.assertIn("x &amp; y", m)


if __name__ == "__main__":
    unittest.main()
