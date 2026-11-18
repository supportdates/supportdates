"""Search-console verification files (supportdates.cli.verification_files)."""
import tempfile
import unittest
from pathlib import Path

from supportdates.cli import verification_files


class VerificationFiles(unittest.TestCase):
    def test_only_google_names_are_published_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / "google1a2b3c4d5e6f7a8b.html").write_bytes(b"google-site-verification: google1a2b3c4d5e6f7a8b.html")
            (folder / "README.md").write_text("notes")
            (folder / "evil.php").write_text("<?php")
            (folder / "google-x.html").write_text("no")
            self.assertEqual(verification_files(folder),
                             {"google1a2b3c4d5e6f7a8b.html": b"google-site-verification: google1a2b3c4d5e6f7a8b.html"})

    def test_missing_folder_gives_nothing(self):
        self.assertEqual(verification_files(Path("/nonexistent/verify")), {})


if __name__ == "__main__":
    unittest.main()
