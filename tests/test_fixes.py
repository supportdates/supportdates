import json
import unittest

from supportdates.fixes import Fix, diff, parse_mikrotik, parse_paloalto

# Synthetic snippets in the vendors' formats (no vendor text is copied into this public repo).
MIKROTIK = """<html><body><div>Oct 6, 2026</div><p>
<strong>CVE-2099-00001</strong> &ndash; Service A. Something bad. Fixed in 7.24.2, 7.23.4 and 6.49.21.</p><p>
<strong>CVE-2099-00002</strong> &ndash; Service B. Only RouterOS 7. Fixed in 7.24.3 and 7.23.6 (the fix in 7.24.2 / 7.23.4
was incomplete).</p><p>If your router is on 7.24.3 all of the above are fixed.</p></body></html>"""

PALOALTO = json.dumps([{
    "ID": "CVE-2099-00003", "title": "Example advisory", "date": "2099-01-02T10:00:00.000Z",
    "version": ["PAN-OS 12.1", "PAN-OS 11.1", "PAN-OS 10.2", "Client  ", "Agent"],
    "fixed": [">= 12.1.4-h13, >= 12.1.7-h11", "All", "None", ">= 0.2.9", "All on macOS, All on Windows"]}])


class ParseTest(unittest.TestCase):
    def test_mikrotik_branches_and_incomplete_fix(self):
        got = {(f.cve, f.branch): f for f in parse_mikrotik(MIKROTIK, "https://example/adv")}
        self.assertEqual(got[("CVE-2099-00001", "6.49")].fixed_in, "6.49.21")
        self.assertEqual(got[("CVE-2099-00001", "7.24")].superseded, "")
        f = got[("CVE-2099-00002", "7.24")]
        self.assertEqual((f.fixed_in, f.superseded, f.published), ("7.24.3", "7.24.2", "2026-10-06"))
        self.assertEqual(got[("CVE-2099-00002", "7.23")].superseded, "7.23.4")
        self.assertNotIn(("CVE-2099-00002", "6.49"), got)            # not fixed (not affected) on 6.x

    def test_paloalto_status_per_branch(self):
        got = {f.branch: f for f in parse_paloalto(PALOALTO)}
        self.assertEqual(got["PAN-OS 12.1"].fixed_in, "12.1.4-h13, 12.1.7-h11")
        self.assertEqual(got["PAN-OS 11.1"].status, "not affected")
        self.assertEqual(got["PAN-OS 10.2"].status, "no fix listed")
        self.assertEqual(got["Client"].fixed_in, "0.2.9")
        self.assertEqual(got["Client"].published, "2099-01-02")
        self.assertEqual((got["Agent"].status, got["Agent"].fixed_in), ("not affected", "All on macOS, All on Windows"))


class DiffTest(unittest.TestCase):
    def fix(self, fixed_in: str, superseded: str = "", status: str = "fixed") -> Fix:
        return Fix("MikroTik", "CVE-2099-00002", "7.24", fixed_in, status, superseded, "u", "", "")

    def test_superseded_and_incomplete_are_events(self):
        events = diff([self.fix("7.24.2")], [self.fix("7.24.3", superseded="7.24.2")])
        self.assertEqual([e["change"] for e in events], ["fix superseded", "fix declared incomplete"])
        self.assertEqual((events[0]["old"], events[0]["new"]), ("7.24.2", "7.24.3"))

    def test_added_removed_status(self):
        other = Fix("MikroTik", "CVE-2099-00009", "7.24", "7.24.5", "fixed", "", "u", "", "")
        events = diff([self.fix("7.24.3")], [self.fix("7.24.3", status="no fix listed"), other])
        self.assertEqual(sorted(e["change"] for e in events), ["added", "status changed"])
        self.assertEqual(diff([self.fix("7.24.3")], [self.fix("7.24.3")]), [])


if __name__ == "__main__":
    unittest.main()


class FortinetIvantiTest(unittest.TestCase):
    def test_fortinet_csaf_actions(self):
        from supportdates.fixes import fortinet_csaf_urls, parse_fortinet_csaf
        details = ("FortiX 8.0: Upgrade to 8.0.1 or above\nFortiX 7.6: Upgrade to upcoming  7.6.8 or above\n"
                   "FortiX 7.4: Migrate to a fixed release\nFortiX 7.2: Not Applicable\n"
                   "FortiX 7.0: Upgrade to branch 7.4 or above\nA virtual patch is available.")
        doc = json.dumps({"document": {"tracking": {"initial_release_date": "2099-01-02T00:00:00"}},
                          "vulnerabilities": [{"cve": "CVE-2099-1", "remediations": [
                              {"category": "vendor_fix", "details": details}, {"category": "workaround",
                                                                               "details": "FortiX 9.9: Upgrade to 9.9.9 or above"}]}]})
        got = {f.branch: (f.status, f.fixed_in) for f in parse_fortinet_csaf(doc, "u")}
        self.assertEqual(got, {"FortiX 8.0": ("fixed", "8.0.1"), "FortiX 7.6": ("fix announced", "7.6.8"),
                               "FortiX 7.4": ("no fix on branch", ""), "FortiX 7.2": ("not affected", ""),
                               "FortiX 7.0": ("no fix on branch", "branch 7.4")})
        rss = '<link>https://x/psirt/a</link><csaf>https://f.example/psirt/csaf_a_fg-ir-1.json</csaf>' * 2
        self.assertEqual(fortinet_csaf_urls(rss), ["https://f.example/psirt/csaf_a_fg-ir-1.json"])

    def test_kev_and_cna_record(self):
        from supportdates.fixes import kev_cves, parse_cve_record
        kev = json.dumps({"vulnerabilities": [
            {"vendorProject": "Ivanti", "cveID": "CVE-2099-2", "dateAdded": "2026-03-01"},
            {"vendorProject": "Ivanti", "cveID": "CVE-2099-3", "dateAdded": "2024-03-01"},
            {"vendorProject": "Other", "cveID": "CVE-2099-4", "dateAdded": "2026-03-01"}]})
        self.assertEqual(kev_cves(kev, {"Ivanti": "Ivanti"}), [("Ivanti", "CVE-2099-2")])
        rec = json.dumps({"cveMetadata": {"cveId": "CVE-2099-2", "datePublished": "2099-02-03T00:00:00"},
                          "containers": {"cna": {"affected": [{"product": "Connect Secure", "versions": [
                              {"status": "unaffected", "version": "25.1.3.1"}, {"status": "unaffected", "version": "25.1.3.0"},
                              {"status": "unaffected", "version": "22.8R2.5"},
                              {"status": "affected", "version": "0", "lessThan": "9.1R18.2"},
                              {"status": "unaffected", "version": "2022 SU6 January-2025 Security Update"}]}]}}})
        got = {f.branch: f.fixed_in for f in parse_cve_record(rec, "Ivanti", "u")}
        self.assertEqual(got, {"Connect Secure 25.1": "25.1.3.0, 25.1.3.1", "Connect Secure 22.8": "22.8R2.5",
                               "Connect Secure 9.1": "9.1R18.2",
                               "Connect Secure (2022 SU6 January-2025 Security Update)": "2022 SU6 January-2025 Security Update"})


class CitrixSonicWallTest(unittest.TestCase):
    def rec(self, product, versions):
        return json.dumps({"cveMetadata": {"cveId": "CVE-2099-5", "datePublished": "2099-01-01"},
                           "containers": {"cna": {"affected": [{"product": product, "versions": versions}]}}})

    def test_citrix_branch_plus_build(self):
        from supportdates.fixes import parse_cve_record
        got = {f.branch: f.fixed_in for f in parse_cve_record(self.rec("ADC", [
            {"status": "affected", "version": "14.1", "lessThan": "43.56"},
            {"status": "affected", "version": "13.1 FIPS and NDcPP", "lessThan": "37.241"},
            {"status": "affected", "version": "0", "lessThan": "14.1-73.37 FIPS"}]), "Citrix", "u")}
        self.assertEqual(got, {"ADC 14.1": "14.1-43.56", "ADC 13.1 FIPS and NDcPP": "13.1-37.241",
                               "ADC 14.1 FIPS": "14.1-73.37 FIPS"})

    def test_sonicwall_ranges_and_unstated_fix(self):
        from supportdates.fixes import parse_cve_record
        got = {f.branch: (f.status, f.fixed_in) for f in parse_cve_record(self.rec("SMA1000", [
            {"status": "affected", "version": "12.4.3-03245", "lessThan": "12.4.3-03434"},
            {"status": "affected", "version": "12.5.0-02835 (platform-hotfix) and older versions"},
            {"status": "affected", "version": "12.6.0-01000", "lessThanOrEqual": "12.6.0-01200"}]), "SonicWall", "u")}
        self.assertEqual(got, {"SMA1000 12.4": ("fixed", "12.4.3-03434"),
                               "SMA1000 12.5": ("no fixed build stated", ""),
                               "SMA1000 12.6": ("no fixed build stated", "")})

    def test_unlabelled_series_are_kept_not_guessed(self):
        from supportdates.fixes import parse_cve_record
        got = {f.branch: f.fixed_in for f in parse_cve_record(self.rec("ADC", [
            {"status": "affected", "version": "0", "lessThan": "13.1-64.28"},
            {"status": "affected", "version": "0", "lessThan": "13.1-37.282"}]), "Citrix", "u")}
        self.assertEqual(got, {"ADC 13.1": "13.1-37.282, 13.1-64.28"})


class EdgePageTest(unittest.TestCase):
    def test_rows_page_csv(self):
        from supportdates.fixes import edge_kev, edge_page, edge_rows, records_csv
        kev = edge_kev(json.dumps({"vulnerabilities": [
            {"vendorProject": "MikroTik", "product": "RouterOS", "cveID": "CVE-2099-2", "dateAdded": "2026-09-10"},
            {"vendorProject": "Cisco", "product": "ASA", "cveID": "CVE-2099-3", "dateAdded": "2026-09-11"},
            {"vendorProject": "Microsoft", "product": "Windows", "cveID": "CVE-2099-4", "dateAdded": "2026-09-12"}]}))
        self.assertEqual(set(kev), {"CVE-2099-2", "CVE-2099-3"})                  # edge vendors only
        recs = [Fix("MikroTik", "CVE-2099-2", "7.24", "7.24.3", "fixed", "7.24.2", "https://a", "2026-09-03", "q"),
                Fix("MikroTik", "CVE-2099-9", "7.24", "7.24.5", "fixed", "", "https://b", "", "q")]
        rows = edge_rows(recs, kev)
        self.assertEqual([r["cve"] for r in rows], ["CVE-2099-3", "CVE-2099-2"])  # newest KEV first
        self.assertFalse(rows[0]["covered"])
        page = edge_page("2026-11-05", recs, kev, [], {"services_contact": "x@y", "checkout_edge_alerts": "CHECKOUT_X"})
        self.assertIn("declared incomplete", page)
        self.assertIn("Not covered yet: Cisco", page)
        self.assertIn("mailto:x@y", page)                                       # fake door not live yet
        self.assertNotIn("Reserve a founding place", page)
        live = edge_page("2026-11-05", recs, kev, [], {"checkout_edge_alerts": "https://pay.example/edge"})
        self.assertIn("https://pay.example/edge", live)
        self.assertEqual(records_csv(recs).splitlines()[0], "vendor,cve,branch,fixed_in,status,superseded,published,advisory")


class CvePagesAndSignup(unittest.TestCase):
    def setUp(self):
        from supportdates.fixes import edge_kev, edge_rows
        kev = edge_kev(json.dumps({"vulnerabilities": [
            {"vendorProject": "MikroTik", "product": "RouterOS", "cveID": "CVE-2099-2", "dateAdded": "2026-09-10"},
            {"vendorProject": "Cisco", "product": "ASA", "cveID": "CVE-2099-3", "dateAdded": "2026-09-11"}]}))
        self.recs = [Fix("MikroTik", "CVE-2099-2", "7.24", "7.24.3", "fixed", "7.24.2", "https://a", "2026-09-03", "q")]
        self.kev = kev
        self.rows = edge_rows(self.recs, kev)

    def test_cve_page_content_and_name(self):
        from supportdates.fixes import cve_page, cve_page_name
        row = next(r for r in self.rows if r["cve"] == "CVE-2099-2")
        events = [{"day": "2026-11-01", "cve": "CVE-2099-2", "branch": "7.24", "change": "fix superseded",
                   "old": "7.24.2", "new": "7.24.3"},
                  {"day": "2026-11-02", "cve": "CVE-2099-9", "branch": "7.25", "change": "added", "fixed_in": "7.25.1"}]
        page = cve_page(row, "2026-11-10", events, {"alerts_form_action": "ALERTS_FORM_ACTION", "services_contact": "x@y"})
        self.assertEqual(cve_page_name("CVE-2099-2"), "cve-2099-2-fixed-builds.html")
        self.assertIn("<title>CVE-2099-2 (MikroTik RouterOS): fixed builds per branch</title>", page)
        self.assertIn("7.24.2 → <strong>7.24.3</strong>", page)                   # superseded fix shown
        self.assertIn("fix superseded", page)
        self.assertNotIn("7.25.1", page)                                          # other CVEs' events left out
        self.assertIn("mailto:x@y", page)                                         # form backend not live yet
        self.assertNotIn("<form", page)

    def test_edge_page_links_own_pages_only_for_cves_with_data(self):
        from supportdates.fixes import edge_page
        page = edge_page("2026-11-10", self.recs, self.kev, [], {})
        self.assertIn("href='cve-2099-2-fixed-builds.html'", page)
        self.assertIn("CVERecord?id=CVE-2099-3", page)                             # no data: external record only
        self.assertNotIn("cve-2099-3-fixed-builds.html", page)

    def test_related_pages_same_vendor_newest_first(self):
        from supportdates.fixes import cve_page, related_rows
        rows = [{"cve": c, "vendorProject": v, "product": "P", "dateAdded": d}
                for c, v, d in (("CVE-1", "Ivanti", "2026-01-01"), ("CVE-2", "Ivanti", "2026-03-01"),
                                ("CVE-3", "Citrix", "2026-02-01"), ("CVE-4", "Ivanti", "2026-02-01"))]
        self.assertEqual([r["cve"] for r in related_rows(rows[0], rows)], ["CVE-2", "CVE-4"])
        self.assertEqual(related_rows(rows[2], rows), [])
        row = next(r for r in self.rows if r["cve"] == "CVE-2099-2")
        other = {**row, "cve": "CVE-2099-7", "dateAdded": "2026-10-01"}
        page = cve_page(row, "2026-11-10", [], {}, related=[other])
        self.assertIn("Other exploited MikroTik CVEs", page)
        self.assertIn("href='cve-2099-7-fixed-builds.html'", page)
        self.assertNotIn("Other exploited", cve_page(row, "2026-11-10", [], {}))

    def test_no_page_without_a_fixed_build(self):
        from supportdates.fixes import edge_rows, has_cve_page
        recs = [Fix("Fortinet", "CVE-2099-2", "FortiOS 7.4", "", "no fixed build stated", "", "u", "", "")]
        self.assertFalse(has_cve_page(edge_rows(recs, self.kev)[1]))

    def test_signup_form_when_backend_configured(self):
        from supportdates.fixes import edge_offer
        form = edge_offer({"alerts_form_action": "signup.php", "privacy_url": "https://p"}, "x.html")
        self.assertIn('action="signup.php"', form)
        self.assertIn('name=list value="edge-fixes"', form)
        self.assertIn('name=page value="x.html"', form)
        self.assertIn("name=website", form)                                       # honeypot
        self.assertIn("name=consent required", form)
        both = edge_offer({"alerts_form_action": "signup.php", "checkout_edge_alerts": "https://pay"}, "x.html")
        self.assertIn("Reserve a founding place", both)
        self.assertEqual(both.count("Fleet alerts"), 1)

    def test_write_site_and_sitemap(self):
        import tempfile
        from pathlib import Path
        from supportdates.fixes import write_site
        with tempfile.TemporaryDirectory() as d:
            write_site(Path(d), "2026-11-10", self.recs, self.kev, [])
            names = sorted(p.name for p in Path(d).iterdir())
        self.assertEqual(names, ["cve-2099-2-fixed-builds.html", "edge-fixes.csv", "edge-fixes.html"])


class FortinetAdvisoryFallback(unittest.TestCase):
    CVE_DOC = json.dumps({"cveMetadata": {"cveId": "CVE-2099-7", "datePublished": "2026-01-27T00:00:00"},
                          "containers": {"cna": {"affected": [{"product": "FortiOS", "versions": [
                              {"version": "7.4.0", "lessThanOrEqual": "7.4.10", "status": "affected",
                               "versionType": "semver"}]}],
                              "references": [{"url": "https://fortiguard.fortinet.com/psirt/FG-IR-99-001"},
                                             {"url": "https://example.com/blog"}]}}})
    PAGE = "<a href='https://filestore.fortinet.com/fortiguard/psirt/csaf_x-y_fg-ir-99-001.json'>CSAF</a>"
    CSAF = json.dumps({"document": {"tracking": {"initial_release_date": "2026-01-27T00:00:00"}},
                       "vulnerabilities": [{"cve": "CVE-2099-7", "remediations": [
                           {"category": "vendor_fix", "details": "FortiOS 7.4: Upgrade to 7.4.11 or above"}]}]})

    def test_links(self):
        from supportdates.fixes import csaf_link, fortiguard_advisories
        self.assertEqual(fortiguard_advisories(self.CVE_DOC), ["https://fortiguard.fortinet.com/psirt/FG-IR-99-001"])
        self.assertTrue(csaf_link(self.PAGE).endswith("csaf_x-y_fg-ir-99-001.json"))
        self.assertIsNone(csaf_link("<html>no link</html>"))

    def test_follow_to_csaf(self):
        from supportdates.fixes import fortinet_from_advisory
        docs = {"https://fortiguard.fortinet.com/psirt/FG-IR-99-001": self.PAGE,
                "https://filestore.fortinet.com/fortiguard/psirt/csaf_x-y_fg-ir-99-001.json": self.CSAF}
        hashes, raw, errors = {}, {}, []
        got = fortinet_from_advisory(self.CVE_DOC, "CVE-2099-7", docs.__getitem__, lambda s: None, hashes, raw, errors)
        self.assertEqual([(f.branch, f.fixed_in, f.status) for f in got], [("FortiOS 7.4", "7.4.11", "fixed")])
        self.assertEqual(errors, [])
        self.assertEqual(len(hashes), 1)                                          # CSAF document hashed as evidence

    def test_source_switch_is_one_event(self):
        from supportdates.fixes import _event_text
        old = [Fix("Fortinet", "CVE-2099-7", "FortiOS 7.4", "", "no fixed build stated", "",
                   "https://cveawg.mitre.org/api/cve/CVE-2099-7", "", "")]
        new = [Fix("Fortinet", "CVE-2099-7", "FortiOS 7.4", "7.4.11", "fixed", "", "https://f/csaf.json", "", "")]
        ev = diff(old, new)
        self.assertEqual([x["change"] for x in ev], ["source changed"])
        self.assertIn("not a vendor change", _event_text(ev[0]))
        same = [Fix("Fortinet", "CVE-2099-7", "FortiOS 7.4", "7.4.12", "fixed", "", "https://f/csaf.json", "", "")]
        self.assertEqual([x["change"] for x in diff(new, same)], ["fix superseded"])   # same source: real change


class FixListSummary(unittest.TestCase):
    def test_no_fix_and_not_affected_are_one_line_each(self):
        from supportdates.fixes import _fix_list
        api = "https://cveawg.mitre.org/api/cve/CVE-2099-5"
        fixes = [Fix("Fortinet", "CVE-2099-5", f"FortiOS 7.{n}", "", "no fixed build stated", "", api, "",
                     f"CNA record: affected 7.{n}.0 through 7.{n}.9") for n in (0, 2, 4)]
        fixes += [Fix("Fortinet", "CVE-2099-5", "FortiProxy 7.0", "7.0.21", "fixed", "", "https://f/c.json", "", ""),
                  Fix("Fortinet", "CVE-2099-5", "FortiOS 6.4", "", "not affected", "", "https://f/c.json", "", ""),
                  Fix("Fortinet", "CVE-2099-5", "FortiWeb 8.0", "", "not affected", "", "https://f/c.json", "", "")]
        out = _fix_list(fixes)
        self.assertEqual(out.count("<li"), 3)
        self.assertIn("No fixed build stated for FortiOS 7.0, 7.2, 7.4", out)
        self.assertIn("affected 7.0.0 through 7.0.9", out)
        self.assertIn("https://www.cve.org/CVERecord?id=CVE-2099-5", out)          # readable page, not the API JSON
        self.assertNotIn("cveawg", out)
        self.assertIn("Not affected: FortiOS 6.4; FortiWeb 8.0", out)
        self.assertIn("<strong>7.0.21</strong>", out)


class SignupSpamRules(unittest.TestCase):
    def test_spam_rules_run_before_saving(self):
        from supportdates.cli import SIGNUP_PHP
        spam, save = SIGNUP_PHP.index("// spam rules"), SIGNUP_PHP.index('$file = "$dir/signups.php"')
        self.assertLess(spam, save)                       # a dropped post never reaches the sign-up file
        self.assertIn("https?://", SIGNUP_PHP)            # links in the watch list
        self.assertIn("HTTP_ORIGIN", SIGNUP_PHP)          # posts from other sites
        self.assertIn("dropped.log", SIGNUP_PHP)          # counted by day, nothing personal stored
        self.assertLess(SIGNUP_PHP.index("honeypot"), spam)
