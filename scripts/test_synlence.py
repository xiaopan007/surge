"""Offline checks for generated Surge lists and complete category merging."""
import re
from pathlib import Path
import unittest
from unittest.mock import patch

from generate_global_surge_rules import REPO_ROOT
from generate_service_surge_rules import LOCAL, SERVICES, main
from rule_merge import parse_source, supplement, synlence_url


def read(name):
    return parse_source((REPO_ROOT / name).read_text())


class MergeTest(unittest.TestCase):
    def test_only_exact_duplicates(self):
        source = """# TOTAL: 4
domain,A.Example
DOMAIN-SUFFIX,a.example
OR,((IP-ASN,1,no-resolve),(IP-ASN,2,no-resolve))
IP-CIDR,10.0.0.0/8"""
        result = supplement(["DOMAIN,a.example"], source, source)
        self.assertEqual(result, [
            "DOMAIN,a.example", "DOMAIN-SUFFIX,a.example",
            "OR,((IP-ASN,1,no-resolve),(IP-ASN,2,no-resolve))",
            "IP-CIDR,10.0.0.0/8,no-resolve",
        ])
        with self.assertRaises(ValueError):
            supplement([], "# TOTAL: 2\nDOMAIN,example.com")

    def test_lan_pattern(self):
        source = r"URL-REGEX,^https?://[a-z]([a-z0-9-]{0,61}[a-z0-9])?(?::\d+)?(?:/|$)"
        result, = supplement([], source)
        self.assertEqual(result.count(","), 1)
        for n in (1, 2, 62, 63, 64, 65):
            for tail in ("", "-", ":80/path", ".com"):
                url = "http://" + "x" * n + tail
                self.assertEqual(bool(re.match(source[10:], url)), bool(re.match(result[10:], url)))

    def test_global_sources(self):
        import generate_global_surge_rules as g
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "Global.list"
            feeds = ("Global", "Proxy", "ProxyGFWlist", "GFW", "Geolocation")
            data = {synlence_url(n): f"DOMAIN,{n.lower()}.example\nDOMAIN,shared.example" for n in feeds}
            data[g.LOYALSOLDIER_PROXY_URL] = "shared.example"
            with patch.object(g, "OUTPUT", output), patch.object(g, "fetch_text", side_effect=data.__getitem__):
                g.main()
            rules = parse_source(output.read_text())
            for name in (*feeds, "shared"):
                self.assertEqual(rules.count(f"DOMAIN,{name.lower()}.example"), 1)

    def test_digit_ranges(self):
        for pattern in ("[1-9]{0,2}", "[0-9]{3,4}", "([0-9]{0,3})?"):
            rule, = supplement([], "URL-REGEX," + pattern)
            self.assertEqual(rule.count(","), 1)
            for n in range(7):
                for digit in "01":
                    value = digit * n
                    self.assertEqual(bool(re.fullmatch(pattern, value)), bool(re.fullmatch(rule[10:], value)))

    def test_all_categories(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = root / "sources" / "local"
            local.mkdir(parents=True)
            for filename in LOCAL:
                (local / filename).write_text("DOMAIN-KEYWORD,example")
            names = {s.output: (Path(s.output).stem,) for s in SERVICES}
            names.update(LOCAL)
            for filename, feeds in names.items():
                self.assertEqual(feeds[0].lower(), Path(filename).stem.lower())
            self.assertEqual(names["Lan.list"], ("Lan", "LocalLan"))
            self.assertEqual(names["direct.list"], ("Direct", "Acceleratedirectsites", "Publicdirectcdn"))
            downloads = {
                synlence_url(name): f"DOMAIN,{name.lower()}.example\nDOMAIN-SUFFIX,example"
                for feeds in names.values() for name in feeds
            }
            with patch("generate_service_surge_rules.REPO_ROOT", root), \
                 patch("generate_service_surge_rules.build", return_value=["DOMAIN-KEYWORD,example"]), \
                 patch("generate_service_surge_rules.fetch_text", side_effect=downloads.__getitem__), \
                 patch("builtins.print"):
                main()
            for filename, feeds in names.items():
                expected = {"DOMAIN-KEYWORD,example", "DOMAIN-SUFFIX,example"}
                expected.update(f"DOMAIN,{name.lower()}.example" for name in feeds)
                self.assertCountEqual(parse_source((root / filename).read_text()), expected)

    def test_local_bases(self):
        for name in LOCAL:
            rules = read(name)
            self.assertEqual(len(rules), len(set(rules)), name)
            self.assertTrue(set(read("sources/local/" + name)) <= set(rules), name)

if __name__ == "__main__":
    unittest.main()
