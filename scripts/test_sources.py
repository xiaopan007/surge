import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_routes as checks
import generate_ai_surge_rules as ai
import generate_global_surge_rules as global_rules
from generate_service_surge_rules import V2flyData
from source_checks import validate


class SourceTests(unittest.TestCase):
    def test_copilot_is_local_and_deduplicated(self):
        hosts = ["DOMAIN,copilot.cloud.microsoft", "DOMAIN,copilot.microsoft.com",
                 "DOMAIN,m365.cloud.microsoft"]
        with TemporaryDirectory() as folder:
            path = Path(folder) / "AI.list"
            for upstream in ["DOMAIN,example.org", "\n".join(hosts)]:
                with patch.object(ai, "AI_OUTPUT", path), patch.object(
                    ai, "fetch_text", side_effect=["IP-CIDR,192.0.2.0/24", upstream]
                ):
                    ai.main()
                for host in hosts:
                    self.assertEqual(path.read_text().splitlines().count(host), 1)

    def test_reject_invalid_sources(self):
        for content in ["", "# empty", "<html>502</html>", "Bad Gateway",
                        "DOMAIN,", "# TOTAL: 2\nDOMAIN,example.com", "IP-CIDR,invalid"]:
            with self.subTest(content=content), self.assertRaises(ValueError):
                validate(content, "test")
        with self.assertRaises(ValueError):
            validate("DOMAIN,example.org", "test", require_ip=True)
        with self.assertRaises(ValueError):
            validate("Bad Gateway", "proxy", domain_set=True)
        for bad in ["", "404: Not Found", "<html>503</html>"]:
            with patch("generate_service_surge_rules.fetch_text", return_value=bad), self.assertRaises(ValueError):
                V2flyData().rules("apple", set())

    def test_retry_recovers_from_timeout(self):
        with patch.object(global_rules.urllib.request, "urlopen") as open_url, patch.object(
            global_rules.time, "sleep"
        ) as sleep:
            response = open_url.return_value
            response.__enter__.return_value.read.return_value = b"DOMAIN,example.org"
            open_url.side_effect = [TimeoutError(), response]
            self.assertEqual(ai.fetch_text(ai.MERRY_AI_URL), "DOMAIN,example.org")
            sleep.assert_called_once_with(1)

    def test_bad_required_source_preserves_last_output(self):
        with TemporaryDirectory() as folder:
            out = Path(folder) / "AI.list"
            out.write_text("previous")
            with patch.object(ai, "AI_OUTPUT", out), patch.object(
                ai, "fetch_text", side_effect=["IP-ASN,123", "Bad Gateway"]
            ), self.assertRaises(ValueError):
                ai.main()
            self.assertEqual(out.read_text(), "previous")

    def test_external_is_optional_and_local_is_required(self):
        url = "https://example.org/Global.list"
        with TemporaryDirectory() as folder:
            config = Path(folder) / "profile.conf"
            config.write_text(
                f"[Rule]\nRULE-SET,{url},Other\n"
                f"RULE-SET,{checks.OWN_RULESET_PREFIX}AI.list,AI\n"
                f"RULE-SET,{checks.OWN_RULESET_PREFIX}Global.list,Global\n"
            )
            with patch.object(global_rules, "CONFIG", config):
                self.assertEqual(global_rules.earlier_ruleset_urls(),
                                 [url, checks.OWN_RULESET_PREFIX + "AI.list"])
            with patch.object(checks, "warn") as warn:
                with self.assertRaises(FileNotFoundError):
                    list(checks.load_sets(config))
                warn.assert_called_once()
                for name in ("AI", "Global"):
                    (config.parent / (name + ".list")).write_text("DOMAIN,example.com")
                self.assertEqual([s[1] for s in checks.load_sets(config)], ["AI", "Global"])
            with patch.object(global_rules, "warn") as warn, patch.object(
                global_rules, "fetch_text", side_effect=[TimeoutError(), "Bad Gateway", "DOMAIN,ok.org"]
            ):
                self.assertIsNone(global_rules.read_ruleset(url))
                self.assertIsNone(global_rules.read_ruleset(url))
                self.assertEqual(global_rules.read_ruleset(url), "DOMAIN,ok.org")
                self.assertEqual(warn.call_count, 2)
