"""
tests/test_url_analyzer.py
==========================
Automated test suite for Module 3: URL Threat Analysis Engine.

RULES & INVARIANTS:
1. Zero Network Access: Every test verifies local heuristic analysis without
   outbound socket, DNS, or HTTP calls.
2. Safe Handling: URLs are analyzed as untrusted strings, never visited or crawled.
3. Original Evidence Preservation: Original URLs are strictly preserved intact.
4. Bounded Scoring: Heuristic risk scores remain strictly within [0, 100].
5. Non-Destructive Integration: Seamlessly consumes Module 1 output schemas.
"""

import os
import sys
import unittest
from unittest.mock import patch, MagicMock

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from url_analyzer import (
    analyze_urls,
    defang_url,
    SHORTENER_DOMAINS,
    TARGETED_BRANDS,
    PHISHING_KEYWORDS,
    SUSPICIOUS_PAYLOAD_EXTENSIONS,
    HIGH_RISK_TLDS,
    DANGEROUS_SCHEMES,
)
from email_parser import parse_email_file


class TestURLSyntaxAndParsing(unittest.TestCase):
    """Test standard URL syntax parsing, component extraction, and error handling."""

    def test_normal_https_url(self):
        report = analyze_urls("https://www.example.com/path/index.html?param=value#section")
        self.assertEqual(report["total_urls_analyzed"], 1)
        res = report["results"][0]
        self.assertEqual(res["scheme"], "https")
        self.assertEqual(res["hostname"], "www.example.com")
        self.assertEqual(res["path"], "/path/index.html")
        self.assertEqual(res["query"], "param=value")
        self.assertEqual(res["fragment"], "section")
        self.assertEqual(res["heuristic_risk_score"], 0)
        self.assertEqual(res["risk_level"], "none")
        self.assertEqual(res["analysis_status"], "analyzed")

    def test_normal_http_url_has_low_risk(self):
        # HTTP is flagged as insecure transport, but HTTP alone is not proof of malice
        report = analyze_urls("http://www.example.org/")
        res = report["results"][0]
        self.assertEqual(res["scheme"], "http")
        self.assertEqual(res["heuristic_risk_score"], 5)
        self.assertEqual(res["risk_level"], "low")
        self.assertTrue(any(i["id"] == "INSECURE_HTTP_SCHEME" for i in res["indicators"]))

    def test_missing_scheme(self):
        report = analyze_urls("www.example.com/login")
        res = report["results"][0]
        self.assertIn("MISSING_URL_SCHEME", [i["id"] for i in res["indicators"]])
        self.assertTrue(len(res["warnings"]) > 0)

    def test_malformed_url_syntax(self):
        # An invalid port like :abc generates an indicator without crashing
        report = analyze_urls("http://example.com:invalidport/test")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "INVALID_PORT_SPECIFICATION" for i in res["indicators"]))
        self.assertIsNone(res["port"])


class TestIPAddressAnalysis(unittest.TestCase):
    """Test IPv4, IPv6, localhost, and private/reserved IP literal detection."""

    def test_ipv4_global_literal(self):
        report = analyze_urls("http://93.184.216.34/index.html")
        res = report["results"][0]
        self.assertTrue(res["is_ip_literal"])
        self.assertIsNotNone(res["ip_literal"])
        self.assertEqual(res["ip_literal"]["version"], 4)
        self.assertTrue(res["ip_literal"]["is_global"])
        self.assertTrue(any(i["id"] == "IP_HOST_GLOBAL" for i in res["indicators"]))
        self.assertGreaterEqual(res["heuristic_risk_score"], 35)

    def test_ipv4_private_literal(self):
        report = analyze_urls("http://192.168.1.50/admin")
        res = report["results"][0]
        self.assertTrue(res["is_ip_literal"])
        self.assertTrue(res["ip_literal"]["is_private"])
        self.assertTrue(any(i["id"] == "IP_HOST_LOCAL_PRIVATE" for i in res["indicators"]))

    def test_ipv4_loopback_literal(self):
        report = analyze_urls("http://127.0.0.1:8000/api")
        res = report["results"][0]
        self.assertTrue(res["is_ip_literal"])
        self.assertTrue(res["ip_literal"]["is_loopback"])
        self.assertTrue(any(i["id"] == "IP_HOST_LOCAL_PRIVATE" for i in res["indicators"]))

    def test_ipv6_bracketed_literal(self):
        report = analyze_urls("http://[2001:db8::1]:8080/path")
        res = report["results"][0]
        self.assertTrue(res["is_ip_literal"])
        self.assertEqual(res["ip_literal"]["version"], 6)
        self.assertEqual(res["port"], 8080)

    def test_ipv6_loopback_literal(self):
        report = analyze_urls("http://[::1]/test")
        res = report["results"][0]
        self.assertTrue(res["is_ip_literal"])
        self.assertTrue(res["ip_literal"]["is_loopback"])

    def test_obfuscated_integer_ip(self):
        # 2130706433 is 127.0.0.1 as a 32-bit integer
        report = analyze_urls("http://2130706433/payload")
        res = report["results"][0]
        self.assertTrue(res["is_ip_literal"])
        self.assertEqual(res["ip_literal"]["ip"], "127.0.0.1")
        self.assertTrue(any(i["id"] == "OBFUSCATED_INTEGER_IP" for i in res["indicators"]))

    def test_standard_domain_is_not_ip(self):
        report = analyze_urls("https://example.com/test")
        res = report["results"][0]
        self.assertFalse(res["is_ip_literal"])
        self.assertIsNone(res["ip_literal"])


class TestCredentialsAndAuthority(unittest.TestCase):
    """Test embedded username/password detection and credential sanitization."""

    def test_embedded_credentials_detected(self):
        report = analyze_urls("https://admin:supersecret@attacker-controlled.com/dashboard")
        res = report["results"][0]
        self.assertTrue(res["has_credentials"])
        self.assertTrue(any(i["id"] == "EMBEDDED_CREDENTIALS" for i in res["indicators"]))
        # Password must be redacted in normalized representation
        self.assertNotIn("supersecret", res["normalized_url"])
        self.assertIn("***", res["normalized_url"])

    def test_embedded_username_only(self):
        report = analyze_urls("https://paypal.com@evil-destination.com/")
        res = report["results"][0]
        self.assertTrue(res["has_credentials"])
        self.assertEqual(res["hostname"], "evil-destination.com")
        self.assertTrue(any(i["id"] == "EMBEDDED_CREDENTIALS" for i in res["indicators"]))


class TestPunycodeAndHomograph(unittest.TestCase):
    """Test Punycode and internationalized domain homograph detection."""

    def test_punycode_domain_detected(self):
        # xn--e1afmkfd.xn--p1ai is an example IDN domain
        report = analyze_urls("http://xn--e1afmkfd.xn--p1ai/test")
        res = report["results"][0]
        self.assertTrue(res["is_punycode"])
        self.assertTrue(any(i["id"] == "PUNYCODE_IDN_DOMAIN" for i in res["indicators"]))

    def test_homograph_cyrillic_detected(self):
        # xn--pple-43d.com is Cyrillic 'a' + 'pple.com' (homograph of apple.com)
        report = analyze_urls("https://xn--pple-43d.com/login")
        res = report["results"][0]
        self.assertTrue(res["is_punycode"])
        self.assertTrue(any("HOMOGRAPH" in i["id"] or "PUNYCODE" in i["id"] for i in res["indicators"]))

    def test_standard_ascii_is_not_homograph(self):
        report = analyze_urls("https://www.apple.com/iphone")
        res = report["results"][0]
        self.assertFalse(res["is_punycode"])
        self.assertFalse(any(i["id"] == "HOMOGRAPH_ATTACK_SUSPECTED" for i in res["indicators"]))


class TestDomainAndSubdomainHeuristics(unittest.TestCase):
    """Test brand spoofing, excessive depth, and high-risk TLD heuristics."""

    def test_brand_spoofing_in_subdomain(self):
        report = analyze_urls("http://paypal-account-verify.totally-not-evil.com/login")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "BRAND_SPOOFING_IN_SUBDOMAIN" for i in res["indicators"]))
        self.assertGreaterEqual(res["heuristic_risk_score"], 35)

    def test_brand_name_mismatch_in_registered_domain(self):
        report = analyze_urls("https://verify-microsoft-security.com/auth")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "BRAND_NAME_MISMATCH" for i in res["indicators"]))

    def test_typosquatting_leetspeak_detected(self):
        report = analyze_urls("https://secure.paypa1-restore.totally-not-evil.com/restore")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "BRAND_SPOOFING_IN_SUBDOMAIN" for i in res["indicators"]))

    def test_excessive_subdomain_depth(self):
        report = analyze_urls("https://a.b.c.d.example.com/page")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "EXCESSIVE_SUBDOMAIN_DEPTH" for i in res["indicators"]))

    def test_pseudo_tld_in_subdomain(self):
        report = analyze_urls("https://secure.login.com.free-host.org/verify")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "PSEUDO_TLD_IN_SUBDOMAIN" for i in res["indicators"]))

    def test_high_risk_tld_detected(self):
        report = analyze_urls("https://cheap-invoices.xyz/document")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "HIGH_RISK_TLD" for i in res["indicators"]))

    def test_legitimate_brand_domain_not_flagged_for_spoofing(self):
        # paypal.com is the genuine brand owner, so it should not flag brand spoofing
        report = analyze_urls("https://www.paypal.com/signin")
        res = report["results"][0]
        self.assertFalse(any("BRAND" in i["id"] for i in res["indicators"]))


class TestPathAndPayloadHeuristics(unittest.TestCase):
    """Test payload file extensions, traversal sequences, and character obfuscation."""

    def test_suspicious_payload_download_exe(self):
        report = analyze_urls("https://updates.example.com/files/setup.exe")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "SUSPICIOUS_PAYLOAD_DOWNLOAD" for i in res["indicators"]))
        self.assertGreaterEqual(res["heuristic_risk_score"], 40)

    def test_suspicious_payload_download_scr_and_bat(self):
        report1 = analyze_urls("http://download.site.com/invoice.scr")
        self.assertTrue(any(i["id"] == "SUSPICIOUS_PAYLOAD_DOWNLOAD" for i in report1["results"][0]["indicators"]))

        report2 = analyze_urls("http://download.site.com/run.bat")
        self.assertTrue(any(i["id"] == "SUSPICIOUS_PAYLOAD_DOWNLOAD" for i in report2["results"][0]["indicators"]))

    def test_path_traversal_sequence(self):
        report = analyze_urls("https://example.com/../../etc/passwd")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "PATH_TRAVERSAL_DETECTED" for i in res["indicators"]))

    def test_phishing_keywords_in_path_and_host(self):
        report = analyze_urls("https://secure-portal.com/login/verify/account/update")
        res = report["results"][0]
        self.assertTrue(any("PHISHING_KEYWORD" in i["id"] for i in res["indicators"]))

    def test_null_byte_obfuscation(self):
        report = analyze_urls("https://example.com/image.jpg%00.exe")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "NULL_BYTE_INJECTION" for i in res["indicators"]))

    def test_double_percent_encoding(self):
        report = analyze_urls("https://example.com/%252f%252e%252e/test")
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "DOUBLE_PERCENT_ENCODING" for i in res["indicators"]))

    def test_excessive_url_length(self):
        long_url = "https://example.com/" + "a" * 260
        report = analyze_urls(long_url)
        res = report["results"][0]
        self.assertTrue(any(i["id"] == "EXCESSIVE_URL_LENGTH" for i in res["indicators"]))


class TestShortenerAndSchemes(unittest.TestCase):
    """Test known shorteners and dangerous executable schemes."""

    def test_known_url_shortener_detected(self):
        report = analyze_urls("https://bit.ly/3phish")
        res = report["results"][0]
        self.assertTrue(res["is_shortener"])
        self.assertTrue(any(i["id"] == "URL_SHORTENER_DETECTED" for i in res["indicators"]))

    def test_tinyurl_shortener_detected(self):
        report = analyze_urls("https://tinyurl.com/invoice-doc")
        res = report["results"][0]
        self.assertTrue(res["is_shortener"])

    def test_dangerous_scheme_javascript(self):
        report = analyze_urls("javascript:alert(document.cookie)")
        res = report["results"][0]
        self.assertEqual(res["analysis_status"], "unsupported_scheme")
        self.assertTrue(any(i["id"] == "DANGEROUS_URI_SCHEME" for i in res["indicators"]))
        self.assertGreaterEqual(res["heuristic_risk_score"], 50)

    def test_dangerous_scheme_data(self):
        report = analyze_urls("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")
        res = report["results"][0]
        self.assertEqual(res["analysis_status"], "unsupported_scheme")
        self.assertTrue(any(i["id"] == "DANGEROUS_URI_SCHEME" for i in res["indicators"]))

    def test_dangerous_scheme_file(self):
        report = analyze_urls("file:///C:/Windows/System32/calc.exe")
        res = report["results"][0]
        self.assertEqual(res["analysis_status"], "unsupported_scheme")
        self.assertTrue(any(i["id"] == "DANGEROUS_URI_SCHEME" for i in res["indicators"]))


class TestDefangingAndPreservation(unittest.TestCase):
    """Test URL defanging transformations and original evidence immutability."""

    def test_defang_http_and_https(self):
        self.assertTrue(defang_url("http://example.com").startswith("hxxp://"))
        self.assertTrue(defang_url("https://example.com").startswith("hxxps://"))

    def test_defang_netloc_dots_and_at(self):
        defanged = defang_url("https://user:pass@sub.evil.com/path")
        self.assertIn("[.]", defanged)
        self.assertIn("[@]", defanged)
        self.assertNotIn("https://", defanged)

    def test_defang_ip_literal(self):
        defanged = defang_url("http://192.168.1.1:8080/path")
        self.assertEqual(defanged, "hxxp://192[.]168[.]1[.]1:8080/path")

    def test_original_url_preserved_strictly(self):
        original = "http://user:pass@192.168.1.1:8080/login?token=abc#section"
        report = analyze_urls(original)
        res = report["results"][0]
        self.assertEqual(res["original_url"], original)


class TestScoringAndBatchAggregation(unittest.TestCase):
    """Test bounded risk scores, deterministic levels, and batch statistics."""

    def test_scoring_bounds_zero_to_hundred(self):
        # A URL triggering many high-severity indicators must not exceed 100
        extreme_url = "http://user:pass@203.0.113.199:8080/login/verify/update/download.exe?token=1%00#test"
        report = analyze_urls(extreme_url)
        res = report["results"][0]
        self.assertGreaterEqual(res["heuristic_risk_score"], 0)
        self.assertLessEqual(res["heuristic_risk_score"], 100)
        self.assertEqual(res["risk_level"], "critical")

    def test_risk_level_thresholds(self):
        clean_report = analyze_urls("https://www.example.com")
        self.assertEqual(clean_report["results"][0]["risk_level"], "none")

        http_report = analyze_urls("http://www.example.com")
        self.assertEqual(http_report["results"][0]["risk_level"], "low")

    def test_threat_intel_status_is_not_checked(self):
        report = analyze_urls("https://example.com")
        self.assertEqual(report["threat_intel_status"], "not_checked")
        res = report["results"][0]
        self.assertEqual(res["threat_intel"]["verdict"], "not_checked")
        self.assertFalse(res["threat_intel"]["reputation_checked"])

    def test_empty_input_handled_gracefully(self):
        report = analyze_urls([])
        self.assertEqual(report["total_urls_analyzed"], 0)
        self.assertEqual(report["max_risk_score"], 0)
        self.assertEqual(report["overall_url_risk_level"], "none")

    def test_none_input_handled_gracefully(self):
        report = analyze_urls(None)
        self.assertEqual(report["total_urls_analyzed"], 0)
        self.assertTrue(len(report["warnings"]) > 0)

    def test_unexpected_types_handled_gracefully(self):
        report = analyze_urls([12345, None, ""])
        self.assertEqual(report["total_urls_analyzed"], 3)
        self.assertIn(report["results"][0]["analysis_status"], ("error", "malformed"))

    def test_batch_summary_statistics(self):
        urls = [
            "https://www.python.org",
            "http://192.168.1.1/admin",
            "https://bit.ly/invoice"
        ]
        report = analyze_urls(urls)
        self.assertEqual(report["total_urls_analyzed"], 3)
        self.assertEqual(len(report["unique_domains"]), 3)
        self.assertIn("Analyzed 3 URL(s)", report["summary"])
        self.assertGreater(report["max_risk_score"], 0)


class TestIntegrationWithModule1(unittest.TestCase):
    """Test seamless integration with Module 1 parse_email_file output schemas."""

    def test_consume_module1_full_dict_output(self):
        sample_path = os.path.join(os.path.dirname(__file__), "..", "samples", "phishing_sample.eml")
        parsed = parse_email_file(sample_path)
        # Pass the full parsed email dict directly into analyze_urls
        report = analyze_urls(parsed)
        self.assertEqual(report["total_urls_analyzed"], 4)
        self.assertGreater(report["max_risk_score"], 0)
        self.assertIn(report["overall_url_risk_level"], ("medium", "high", "critical"))
        self.assertTrue(report["high_risk_url_count"] >= 0)

    def test_consume_module1_urls_list_directly(self):
        sample_path = os.path.join(os.path.dirname(__file__), "..", "samples", "multipart.eml")
        parsed = parse_email_file(sample_path)
        # Pass the parsed['urls'] list of dicts directly
        report = analyze_urls(parsed["urls"])
        self.assertEqual(report["total_urls_analyzed"], 5)
        # Verify source metadata was preserved
        for res in report["results"]:
            self.assertIn("source_metadata", res)
            self.assertIn("found_in", res["source_metadata"])


class TestNetworkSafetyGuarantees(unittest.TestCase):
    """Verify that URL analysis makes zero socket, HTTP, or DNS calls."""

    @patch("socket.socket")
    @patch("urllib.request.urlopen")
    def test_zero_network_calls_during_analysis(self, mock_urlopen, mock_socket):
        urls = [
            "https://www.google.com",
            "http://paypal-account-verify.totally-not-evil.com/login",
            "https://bit.ly/test",
            "http://192.168.1.1/payload.exe",
            "javascript:alert(1)"
        ]
        report = analyze_urls(urls)
        # Neither socket nor urllib.request.urlopen should have ever been touched
        self.assertFalse(mock_socket.called)
        self.assertFalse(mock_urlopen.called)
        self.assertEqual(report["total_urls_analyzed"], 5)

    def test_url_ip_host_classification_matches_shared_rfc_semantics(self):
        """URL analyzer uses shared RFC IP classification so documentation/reserved/special blocks are not labeled private."""
        cases = [
            ("http://198.51.100.24/login", "documentation", False, True, False, "IP_HOST_DOCUMENTATION"),
            ("http://203.0.113.44/login", "documentation", False, True, False, "IP_HOST_DOCUMENTATION"),
            ("http://192.0.2.10/login", "documentation", False, True, False, "IP_HOST_DOCUMENTATION"),
            ("http://10.0.0.1/admin", "private", True, False, False, "IP_HOST_LOCAL_PRIVATE"),
            ("http://127.0.0.1/status", "loopback", False, False, False, "IP_HOST_LOCAL_PRIVATE"),
            ("http://169.254.1.1/meta", "link_local", False, False, False, "IP_HOST_LOCAL_PRIVATE"),
            ("http://93.184.216.34/portal", "public", False, False, True, "IP_HOST_GLOBAL"),
            ("http://100.64.0.1/gateway", "reserved", False, False, False, "IP_HOST_RESERVED"),
            ("http://224.0.0.1/stream", "multicast", False, False, False, "IP_HOST_MULTICAST"),
            ("http://[2001:db8::1]/login", "documentation", False, True, False, "IP_HOST_DOCUMENTATION"),
            ("http://[fd00::1]/login", "private", True, False, False, "IP_HOST_LOCAL_PRIVATE"),
            ("http://[::1]/login", "loopback", False, False, False, "IP_HOST_LOCAL_PRIVATE"),
            ("http://[fe80::1]/login", "link_local", False, False, False, "IP_HOST_LOCAL_PRIVATE"),
            ("http://[2001:4860:4860::8888]/login", "public", False, False, True, "IP_HOST_GLOBAL"),
            ("http://[::ffff:198.51.100.24]/login", "documentation", False, True, False, "IP_HOST_DOCUMENTATION"),
        ]
        for target_url, expected_scope, exp_priv, exp_doc, exp_geo, exp_ind_id in cases:
            with self.subTest(url=target_url):
                rep = analyze_urls(target_url)
                res = rep["results"][0]
                ip_lit = res["ip_literal"]
                self.assertTrue(res["is_ip_literal"])
                self.assertEqual(ip_lit["ip_type_label"], expected_scope)
                self.assertEqual(ip_lit["is_private"], exp_priv)
                self.assertEqual(ip_lit["is_documentation"], exp_doc)
                self.assertEqual(ip_lit["is_eligible_for_geolocation"], exp_geo)
                ind_ids = [ind["id"] for ind in res["indicators"]]
                self.assertIn(exp_ind_id, ind_ids)
                if expected_scope == "documentation":
                    self.assertNotIn("IP_HOST_LOCAL_PRIVATE", ind_ids)
                if expected_scope == "multicast":
                    self.assertNotIn("IP_HOST_GLOBAL", ind_ids)


class TestDomainRelationshipAndThirdPartyResources(unittest.TestCase):
    """Regression suite for PSL institutional suffixes, third-party CDN hosts, and token brand checks."""

    def test_institutional_bank_in_domain_not_flagged_as_subdomain_spoofing(self):
        for target in (
            "https://www.assets.icici.bank.in/statements/monthly.pdf",
            "http://www.assets.icici.bank.in",
            "https://www.assets.kotak.bank.in/portal/info",
        ):
            with self.subTest(url=target):
                rep = analyze_urls(target, context={"sender_domain": "icici.bank.in"})
                res = rep["results"][0]
                ind_ids = [i["id"] for i in res["indicators"]]
                self.assertNotIn("BRAND_SPOOFING_IN_SUBDOMAIN", ind_ids)
                self.assertNotIn("BRAND_NAME_MISMATCH", ind_ids)
                self.assertIn(res["domain_info"]["domain_relationship"], ("known_brand_domain", "institutional_registry_domain"))
                self.assertEqual(res["domain_info"]["suffix"], "bank.in")

    def test_google_fonts_and_gstatic_passive_infrastructure_not_flagged_as_spoof(self):
        for target in (
            "https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap",
            "https://fonts.gstatic.com/s/roboto/v30/KFOmCnqEu92Fr1Mu4mxK.woff2",
        ):
            with self.subTest(url=target):
                rep = analyze_urls(target)
                res = rep["results"][0]
                self.assertEqual(res["heuristic_risk_score"], 0)
                self.assertEqual(res["resource_context"], "passive_resource")
                self.assertEqual(res["domain_info"]["domain_relationship"], "legitimate_third_party_infrastructure")
                self.assertEqual(res["indicators"], [])

    def test_infrastructure_host_with_payload_or_credentials_still_flagged(self):
        rep = analyze_urls([
            "http://fonts.googleapis.com/evil/dropper.exe",
            "https://user:pass@fonts.googleapis.com/login",
        ])
        ind0 = [i["id"] for i in rep["results"][0]["indicators"]]
        ind1 = [i["id"] for i in rep["results"][1]["indicators"]]
        self.assertIn("SUSPICIOUS_PAYLOAD_DOWNLOAD", ind0)
        self.assertIn("EMBEDDED_CREDENTIALS", ind1)

    def test_dictionary_words_and_token_boundaries_prevent_false_brand_matches(self):
        rep = analyze_urls("https://purchase-portal.example/order/123")
        res = rep["results"][0]
        self.assertFalse(any("BRAND" in i["id"] for i in res["indicators"]))
        self.assertEqual(res["heuristic_risk_score"], 0)

    def test_genuine_icici_and_bank_impersonation_still_detected(self):
        rep = analyze_urls([
            "https://icici-kyc-verify.evil.example/login",
            "https://verify-icici-account.example/otp",
        ])
        self.assertTrue(any(i["id"] == "BRAND_SPOOFING_IN_SUBDOMAIN" for i in rep["results"][0]["indicators"]))
        self.assertTrue(any(i["id"] == "BRAND_NAME_MISMATCH" for i in rep["results"][1]["indicators"]))
        self.assertEqual(rep["results"][0]["domain_info"]["domain_relationship"], "suspicious_brand_impersonation")

    def test_uncorroborated_brand_token_stays_medium_not_automatic_high(self):
        rep = analyze_urls("https://paypal.unrelated-partner.example/about")
        res = rep["results"][0]
        brand_ind = next(i for i in res["indicators"] if i["id"] == "BRAND_SPOOFING_IN_SUBDOMAIN")
        self.assertEqual(brand_ind["severity"], "medium")
        self.assertLess(res["heuristic_risk_score"], 30)

    def test_open_commercial_suffix_spoofs_flagged_and_commercial_domains_not_institutional(self):
        """Defect A: unrestricted co.in/com.au/net.in/org.in suffixes must not bypass brand mismatch checks."""
        for spoof_url, expected_dom, expected_suf in (
            ("https://paypal.co.in/login", "paypal", "co.in"),
            ("https://chase.com.au/verify", "chase", "com.au"),
            ("https://apple.net.in/signin", "apple", "net.in"),
            ("https://microsoft.org.in/account", "microsoft", "org.in"),
        ):
            with self.subTest(url=spoof_url):
                rep = analyze_urls(spoof_url)
                res = rep["results"][0]
                ind_ids = [i["id"] for i in res["indicators"]]
                self.assertIn("BRAND_NAME_MISMATCH", ind_ids)
                self.assertEqual(res["domain_info"]["domain"], expected_dom)
                self.assertEqual(res["domain_info"]["suffix"], expected_suf)
                self.assertNotEqual(res["domain_info"]["domain_relationship"], "institutional_registry_domain")
                self.assertEqual(res["domain_info"]["domain_relationship"], "suspicious_brand_impersonation")
                self.assertGreaterEqual(res["heuristic_risk_score"], 30)

        # Unrelated ordinary commercial domain is neutral_external_domain, never institutional_registry_domain
        rep_comm = analyze_urls("https://vendor-shop.co.in/catalog/item")
        self.assertEqual(rep_comm["results"][0]["domain_info"]["domain_relationship"], "neutral_external_domain")
        self.assertEqual(rep_comm["results"][0]["heuristic_risk_score"], 0)

    def test_multi_tenant_cloud_navigation_vs_passive_resource_contexts(self):
        """Defect B: passive CDN fonts stay benign, while tenant navigation links carrying brand lures are caught."""
        # A & B: Google Fonts stylesheets & woff2 fonts remain passive and benign
        fonts_rep = analyze_urls([
            "https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap",
            "https://fonts.gstatic.com/s/inter/v1/inter.woff2",
        ])
        for item in fonts_rep["results"]:
            self.assertEqual(item["resource_context"], "passive_resource")
            self.assertEqual(item["domain_info"]["domain_relationship"], "legitimate_third_party_infrastructure")
            self.assertEqual(item["indicators"], [])
            self.assertEqual(item["heuristic_risk_score"], 0)

        # C & D: Multi-tenant cloud navigation links with brand lures must trigger brand impersonation
        cloud_phish = analyze_urls([
            "https://paypal-login.d1234.cloudfront.net/signin",
            "https://paypal-login.storage.googleapis.com/verify",
            "https://amazon-verify.d5678.cloudfront.net/login",
            "https://microsoft-signin.blob.core.windows.net/auth",
        ])
        for item in cloud_phish["results"]:
            ind_ids = [i["id"] for i in item["indicators"]]
            self.assertEqual(item["resource_context"], "navigation_link")
            self.assertEqual(item["domain_info"]["domain_relationship"], "suspicious_brand_impersonation")
            self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", ind_ids)
            self.assertGreaterEqual(item["heuristic_risk_score"], 35)

        # E: Neutral CDN passive asset & neutral non-spoof cloud link do not become universally high risk
        benign_cdn = analyze_urls([
            "https://d1234.cloudfront.net/assets/header.png",
            "https://d1234.cloudfront.net/portal/release-notes",
        ])
        self.assertEqual(benign_cdn["results"][0]["resource_context"], "passive_resource")
        self.assertEqual(benign_cdn["results"][0]["heuristic_risk_score"], 0)
        self.assertEqual(benign_cdn["results"][1]["resource_context"], "navigation_link")
        self.assertEqual(benign_cdn["results"][1]["domain_info"]["domain_relationship"], "multi_tenant_cloud_hosting")
        self.assertEqual(benign_cdn["results"][1]["heuristic_risk_score"], 0)

        # F & G: Payloads & credentials on infra hosts detected; passive vs navigation produce distinct outcomes
        abuse_rep = analyze_urls([
            "https://cdn.jsdelivr.net/npm/pkg/style.css",
            "http://fonts.googleapis.com/evil/payload.exe",
            "https://user:pass@d1234.cloudfront.net/login",
        ])
        self.assertEqual(abuse_rep["results"][0]["heuristic_risk_score"], 0)
        self.assertIn("SUSPICIOUS_PAYLOAD_DOWNLOAD", [i["id"] for i in abuse_rep["results"][1]["indicators"]])
        self.assertIn("EMBEDDED_CREDENTIALS", [i["id"] for i in abuse_rep["results"][2]["indicators"]])

    def test_cloud_cdn_static_extensions_do_not_bypass_suspicious_hostname_checks(self):
        """Stage 3: .css/.png/.js paths on cloud/CDN hosts must not neutralize brand spoofing or credentials."""
        # Suspicious brand-impersonating hostnames with .css / .png / .js must be caught
        for bad_url, expected_ind in (
            ("https://paypal-login.d1234.cloudfront.net/theme.css", "BRAND_SPOOFING_IN_SUBDOMAIN"),
            ("https://paypal.d1234.cloudfront.net/logo.png", "BRAND_SPOOFING_IN_SUBDOMAIN"),
            ("https://paypal-login.storage.googleapis.com/assets/app.js", "SUSPICIOUS_PAYLOAD_DOWNLOAD"),
            ("https://user:pass@d1234.cloudfront.net/assets/header.css", "EMBEDDED_CREDENTIALS"),
        ):
            with self.subTest(url=bad_url):
                rep = analyze_urls(bad_url)
                res = rep["results"][0]
                ind_ids = [i["id"] for i in res["indicators"]]
                self.assertIn(expected_ind, ind_ids)
                self.assertNotEqual(res["resource_context"], "passive_resource")
                self.assertGreater(res["heuristic_risk_score"], 0)
                if "paypal" in bad_url:
                    self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", ind_ids)
                    self.assertEqual(res["domain_info"]["domain_relationship"], "suspicious_brand_impersonation")

        # Benign CloudFront static .css & Google Fonts CSS/WOFF2 remain passive and 0 score
        for clean_url in (
            "https://d1234.cloudfront.net/assets/header.css",
            "https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap",
            "https://fonts.gstatic.com/s/inter/v1/inter.woff2",
        ):
            with self.subTest(clean_url=clean_url):
                rep = analyze_urls(clean_url)
                res = rep["results"][0]
                self.assertEqual(res["resource_context"], "passive_resource")
                self.assertEqual(res["domain_info"]["domain_relationship"], "legitimate_third_party_infrastructure")
                self.assertEqual(res["indicators"], [])
                self.assertEqual(res["heuristic_risk_score"], 0)

    def test_icici_direct_first_party_domains_and_onelink_redirect_context(self):
        """Stage 4: ICICI Direct org/subdomains, image assets, and clean aligned OneLink vs suspicious redirectors."""
        # Legitimate ICICI Direct domains, subdomains & passive image asset (sender = icicidirect.com)
        clean_rep = analyze_urls(
            [
                "https://www.icicidirect.com",
                "https://mailcontent.icicidirect.com/research/q3-outlook",
                "https://secure.icicidirect.com/Trading/Home",
                "https://www.icicidirect.com/assets/logo.png",
                "https://fonts.googleapis.com/css2?family=Inter:wght@400",
                "https://fonts.gstatic.com/s/inter/v1/inter.woff2",
            ],
            context={"sender_domain": "icicidirect.com"},
        )
        for res in clean_rep["results"]:
            self.assertEqual(res["heuristic_risk_score"], 0, msg=f"False positive on {res['original_url']}: {res}")
            self.assertEqual(res["indicators"], [])

        # Legitimate aligned OneLink app deep-link gets low informational redirector note, NOT brand spoofing
        aligned_ol = analyze_urls(
            "https://icicidirectsuper.onelink.me/1234abcd",
            context={"sender_domain": "icicidirect.com"},
        )["results"][0]
        self.assertEqual(aligned_ol["domain_info"]["domain_relationship"], "third_party_redirect_domain")
        self.assertEqual([i["id"] for i in aligned_ol["indicators"]], ["THIRD_PARTY_REDIRECT_DOMAIN"])
        self.assertEqual(aligned_ol["heuristic_risk_score"], 5)

        # Suspicious third-party redirects, ICICI lookalikes, cloud static lures & double encoding stay flagged
        bad_cases = (
            ("https://paypal-login.onelink.me/verify", {"sender_domain": "icicidirect.com"}, "BRAND_SPOOFING_IN_SUBDOMAIN"),
            ("https://icici-kyc.onelink.me/login", {"sender_domain": "icicidirect.com"}, "BRAND_SPOOFING_IN_SUBDOMAIN"),
            ("https://icici-direct-verify.evil.example/login", None, "BRAND_SPOOFING_IN_SUBDOMAIN"),
            ("https://icicidirect-security.example/otp", None, "BRAND_NAME_MISMATCH"),
            ("https://evil.example/portal/%252e%252e/login", None, "DOUBLE_PERCENT_ENCODING"),
        )
        for bad_u, ctx, expected_id in bad_cases:
            with self.subTest(url=bad_u):
                r = analyze_urls(bad_u, context=ctx)["results"][0]
                self.assertIn(expected_id, [i["id"] for i in r["indicators"]])
                self.assertGreater(r["heuristic_risk_score"], 10)

    def test_sender_aligned_onelink_with_campaign_query_vs_credential_lures(self):
        """Stage 5/5.1: Campaign query args on verified-sender OneLink skip brand spoof; credential lures stay flagged."""
        verified_auth = {
            "dkim": {"overall_result": "pass", "signatures": [{"domain": "mailcontent.icicidirect.com", "result": "pass"}]},
            "dmarc": {"result": "pass", "domain_checked": "mailcontent.icicidirect.com", "alignment": {"dkim": {"result": "pass", "dkim_d_domain": "mailcontent.icicidirect.com"}}},
        }
        for clean_url in (
            "https://icicidirect.onelink.me/1234?pid=email&c=stock_sip_alert",
            "https://icicidirectsuper.onelink.me/1234?pid=email&af_web_dp=https%3A%2F%2Fsecure.icicidirect.com%2Faccount",
        ):
            with self.subTest(clean_url=clean_url):
                res = analyze_urls(
                    clean_url,
                    context={"sender_domain": "mailcontent.icicidirect.com", "auth_result": verified_auth},
                )["results"][0]
                ind_ids = [i["id"] for i in res["indicators"]]
                self.assertNotIn("BRAND_SPOOFING_IN_SUBDOMAIN", ind_ids)
                self.assertIn("THIRD_PARTY_REDIRECT_DOMAIN", ind_ids)
                self.assertEqual(res["domain_info"]["domain_relationship"], "third_party_redirect_domain")
                self.assertEqual(res["domain_info"]["sender_authentication_status"], "authenticated_aligned")

        for spoof_url in (
            "https://icicidirect.onelink.me/verify-password",
            "https://icici-kyc.onelink.me/login",
            "https://paypal-login.onelink.me/verify",
        ):
            with self.subTest(spoof_url=spoof_url):
                res = analyze_urls(
                    spoof_url,
                    context={"sender_domain": "mailcontent.icicidirect.com", "auth_result": verified_auth},
                )["results"][0]
                ind_ids = [i["id"] for i in res["indicators"]]
                self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", ind_ids)
                self.assertGreaterEqual(res["heuristic_risk_score"], 35)

    def test_authenticated_sender_alignment_rules_prevent_forged_from_bypass(self):
        """Stage 5.1: Only aligned DKIM/DMARC PASS allows sender-aligned redirector handling; forged/missing auth never suppresses."""
        target = "https://icicidirect.onelink.me/1234?pid=email&c=stock_sip_alert"
        from_dom = "mailcontent.icicidirect.com"

        # 1-5: Unauthenticated, failed, not_checked, or unrelated-signer cases MUST NOT suppress BRAND_SPOOFING_IN_SUBDOMAIN
        untrusted_auth_cases = (
            ("header_only_no_auth", None),
            ("dkim_none", {"dkim": {"overall_result": "none", "signatures": []}, "dmarc": {"result": "not_checked"}}),
            ("dkim_fail", {"dkim": {"overall_result": "fail", "signatures": [{"domain": "mailcontent.icicidirect.com", "result": "fail"}]}, "dmarc": {"result": "indeterminate"}}),
            ("dmarc_fail_even_with_dkim", {"dkim": {"overall_result": "pass", "signatures": [{"domain": "mailcontent.icicidirect.com", "result": "pass"}]}, "dmarc": {"result": "fail"}}),
            ("dmarc_not_checked_dkim_not_checked", {"dkim": {"overall_result": "not_checked"}, "dmarc": {"result": "not_checked"}}),
            ("dkim_pass_unrelated_signer", {"dkim": {"overall_result": "pass", "signatures": [{"domain": "unrelated-esp.example", "result": "pass"}]}, "dmarc": {"result": "indeterminate", "alignment": {"dkim": {"result": "fail"}}}}),
        )
        for name, auth_payload in untrusted_auth_cases:
            with self.subTest(case=name):
                ctx: dict[str, Any] = {"sender_domain": from_dom}
                if auth_payload is not None:
                    ctx["auth_result"] = auth_payload
                res = analyze_urls(target, context=ctx)["results"][0]
                ind_ids = [i["id"] for i in res["indicators"]]
                self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", ind_ids)
                self.assertEqual(res["domain_info"]["sender_authentication_status"], "unauthenticated_claim")
                self.assertEqual(res["domain_info"]["domain_relationship"], "suspicious_brand_impersonation")
                self.assertGreaterEqual(res["heuristic_risk_score"], 27)

        # Even a spoofed bare boolean without auth_result must NEVER bypass
        spoofed_bool_res = analyze_urls(target, context={"sender_domain": from_dom, "sender_authenticated": True})["results"][0]
        self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", [i["id"] for i in spoofed_bool_res["indicators"]])

        # 6-7: Aligned DKIM PASS and aligned DMARC PASS establish legitimate sender alignment (including app.link/page.link)
        aligned_dkim_only = {"dkim": {"overall_result": "pass", "signatures": [{"domain": "icicidirect.com", "result": "pass"}]}, "dmarc": {"result": "not_checked"}}
        aligned_dmarc = {"dkim": {"overall_result": "none"}, "dmarc": {"result": "pass", "domain_checked": from_dom, "alignment": {"spf": {"result": "pass"}}}}
        clean_campaign_urls = (
            "https://icicidirect.onelink.me/1234?pid=email&c=stock_sip",
            "https://icicidirect.app.link/sip",
            "https://icicidirect.page.link/sip",
        )
        for auth_name, auth_payload in (("aligned_dkim_pass", aligned_dkim_only), ("aligned_dmarc_pass", aligned_dmarc)):
            for redirect_url in clean_campaign_urls:
                with self.subTest(auth=auth_name, url=redirect_url):
                    res = analyze_urls(redirect_url, context={"sender_domain": from_dom, "auth_result": auth_payload})["results"][0]
                    ind_ids = [i["id"] for i in res["indicators"]]
                    self.assertNotIn("BRAND_SPOOFING_IN_SUBDOMAIN", ind_ids)
                    self.assertEqual(ind_ids, ["THIRD_PARTY_REDIRECT_DOMAIN"])
                    self.assertEqual(res["domain_info"]["sender_authentication_status"], "authenticated_aligned")
                    self.assertEqual(res["heuristic_risk_score"], 5)
            alert_res = analyze_urls(target, context={"sender_domain": from_dom, "auth_result": auth_payload})["results"][0]
            self.assertNotIn("BRAND_SPOOFING_IN_SUBDOMAIN", [i["id"] for i in alert_res["indicators"]])
            self.assertEqual(alert_res["domain_info"]["sender_authentication_status"], "authenticated_aligned")
            self.assertLessEqual(alert_res["heuristic_risk_score"], 10)

        # 9: Credential/password lures stay flagged even when aligned DKIM+DMARC PASS
        for cred_url in (
            "https://icicidirect.onelink.me/verify-password",
            "https://icicidirect.app.link/login",
            "https://icici-kyc.page.link/otp",
        ):
            with self.subTest(cred_url=cred_url):
                res = analyze_urls(cred_url, context={"sender_domain": from_dom, "auth_result": aligned_dkim_only})["results"][0]
                self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", [i["id"] for i in res["indicators"]])
                self.assertGreaterEqual(res["heuristic_risk_score"], 40)

    def test_stage5_3_benign_nested_query_encoding_passive_long_cdn_and_first_party_login(self):
        """Stage 5.3: Benign nested query routes, long passive CDN assets, and clean first-party login paths avoid FPs."""
        clean_urls = (
            "https://secure.icicidirect.com/Customer/login?urlpara=trading%252fequity%252fsepexisting",
            "https://login.microsoftonline.com/Customer/login?ru=portal%252fsettings",
            "https://secure.icicidirect.com/Customer/login",
            "https://paypal.com/signin",
            "https://fonts.googleapis.com/css2?family=Montserrat:ital,wght@0,100..900;1,100..900&family=Mulish:ital,wght@0,200..1000;1,200..1000&display=swap",
        )
        for u in clean_urls:
            with self.subTest(clean_url=u):
                res = analyze_urls(u)["results"][0]
                self.assertEqual(res["indicators"], [], msg=f"Unexpected FP on {u}: {res['indicators']}")
                self.assertEqual(res["heuristic_risk_score"], 0)

    def test_stage5_3_malicious_double_encoding_redirects_long_urls_and_lures_still_caught(self):
        """Stage 5.3: Traversal, null bytes, XSS, external encoded redirects, long phishing URLs, and credential lures stay flagged."""
        malicious_cases = (
            ("https://evil.example/portal/%252e%252e/login", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://secure.icicidirect.com/Customer/%252e%252e/admin", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://secure.icicidirect.com/Customer/login?next=%252e%252e%252fetc%252fpasswd", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://secure.icicidirect.com/Customer/login?urlpara=https%253a%252f%252fevil.example%252fsteal", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://evil.example/?next=http%253a%252f%252fphish.example", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://secure.icicidirect.com/Customer/login?q=%253cscript%253ealert(1)", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://secure.icicidirect.com/Customer/login?next=%252fverify%252fotp", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://secure.icicidirect.com/Customer/login?p=%252e%2500.exe", None, "DOUBLE_PERCENT_ENCODING"),
            ("https://evil.example/portal/" + ("a" * 115), None, "LONG_URL"),
            ("https://fonts.googleapis.com/css2?family=" + ("a" * 240), None, "EXCESSIVE_URL_LENGTH"),
            ("https://secure.icicidirect.com/Customer/verify-password", None, "MULTIPLE_PHISHING_KEYWORDS"),
            ("https://secure.icicidirect.com/Customer/login?next=verify", None, "MULTIPLE_PHISHING_KEYWORDS"),
            ("http://secure.icicidirect.com/Customer/login", None, "INSECURE_HTTP_SCHEME"),
            ("https://icici-login.evil.example/Customer/login", {"sender_domain": "icicidirect.com"}, "BRAND_SPOOFING_IN_SUBDOMAIN"),
            ("https://icici-login.example/Customer/login", {"sender_domain": "icicidirect.com"}, "BRAND_NAME_MISMATCH"),
            ("https://icici-login.evil.example/Customer/login", {"sender_domain": "icicidirect.com"}, "PHISHING_KEYWORD_PRESENT"),
        )
        for url_str, ctx, expected_ind in malicious_cases:
            with self.subTest(url=url_str[:65], expected=expected_ind):
                res = analyze_urls(url_str, context=ctx)["results"][0]
                ind_ids = [i["id"] for i in res["indicators"]]
                self.assertIn(expected_ind, ind_ids)
                self.assertGreater(res["heuristic_risk_score"], 0)

    def test_stage5_3_contradictory_and_malformed_auth_never_grant_redirect_alignment(self):
        """Part 4: Contradictory or malformed auth_result must never suppress redirect brand spoofing."""
        redirect_target = "https://icicidirect.onelink.me/1234?pid=email&c=stock_sip"
        bad_auth_contexts = (
            {"sender_domain": "icicidirect.com", "auth_result": "corrupt-string"},
            {
                "sender_domain": "icicidirect.com",
                "auth_result": {
                    "dkim": {"overall_result": "pass", "signatures": [{"domain": "icicidirect.com", "result": "pass"}]},
                    "dmarc": {"result": "fail"},
                },
            },
            {
                "sender_domain": "icicidirect.com",
                "auth_result": {
                    "dkim": {"overall_result": "pass", "signatures": [{"domain": "icicidirect.com", "result": "fail"}]},
                    "dmarc": {"result": "not_checked"},
                },
            },
        )
        for ctx in bad_auth_contexts:
            with self.subTest(ctx=ctx):
                res = analyze_urls(redirect_target, context=ctx)["results"][0]
                self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", [i["id"] for i in res["indicators"]])
                self.assertEqual(res["domain_info"]["sender_authentication_status"], "unauthenticated_claim")


if __name__ == "__main__":
    unittest.main()
