"""
tests/test_risk_scorer.py
=========================
Comprehensive automated test suite for Module 6: Evidence-Based Email Risk Scoring Engine.

Invariants Verified:
1. Zero Network Access: Purely local evidence fusion without outbound socket, DNS, or HTTP calls.
2. Bounded Score: Risk scores are strictly bounded within the mathematical range [0, 100].
3. Neutrality of Absence: Missing evidence (SPF not_checked, missing GeoLite2 DB, missing AI model,
   no URLs, internal routing) never counts as a malicious finding.
4. Correlated Signal Dampening: Diminishing returns applied to repeated/correlated indicators.
5. Single-Signal Safeguard: An isolated low-severity heuristic cannot escalate an email to Medium or High.
6. Positive Signal Mitigation: Legitimate authentications reduce risk unless critical threats exist.
7. Total JSON Serializability: Output can always be safely serialized to standard JSON.
8. Determinism: Identical inputs produce byte-for-byte identical output reports.
"""

import os
import sys
import json
import unittest
from unittest.mock import patch, MagicMock

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from risk_scorer import (
    calculate_email_risk,
    calculate_risk_score,
    RISK_LEVEL_THRESHOLDS,
    PILLAR_BUDGETS,
    DIMINISHING_RETURNS_SCALE,
    SCORING_VERSION,
    _attribute_pillar_budget,
    CRITICAL_FLOOR_EXTENSIONS,
)
from email_parser import parse_email_file
from auth_verifier import verify_authentication
from url_analyzer import analyze_urls
from routing_analyzer import analyze_email_routing
from ai_text_analyzer import analyze_email_text

SAMPLES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "samples"))


class TestRiskScorerBasicContracts(unittest.TestCase):
    """Test basic contracts, output schema, and JSON serializability."""

    def test_required_top_level_keys_present(self):
        result = calculate_email_risk()
        required_keys = [
            "analysis_status",
            "risk_score",
            "risk_level",
            "summary",
            "evidence",
            "positive_signals",
            "limitations",
            "missing_evidence",
            "recommended_actions",
            "scoring_metadata",
        ]
        for key in required_keys:
            self.assertIn(key, result, f"Missing required top-level key: {key}")

    def test_json_serializability(self):
        """Ensure full report is JSON serializable under standard json.dumps."""
        result = calculate_email_risk(
            parsed_email={"headers": {"subject": "Test", "from": "Alice <alice@example.com>"}},
            auth_result={"dmarc": {"status": "pass"}},
            url_result={"risk_score": 10, "findings": [{"indicator": "shortener", "severity": "low"}]},
            routing_result={"analysis_status": "completed"},
            ai_result={"verdict": "benign", "confidence": 0.95},
        )
        serialized = json.dumps(result, indent=2)
        self.assertIsInstance(serialized, str)
        deserialized = json.loads(serialized)
        self.assertEqual(deserialized["risk_score"], result["risk_score"])
        self.assertEqual(deserialized["risk_level"], result["risk_level"])

    def test_deterministic_output(self):
        """Ensure calling calculate_email_risk multiple times with identical inputs gives identical output."""
        sample_args = {
            "parsed_email": {"headers": {"from": "security@paypal-security.com", "subject": "Urgent"}},
            "auth_result": {"dkim": {"status": "fail"}, "dmarc": {"status": "fail"}},
            "url_result": {"risk_score": 50, "high_risk_urls": 1, "findings": [{"indicator": "brand_in_subdomain", "severity": "high"}]},
            "routing_result": {"total_hops": 3, "warnings": ["relay_mismatch"]},
            "ai_result": {"verdict": "phishing", "confidence": 0.92, "model_status": "loaded"},
        }
        res1 = calculate_email_risk(**sample_args)
        res2 = calculate_email_risk(**sample_args)
        self.assertEqual(res1, res2)

    def test_alias_function(self):
        """calculate_risk_score is an exact alias for calculate_email_risk."""
        res1 = calculate_email_risk()
        res2 = calculate_risk_score()
        self.assertEqual(res1, res2)


class TestScoreBoundariesAndLevels(unittest.TestCase):
    """Test score bounds [0, 100] and risk level assignments."""

    def test_score_never_exceeds_100(self):
        """Even with extreme cumulative threats across all vectors, score is capped at 100."""
        extreme_auth = {
            "dkim": {"status": "fail", "summary": "DKIM failed signature"},
            "dmarc": {"status": "fail", "summary": "DMARC failed rejection policy"},
            "spoofing_detected": True,
        }
        extreme_urls = {
            "risk_score": 100,
            "high_risk_urls": 10,
            "suspicious_urls": 10,
            "findings": [
                {"indicator": "executable_payload", "severity": "critical", "url": "http://evil.com/setup.exe"},
                {"indicator": "dangerous_scheme", "severity": "critical", "url": "javascript:alert(1)"},
                {"indicator": "ip_address_host", "severity": "high", "url": "http://192.168.1.1/login"},
                {"indicator": "brand_in_subdomain", "severity": "high", "url": "http://paypal.evil.com"},
            ] * 5,
        }
        extreme_routing = {
            "anomalies_detected": True,
            "warnings": ["loop_detected", "invalid_timestamp", "rfc1918_after_public", "suspicious_hop_domain"],
        }
        extreme_ai = {
            "verdict": "phishing",
            "confidence": 0.99,
            "model_status": "loaded",
        }
        extreme_parsed = {
            "headers": {
                "from": "PayPal Security <hacker@malicious-domain.com>",
                "subject": "URGENT: Account Suspended!",
            }
        }

        result = calculate_email_risk(
            parsed_email=extreme_parsed,
            auth_result=extreme_auth,
            url_result=extreme_urls,
            routing_result=extreme_routing,
            ai_result=extreme_ai,
        )
        self.assertLessEqual(result["risk_score"], 100)
        self.assertGreaterEqual(result["risk_score"], 70)
        self.assertEqual(result["risk_level"], "critical")

    def test_score_never_below_zero(self):
        """Even with strong positive signals and zero threats, score is bounded at >= 0."""
        clean_auth = {
            "dkim": {"status": "pass"},
            "dmarc": {"status": "pass"},
        }
        clean_urls = {
            "risk_score": 0,
            "total_urls_analyzed": 3,
            "high_risk_urls": 0,
            "suspicious_urls": 0,
            "findings": [],
        }
        clean_ai = {
            "verdict": "benign",
            "confidence": 0.98,
            "model_status": "loaded",
        }
        result = calculate_email_risk(
            auth_result=clean_auth,
            url_result=clean_urls,
            ai_result=clean_ai,
        )
        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")

    def test_risk_level_threshold_mapping(self):
        """Verify thresholds correctly map to corresponding risk level strings."""
        # 0..19 -> none, 20..39 -> low, 40..69 -> medium, 70..89 -> high, 90..100 -> critical
        levels = [
            (0, "none"),
            (19, "none"),
            (20, "low"),
            (39, "low"),
            (40, "medium"),
            (69, "medium"),
            (70, "high"),
            (89, "high"),
            (90, "critical"),
            (100, "critical"),
        ]
        from risk_scorer import _determine_risk_level
        for score, expected_level in levels:
            self.assertEqual(_determine_risk_level(score), expected_level, f"Failed for score {score}")


class TestMissingEvidenceNeutrality(unittest.TestCase):
    """
    CRITICAL INVARIANT: Missing evidence, unverified items, or skipped modules
    must NEVER automatically imply maliciousness.
    """

    def test_spf_not_checked_is_strictly_neutral(self):
        """auth_verifier reporting SPF as 'not_checked' must yield 0 risk points."""
        auth_data = {
            "spf": {
                "independent_result": "not_checked",
                "explanation": "No connecting IP available",
            },
            "dkim": {"status": "not_checked"},
            "dmarc": {"status": "none"},
        }
        result = calculate_email_risk(auth_result=auth_data)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")
        # Check that it's documented in missing_evidence
        missing_keys = [item["field"] for item in result["missing_evidence"]]
        self.assertIn("spf", missing_keys)

    def test_missing_geolite2_database_does_not_increase_risk(self):
        """Routing analyzer reporting missing GeoLite2 DB does not penalize score."""
        routing_data = {
            "analysis_status": "completed",
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
            "total_hops": 2,
            "warnings": [],
        }
        result = calculate_email_risk(routing_result=routing_data)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")
        missing_keys = [item["field"] for item in result["missing_evidence"]]
        self.assertIn("ip_geolocation", missing_keys)

    def test_public_or_foreign_ip_addresses_do_not_increase_risk(self):
        """Public or foreign IP in routing hops alone must not increase risk."""
        routing_data = {
            "analysis_status": "completed",
            "total_hops": 3,
            "hops": [
                {"hop_number": 1, "ip": "203.0.113.195", "ip_type": "public", "country": "DE"},
                {"hop_number": 2, "ip": "198.51.100.22", "ip_type": "public", "country": "US"},
            ],
            "warnings": [],
            "anomalies_detected": False,
        }
        result = calculate_email_risk(routing_result=routing_data)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")

    def test_no_urls_in_email_is_neutral(self):
        """Email with zero URLs has neutral URL pillar contribution (0 points)."""
        url_data = {
            "analysis_status": "no_urls",
            "total_urls_analyzed": 0,
            "risk_score": 0,
            "findings": [],
        }
        result = calculate_email_risk(url_result=url_data)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")
        # URL evidence should show clean/no URLs
        url_ev = [e for e in result["evidence"] if e["pillar"] == "url_threats"]
        self.assertTrue(len(url_ev) == 0 or url_ev[0]["contribution"] == 0)

    def test_ai_model_unavailable_or_error_is_neutral(self):
        """AI model failing or unavailable must be noted in limitations/missing, not penalized."""
        ai_data = {
            "analysis_status": "skipped",
            "model_status": "unavailable",
            "verdict": "unknown",
            "confidence": 0.0,
            "error": "PyTorch not installed in environment",
        }
        result = calculate_email_risk(ai_result=ai_data)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")
        missing_keys = [item["field"] for item in result["missing_evidence"]]
        self.assertIn("ai_phishing_classifier", missing_keys)

    def test_all_modules_unavailable_or_empty(self):
        """When all modules provide no data, status is inconclusive with 0 score."""
        result = calculate_email_risk()
        self.assertEqual(result["analysis_status"], "inconclusive")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")
        self.assertGreater(len(result["missing_evidence"]), 0)


class TestSingleSignalSafeguard(unittest.TestCase):
    """
    INVARIANT: A single, isolated low-severity heuristic indicator
    (e.g., bit.ly shortener or unfamiliar TLD alone) must not escalate
    an email to Medium or High risk without corroborating evidence.
    """

    def test_single_url_shortener_alone_is_low_risk(self):
        url_data = {
            "risk_score": 15,
            "total_urls_analyzed": 1,
            "high_risk_urls": 0,
            "suspicious_urls": 1,
            "findings": [
                {
                    "url": "https://bit.ly/3xyz",
                    "indicator": "shortener_service",
                    "severity": "low",
                    "description": "URL uses bit.ly shortening service",
                }
            ],
        }
        result = calculate_email_risk(url_result=url_data)
        self.assertLessEqual(result["risk_score"], 25)
        self.assertIn(result["risk_level"], ["none", "low"])
        self.assertNotEqual(result["risk_level"], "medium")
        self.assertNotEqual(result["risk_level"], "high")

    def test_single_high_risk_tld_alone_is_low_risk(self):
        url_data = {
            "risk_score": 15,
            "total_urls_analyzed": 1,
            "high_risk_urls": 0,
            "suspicious_urls": 1,
            "findings": [
                {
                    "url": "https://promo-newsletter.xyz/unsubscribe",
                    "indicator": "high_risk_tld",
                    "severity": "low",
                    "description": "TLD .xyz is frequently observed in bulk/phishing campaigns",
                }
            ],
        }
        result = calculate_email_risk(url_result=url_data)
        self.assertLessEqual(result["risk_score"], 25)
        self.assertIn(result["risk_level"], ["none", "low"])


class TestCorrelatedSignalDampening(unittest.TestCase):
    """
    INVARIANT: Repeated or correlated indicators must not scale linearly.
    Diminishing returns must apply.
    """

    def test_multiple_identical_url_shorteners_damped(self):
        """5 shortened URLs must NOT produce 5x the score of 1 shortened URL."""
        # 1 shortener
        url_1 = {
            "risk_score": 15,
            "total_urls_analyzed": 1,
            "findings": [{"indicator": "shortener_service", "severity": "low", "url": "https://bit.ly/1"}],
        }
        res_1 = calculate_email_risk(url_result=url_1)

        # 5 shorteners of same type
        url_5 = {
            "risk_score": 15,
            "total_urls_analyzed": 5,
            "findings": [
                {"indicator": "shortener_service", "severity": "low", "url": f"https://bit.ly/{i}"}
                for i in range(1, 6)
            ],
        }
        res_5 = calculate_email_risk(url_result=url_5)

        # 5 shorteners score must be strictly less than 5 * score_1
        # And must remain within URL pillar budget (35)
        self.assertLess(res_5["risk_score"], res_1["risk_score"] * 5)
        self.assertLessEqual(res_5["risk_score"], PILLAR_BUDGETS["url_threats"])

    def test_correlated_auth_failure_dampening(self):
        """DKIM fail + DMARC fail caused by the same sender condition are budgeted."""
        auth_data = {
            "dkim": {"status": "fail", "summary": "DKIM signature failed"},
            "dmarc": {"status": "fail", "summary": "DMARC policy reject"},
        }
        res = calculate_email_risk(auth_result=auth_data)
        self.assertLessEqual(res["risk_score"], PILLAR_BUDGETS["identity_auth"])


class TestDisplayNameSpoofingDetection(unittest.TestCase):
    """Test heuristic detection of brand impersonation in From header display names."""

    def test_brand_in_display_name_with_foreign_domain(self):
        parsed = {
            "headers": {
                "from": '"PayPal Account Support" <service-alert@cheap-vps-host.ru>',
                "subject": "Important Account Notification",
            }
        }
        result = calculate_email_risk(parsed_email=parsed)
        # Should flag display name spoofing
        ev_indicators = [e["indicator"] for e in result["evidence"]]
        self.assertIn("display_name_spoofing", ev_indicators)
        self.assertGreater(result["risk_score"], 0)

    def test_legitimate_brand_display_name_not_flagged(self):
        parsed = {
            "headers": {
                "from": '"PayPal Support" <support@paypal.com>',
                "subject": "Your Receipt",
            }
        }
        result = calculate_email_risk(parsed_email=parsed)
        ev_indicators = [e["indicator"] for e in result["evidence"]]
        self.assertNotIn("display_name_spoofing", ev_indicators)


class TestPositiveSignalMitigations(unittest.TestCase):
    """Test that legitimate positive signals reduce risk when no critical payload is present."""

    def test_dkim_and_dmarc_pass_reduces_mild_risk(self):
        mild_url = {
            "risk_score": 15,
            "total_urls_analyzed": 1,
            "findings": [{"indicator": "shortener_service", "severity": "low"}],
        }
        # Without auth pass
        res_without = calculate_email_risk(url_result=mild_url)

        # With auth pass
        good_auth = {
            "dkim": {"status": "pass"},
            "dmarc": {"status": "pass"},
        }
        res_with = calculate_email_risk(url_result=mild_url, auth_result=good_auth)

        self.assertLess(res_with["risk_score"], res_without["risk_score"])
        self.assertGreater(len(res_with["positive_signals"]), 0)

    def test_positive_signals_do_not_suppress_critical_executable_payload(self):
        """Even with DKIM pass, an executable payload in a URL remains dangerous."""
        dangerous_url = {
            "risk_score": 90,
            "total_urls_analyzed": 1,
            "findings": [{"indicator": "executable_payload", "severity": "critical", "url": "http://evil.com/setup.exe"}],
        }
        good_auth = {
            "dkim": {"status": "pass"},
            "dmarc": {"status": "pass"},
        }
        res = calculate_email_risk(url_result=dangerous_url, auth_result=good_auth)
        # The critical payload must keep the email at medium/high risk
        self.assertGreaterEqual(res["risk_score"], 35)


class TestCrossVectorSynergyBonus(unittest.TestCase):
    """Test synergy bonus applied when multiple independent high-severity pillars trigger."""

    def test_multi_vector_synergy_triggers(self):
        # Uncalibrated AI + single URL vector must NOT award synergy (+0);
        # two independent strong technical vectors (high URL + high Identity/Auth) award +10 synergy.
        url_threat = {
            "risk_score": 60,
            "high_risk_urls": 1,
            "findings": [{"indicator": "brand_in_subdomain", "severity": "high", "url": "http://paypal.login.evil.com"}],
        }
        ai_phish = {
            "verdict": "phishing",
            "confidence": 0.95,
            "model_status": "loaded",
        }
        res_ai_only = calculate_email_risk(url_result=url_threat, ai_result=ai_phish)
        self.assertEqual(res_ai_only["scoring_metadata"]["synergy_bonus"], 0)

        auth_fail = {
            "dkim": {"overall_result": "fail"},
            "dmarc": {"result": "fail", "policy": {"p": "reject"}},
        }
        res = calculate_email_risk(auth_result=auth_fail, url_result=url_threat, ai_result=ai_phish)
        synergy_ev = [e for e in result_ev if e["indicator"] == "cross_vector_synergy"] if (result_ev := res["evidence"]) else []
        self.assertEqual(len(synergy_ev), 1)
        self.assertEqual(synergy_ev[0]["contribution"], 10)
        self.assertGreaterEqual(res["risk_score"], 65)


class TestMalformedAndIncompleteInputs(unittest.TestCase):
    """Test system resilience against corrupt, missing, or malformed inputs."""

    def test_non_dict_inputs_handled_gracefully(self):
        # Passing unexpected types like strings or None
        result = calculate_email_risk(
            parsed_email="invalid_string",
            auth_result=12345,
            url_result=None,
            routing_result=[],
            ai_result=False,
        )
        self.assertEqual(result["analysis_status"], "inconclusive")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "none")

    def test_partially_missing_keys_in_dicts(self):
        # Passing dicts with missing internal fields
        result = calculate_email_risk(
            parsed_email={},
            auth_result={"some_random_key": True},
            url_result={"findings": "not_a_list"},
            routing_result={"hops": "not_a_list"},
            ai_result={"verdict": 999},
        )
        self.assertIn("analysis_status", result)
        self.assertIn("risk_score", result)
        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)


class TestRealSampleIntegration(unittest.TestCase):
    """Test full pipeline integration with real .eml sample files in the repository."""

    def test_plain_text_sample_is_low_risk(self):
        sample_path = os.path.join(SAMPLES_DIR, "plain_text.eml")
        if not os.path.exists(sample_path):
            self.skipTest(f"Sample not found: {sample_path}")

        parsed = parse_email_file(sample_path)
        urls = analyze_urls(parsed.get("urls", []))
        routing = analyze_email_routing(parsed.get("received_headers", []))
        ai = analyze_email_text(parsed.get("body", {}).get("plain_text", ""))

        risk = calculate_email_risk(
            parsed_email=parsed,
            url_result=urls,
            routing_result=routing,
            ai_result=ai,
        )
        self.assertEqual(risk["analysis_status"], "completed")
        self.assertLessEqual(risk["risk_score"], 39)
        self.assertIn(risk["risk_level"], ["none", "low"])

    def test_phishing_sample_is_high_or_critical_risk(self):
        sample_path = os.path.join(SAMPLES_DIR, "phishing_sample.eml")
        if not os.path.exists(sample_path):
            self.skipTest(f"Sample not found: {sample_path}")

        parsed = parse_email_file(sample_path)
        urls = analyze_urls(parsed.get("urls", []))
        routing = analyze_email_routing(parsed.get("received_headers", []))
        ai = analyze_email_text(parsed.get("body", {}).get("plain_text", ""))

        risk = calculate_email_risk(
            parsed_email=parsed,
            url_result=urls,
            routing_result=routing,
            ai_result=ai,
        )
        self.assertEqual(risk["analysis_status"], "completed")
        self.assertGreaterEqual(risk["risk_score"], 70)
        self.assertIn(risk["risk_level"], ["high", "critical"])


class TestScoringAuditAndReconciliation(unittest.TestCase):
    """Regression tests verifying mathematical auditability and reconciliation."""

    def test_phishing_sample_reconciliation(self):
        """Verify phishing_sample.eml evidence contributions reconcile with pillar and final scores."""
        sample_path = os.path.join(SAMPLES_DIR, "phishing_sample.eml")
        if not os.path.exists(sample_path):
            self.skipTest(f"Sample not found: {sample_path}")

        parsed = parse_email_file(sample_path)
        urls = analyze_urls(parsed.get("urls", []))
        routing = analyze_email_routing(parsed.get("received_headers", []))
        ai = analyze_email_text(parsed.get("body", {}).get("plain_text", ""))

        risk = calculate_email_risk(
            parsed_email=parsed,
            url_result=urls,
            routing_result=routing,
            ai_result=ai,
        )

        # 1. URL pillar evidence sum must EXACTLY equal URL pillar score
        url_contrib_sum = sum(e["score_contribution"] for e in risk["evidence"] if e["pillar"] == "url_threats")
        self.assertEqual(url_contrib_sum, risk["pillar_scores"]["url_threats"]["score"])

        # 2. Auth pillar evidence sum must EXACTLY equal Auth pillar score
        auth_contrib_sum = sum(e["score_contribution"] for e in risk["evidence"] if e["pillar"] == "identity_auth")
        self.assertEqual(auth_contrib_sum, risk["pillar_scores"]["identity_authentication"]["score"])

        # 3. AI pillar evidence sum must EXACTLY equal AI pillar score
        ai_contrib_sum = sum(e["score_contribution"] for e in risk["evidence"] if e["pillar"] == "ai_content")
        self.assertEqual(ai_contrib_sum, risk["pillar_scores"]["ai_content_analysis"]["score"])

        # 4. Total evidence contributions must EXACTLY equal final risk score
        all_contrib_sum = sum(e["score_contribution"] for e in risk["evidence"])
        self.assertEqual(all_contrib_sum, risk["risk_score"])

        # 5. Metadata formula must hold
        meta = risk["scoring_metadata"]
        expected_score = meta["capped_pillar_scores_sum"] + meta["synergy_bonus"] - meta["mitigation_discount"]
        self.assertEqual(expected_score, risk["risk_score"])
        self.assertEqual(meta["final_risk_score"], risk["risk_score"])

    def test_synthetic_pillar_capping_and_attribution(self):
        """Verify proportional attribution when multiple URL findings exceed the 35-point budget cap."""
        url_data = {
            "risk_score": 90,
            "total_urls_analyzed": 5,
            "findings": [
                {"indicator": "brand_in_subdomain", "severity": "high", "url": "http://paypal.evil.com/1"},
                {"indicator": "brand_in_subdomain", "severity": "high", "url": "http://paypal.evil.com/2"},
                {"indicator": "insecure_http", "severity": "low", "url": "http://evil.com/test"},
                {"indicator": "phishing_keywords", "severity": "low", "url": "http://evil.com/login-verify"},
            ],
        }
        risk = calculate_email_risk(url_result=url_data)

        # Total URL pillar score must be capped at 35
        self.assertEqual(risk["pillar_scores"]["url_threats"]["score"], PILLAR_BUDGETS["url_threats"])

        # Sum of effective contributions in URL evidence must EXACTLY equal 35
        url_ev = [e for e in risk["evidence"] if e["pillar"] == "url_threats"]
        self.assertEqual(sum(e["effective_contribution"] for e in url_ev), 35)
        self.assertEqual(sum(e["score_contribution"] for e in url_ev), 35)

        # Every evidence item has distinct accounting fields
        for e in url_ev:
            self.assertIn("raw_points", e)
            self.assertIn("dampened_points", e)
            self.assertIn("pillar_cap_reduction", e)
            self.assertIn("effective_contribution", e)
            # Cap reduction + dampened points == effective contribution
            self.assertEqual(e["dampened_points"] + e["pillar_cap_reduction"], e["effective_contribution"])

    def test_single_signal_safeguard_accounting_metadata(self):
        """Single isolated low-severity finding has explicit safeguard accounting in metadata."""
        url_data = {
            "risk_score": 15,
            "total_urls_analyzed": 1,
            "findings": [{"indicator": "shortener_service", "severity": "low", "url": "https://bit.ly/test"}],
        }
        risk = calculate_email_risk(url_result=url_data)
        self.assertLessEqual(risk["risk_score"], 25)
        meta = risk["scoring_metadata"]
        self.assertIn("single_signal_safeguard_applied", meta)
        self.assertIn("single_signal_safeguard_reduction", meta)

    def test_mitigation_revocation_on_critical_payload(self):
        """Mitigations from DKIM/DMARC are revoked to 0 when an executable payload is present."""
        auth_data = {
            "dkim": {"status": "pass"},
            "dmarc": {"status": "pass"},
        }
        url_data = {
            "risk_score": 100,
            "total_urls_analyzed": 1,
            "findings": [{"indicator": "executable_payload", "severity": "critical", "url": "http://evil.com/invoice.exe"}],
        }
        risk = calculate_email_risk(auth_result=auth_data, url_result=url_data)
        meta = risk["scoring_metadata"]
        self.assertTrue(meta["mitigation_revoked_by_critical_payload"])
        self.assertEqual(meta["mitigation_discount"], 0)
        self.assertGreaterEqual(risk["risk_score"], 35)

    def test_missing_evidence_does_not_declare_minimal_threat(self):
        """An email evaluated with missing checks does not falsely declare 'Minimal or No Threat Detected'."""
        auth_data = {
            "spf": {"status": "not_checked"},
            "dkim": {"status": "none"},
            "dmarc": {"status": "none"},
        }
        ai_data = {
            "analysis_status": "unavailable",
            "model_status": "unavailable",
        }
        risk = calculate_email_risk(auth_result=auth_data, ai_result=ai_data)
        self.assertEqual(risk["risk_score"], 0)
        # Must indicate incomplete verification rather than clean bill of health
        self.assertIn("Incomplete Verification", risk["verdict_title"])
        self.assertGreater(len(risk["missing_evidence"]), 0)

    def test_dangerous_scheme_and_synergy_reconciliation(self):
        """Targeted audit of multi-occurrence dampening, cap-reduction, and synergy accounting."""
        sample_path = os.path.join(SAMPLES_DIR, "phishing_sample.eml")
        if not os.path.exists(sample_path):
            self.skipTest(f"Sample not found: {sample_path}")

        parsed = parse_email_file(sample_path)
        urls = analyze_urls(parsed.get("urls", []))
        routing = analyze_email_routing(parsed.get("received_headers", []))
        ai = analyze_email_text(parsed.get("body", {}).get("plain_text", ""))

        risk = calculate_email_risk(
            parsed_email=parsed,
            url_result=urls,
            routing_result=routing,
            ai_result=ai,
        )

        # 1. Locate the multi-occurrence scheme indicator (3 occurrences of insecure HTTP scheme)
        scheme_items = [e for e in risk["evidence"] if e.get("occurrence_count") == 3]
        self.assertEqual(len(scheme_items), 1, "Expected exactly 1 indicator with occurrence_count == 3")
        item = scheme_items[0]

        # Verify exact mathematical definitions:
        # base_points: 5 (low-severity scheme indicator)
        # occurrence_count: 3
        # raw_points: 5 * 3 = 15 (linear un-dampened points)
        # dampened_points: round(5 * 1.5) = 8 (via DIMINISHING_RETURNS_SCALE[2] = 1.5)
        # multi_occurrence_dampening_reduction: 15 - 8 = 7
        # pillar_cap_reduction: -2 (Hamilton-Hare quota reduction from 43 dampened sum to 35 cap)
        # effective_contribution / score_contribution: 8 + (-2) = 6
        self.assertEqual(item["base_points"], 5)
        self.assertEqual(item["occurrence_count"], 3)
        self.assertEqual(item["raw_points"], 15)
        self.assertEqual(item["dampened_points"], 8)
        self.assertEqual(item["raw_points"] - item["dampened_points"], 7)
        self.assertEqual(item["pillar_cap_reduction"], -2)
        self.assertEqual(item["effective_contribution"], 6)
        self.assertEqual(item["score_contribution"], 6)
        self.assertEqual(item["dampened_points"] + item["pillar_cap_reduction"], item["score_contribution"])

        # 2. Verify Composite Synergy Indicator
        composite_items = [e for e in risk["evidence"] if e["pillar"] == "composite"]
        self.assertEqual(len(composite_items), 1, "Expected exactly 1 composite synergy item")
        syn = composite_items[0]
        self.assertEqual(syn["indicator"], "cross_vector_synergy")
        self.assertEqual(syn["raw_points"], 10)
        self.assertEqual(syn["dampened_points"], 10)
        self.assertEqual(syn["pillar_cap_reduction"], 0)
        self.assertEqual(syn["score_contribution"], 10)

        # 3. Verify Full Metadata Reconciliation
        meta = risk["scoring_metadata"]
        all_ev = risk["evidence"]

        # Sum of raw_points in evidence must equal raw_signal_points_sum
        self.assertEqual(sum(e["raw_points"] for e in all_ev), meta["raw_signal_points_sum"])
        self.assertEqual(meta["raw_signal_points_sum"], 119)

        # Sum of dampened_points in evidence must equal dampened_points_sum
        self.assertEqual(sum(e["dampened_points"] for e in all_ev), meta["dampened_points_sum"])
        self.assertEqual(meta["dampened_points_sum"], 93)

        # Multi-occurrence dampening reduction: 119 - 93 = 26
        self.assertEqual(meta["raw_signal_points_sum"] - meta["dampened_points_sum"], meta["multi_occurrence_dampening_reduction"])
        self.assertEqual(meta["multi_occurrence_dampening_reduction"], 26)

        # Pillar cap reduction: 8 points absorbed across URL items
        self.assertEqual(meta["pillar_cap_reduction"], 8)

        # Capped pillar score sum: 75
        self.assertEqual(meta["capped_pillar_scores_sum"], 75)

        # Final score reconciliation: 75 + 10 - 0 = 85
        expected_final = meta["capped_pillar_scores_sum"] + meta["synergy_bonus"] - meta["mitigation_discount"]
        self.assertEqual(expected_final, risk["risk_score"])
        self.assertEqual(meta["final_risk_score"], risk["risk_score"])
        self.assertEqual(sum(e["score_contribution"] for e in all_ev), risk["risk_score"])

        # 4. Verify Pillar-Level Raw Score and Pre-Cap Dampened Breakdown
        pillars = risk["pillar_scores"]
        self.assertEqual(pillars["url_threats"]["raw_score"], 69)
        self.assertEqual(pillars["url_threats"]["uncapped_dampened_score"], 43)
        self.assertEqual(pillars["url_threats"]["cap_reduction"], 8)
        self.assertEqual(pillars["url_threats"]["score"], 35)

        self.assertEqual(meta["pillar_raw_points_sum"], 109)
        self.assertEqual(meta["pillar_dampened_points_sum"], 83)
        self.assertEqual(meta["pillar_raw_points_sum"] + meta["synergy_bonus"], meta["raw_signal_points_sum"])
        self.assertEqual(meta["pillar_dampened_points_sum"] + meta["synergy_bonus"], meta["dampened_points_sum"])
        self.assertEqual(meta["pillar_dampened_points_sum"] - meta["pillar_cap_reduction"], meta["capped_pillar_scores_sum"])



class TestAttachmentRiskScoring(unittest.TestCase):
    """Test Phase 2 attachment threat analysis and risk scorer integration (Approved V5 Design)."""

    def test_no_attachments_produces_zero_risk_and_no_penalty(self):
        """Email with empty attachments list has 0 attachment score and no_attachments status."""
        parsed = {
            "headers": {"subject": "Normal Email", "from": "sender@example.com"},
            "attachments": [],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        p5 = risk["pillar_scores"]["attachment_threats"]
        self.assertEqual(p5["score"], 0)
        self.assertEqual(p5["raw_score"], 0)
        self.assertEqual(p5["status"], "no_attachments")
        self.assertEqual(p5["signals_count"], 0)
        self.assertFalse(any(e["pillar"] == "attachment_threats" for e in risk["evidence"]))

    def test_safe_attachment_produces_zero_risk(self):
        """Email with benign attachment metadata produces 0 risk and records clean positive signal."""
        parsed = {
            "headers": {"subject": "Document", "from": "partner@example.com"},
            "attachments": [
                {
                    "filename": "quarterly_report.pdf",
                    "sanitized_filename": "quarterly_report.pdf",
                    "content_type": "application/pdf",
                    "content_disposition": "attachment",
                    "size_bytes": 104857,
                    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "is_dangerous_extension": False,
                    "detected_dangerous_extension": None,
                    "has_double_extension": False,
                    "double_extension_detected": None,
                    "is_mime_mismatch": False,
                    "mime_mismatch_details": None,
                    "decoding_defects": [],
                    "is_inline": False,
                    "content_id": None,
                    "is_nameless": False,
                    "payload_error": None,
                }
            ],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        p5 = risk["pillar_scores"]["attachment_threats"]
        self.assertEqual(p5["score"], 0)
        self.assertEqual(p5["status"], "complete")
        self.assertEqual(p5["signals_count"], 0)
        self.assertFalse(any(p.get("indicator") == "safe_attachment" for p in risk["positive_signals"]))

    def test_all_three_extension_categories(self):
        """Verify all three extension categories: executable (30/critical), macro (25/high), restricted (20/high)."""
        # 1. Executable (.exe)
        parsed_exe = {
            "headers": {"subject": "Update", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "setup.exe",
                    "sanitized_filename": "setup.exe",
                    "content_type": "application/octet-stream",
                    "size_bytes": 1000,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                }
            ],
        }
        risk_exe = calculate_email_risk(parsed_email=parsed_exe)
        att_exe = [e for e in risk_exe["evidence"] if e["pillar"] == "attachment_threats"]
        self.assertEqual(len(att_exe), 1)
        self.assertEqual(att_exe[0]["indicator"], "executable_extension")
        self.assertEqual(att_exe[0]["severity"], "critical")
        self.assertEqual(att_exe[0]["base_points"], 30)

        # 2. Macro-enabled (.docm)
        parsed_macro = {
            "headers": {"subject": "Invoice", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "invoice.docm",
                    "sanitized_filename": "invoice.docm",
                    "content_type": "application/vnd.ms-word.document.macroEnabled.12",
                    "size_bytes": 1000,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".docm",
                }
            ],
        }
        risk_macro = calculate_email_risk(parsed_email=parsed_macro)
        att_macro = [e for e in risk_macro["evidence"] if e["pillar"] == "attachment_threats"]
        self.assertEqual(len(att_macro), 1)
        self.assertEqual(att_macro[0]["indicator"], "macro_extension")
        self.assertEqual(att_macro[0]["severity"], "high")
        self.assertEqual(att_macro[0]["base_points"], 25)

        # 3. Restricted (.reg)
        parsed_reg = {
            "headers": {"subject": "Config", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "settings.reg",
                    "sanitized_filename": "settings.reg",
                    "content_type": "text/plain",
                    "size_bytes": 500,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".reg",
                }
            ],
        }
        risk_reg = calculate_email_risk(parsed_email=parsed_reg)
        att_reg = [e for e in risk_reg["evidence"] if e["pillar"] == "attachment_threats"]
        self.assertEqual(len(att_reg), 1)
        self.assertEqual(att_reg[0]["indicator"], "restricted_extension")
        self.assertEqual(att_reg[0]["severity"], "high")
        self.assertEqual(att_reg[0]["base_points"], 20)

    def test_mixed_severity_order_invariance(self):
        """Mixed-severity attachments [exe, docm] and [docm, exe] produce identical scores and allocations."""
        att_exe = {
            "filename": "installer.exe",
            "sanitized_filename": "installer.exe",
            "content_type": "application/octet-stream",
            "size_bytes": 20480,
            "is_dangerous_extension": True,
            "detected_dangerous_extension": ".exe",
        }
        att_docm = {
            "filename": "contract.docm",
            "sanitized_filename": "contract.docm",
            "content_type": "application/vnd.ms-word.document.macroEnabled.12",
            "size_bytes": 45000,
            "is_dangerous_extension": True,
            "detected_dangerous_extension": ".docm",
        }

        # Order 1: [exe, docm]
        res1 = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}, "attachments": [att_exe, att_docm]})
        # Order 2: [docm, exe]
        res2 = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}, "attachments": [att_docm, att_exe]})

        # Total scores and pillar scores must be identical
        self.assertEqual(res1["risk_score"], res2["risk_score"])
        self.assertEqual(res1["risk_score"], 40)  # Capped at 35, floored at 40 by critical floor
        self.assertEqual(
            res1["pillar_scores"]["attachment_threats"]["score"],
            res2["pillar_scores"]["attachment_threats"]["score"],
        )
        self.assertEqual(res1["pillar_scores"]["attachment_threats"]["score"], 35)

        # Hamilton-Hare budget attribution for 30 (.exe) and 25 (.docm) under budget 35 is 19 and 16
        ev1 = {e["indicator"]: e["score_contribution"] for e in res1["evidence"] if e["pillar"] == "attachment_threats"}
        ev2 = {e["indicator"]: e["score_contribution"] for e in res2["evidence"] if e["pillar"] == "attachment_threats"}
        self.assertEqual(ev1["executable_extension"], 19)
        self.assertEqual(ev1["macro_extension"], 16)
        self.assertEqual(ev2["executable_extension"], 19)
        self.assertEqual(ev2["macro_extension"], 16)
        self.assertEqual(res1["scoring_metadata"]["has_critical_executable_attachment"], True)
        self.assertEqual(res2["scoring_metadata"]["has_critical_executable_attachment"], True)

    def test_attachment_order_permutation_preserves_scores_and_attribution(self):
        """All tested input permutations yield the same attachment score and per-indicator allocation."""
        attachments = [
            {"filename": "a.exe", "sanitized_filename": "a.exe", "is_dangerous_extension": True, "detected_dangerous_extension": ".exe"},
            {"filename": "b.docm", "sanitized_filename": "b.docm", "is_dangerous_extension": True, "detected_dangerous_extension": ".docm"},
            {"filename": "c.reg", "sanitized_filename": "c.reg", "is_dangerous_extension": True, "detected_dangerous_extension": ".reg"},
        ]
        permutations = (attachments, list(reversed(attachments)), [attachments[1], attachments[2], attachments[0]])
        results = [calculate_email_risk(parsed_email={"headers": {"subject": "Permutation"}, "attachments": order}) for order in permutations]
        expected = {
            item["indicator"]: item["score_contribution"]
            for item in results[0]["evidence"]
            if item["pillar"] == "attachment_threats"
        }
        for result in results[1:]:
            self.assertEqual(result["risk_score"], results[0]["risk_score"])
            self.assertEqual(
                result["pillar_scores"]["attachment_threats"]["score"],
                results[0]["pillar_scores"]["attachment_threats"]["score"],
            )
            allocation = {
                item["indicator"]: item["score_contribution"]
                for item in result["evidence"]
                if item["pillar"] == "attachment_threats"
            }
            self.assertEqual(allocation, expected)

    def test_critical_floor_allowlist_and_excluded_extensions(self):
        """Allowlist extensions trigger the 40 floor, while excluded extensions (.dll, .iso, .jar, etc.) do not."""
        # 1. Allowlist member (.exe) triggers floor
        res_exe = calculate_email_risk(parsed_email={
            "headers": {"subject": "Test"},
            "attachments": [{"filename": "payload.exe", "sanitized_filename": "payload.exe", "is_dangerous_extension": True, "detected_dangerous_extension": ".exe"}],
        })
        self.assertTrue(res_exe["scoring_metadata"]["has_critical_executable_attachment"])
        self.assertTrue(res_exe["scoring_metadata"]["critical_floor_applied"])
        self.assertEqual(res_exe["risk_score"], 40)

        # 2. Excluded member (.dll) does NOT trigger floor
        res_dll = calculate_email_risk(parsed_email={
            "headers": {"subject": "Test"},
            "attachments": [{"filename": "lib.dll", "sanitized_filename": "lib.dll", "is_dangerous_extension": True, "detected_dangerous_extension": ".dll"}],
        })
        self.assertFalse(res_dll["scoring_metadata"]["has_critical_executable_attachment"])
        self.assertFalse(res_dll["scoring_metadata"]["critical_floor_applied"])
        self.assertEqual(res_dll["risk_score"], 30)

        # 3. Excluded member (.iso) does NOT trigger floor
        res_iso = calculate_email_risk(parsed_email={
            "headers": {"subject": "Test"},
            "attachments": [{"filename": "disk.iso", "sanitized_filename": "disk.iso", "is_dangerous_extension": True, "detected_dangerous_extension": ".iso"}],
        })
        self.assertFalse(res_iso["scoring_metadata"]["has_critical_executable_attachment"])
        self.assertFalse(res_iso["scoring_metadata"]["critical_floor_applied"])
        self.assertEqual(res_iso["risk_score"], 30)

        # 4. Excluded member (.jar) does NOT trigger floor
        res_jar = calculate_email_risk(parsed_email={
            "headers": {"subject": "Test"},
            "attachments": [{"filename": "app.jar", "sanitized_filename": "app.jar", "is_dangerous_extension": True, "detected_dangerous_extension": ".jar"}],
        })
        self.assertFalse(res_jar["scoring_metadata"]["has_critical_executable_attachment"])
        self.assertFalse(res_jar["scoring_metadata"]["critical_floor_applied"])
        self.assertEqual(res_jar["risk_score"], 30)

    def test_double_extension_overlap(self):
        """Double extension + dangerous ext awards +5 corroboration; standalone double ext awards 25."""
        # A. Accompanying dangerous extension: 30 (exe) + 5 (double ext modifier) = 35
        parsed_overlap = {
            "headers": {"subject": "Invoice"},
            "attachments": [
                {
                    "filename": "invoice.pdf.exe",
                    "sanitized_filename": "invoice.pdf.exe",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                }
            ],
        }
        res_overlap = calculate_email_risk(parsed_email=parsed_overlap)
        att_ev = {e["indicator"]: e["score_contribution"] for e in res_overlap["evidence"] if e["pillar"] == "attachment_threats"}
        self.assertEqual(att_ev["executable_extension"], 30)
        self.assertEqual(att_ev["double_extension"], 5)
        self.assertEqual(res_overlap["pillar_scores"]["attachment_threats"]["score"], 35)

        # B. Standalone double extension: 25 base points
        parsed_standalone = {
            "headers": {"subject": "Invoice"},
            "attachments": [
                {
                    "filename": "doc.pdf.exe",
                    "sanitized_filename": "doc.pdf.exe",
                    "is_dangerous_extension": False,
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                }
            ],
        }
        res_standalone = calculate_email_risk(parsed_email=parsed_standalone)
        att_ev_s = [e for e in res_standalone["evidence"] if e["pillar"] == "attachment_threats"]
        self.assertEqual(len(att_ev_s), 1)
        self.assertEqual(att_ev_s[0]["indicator"], "double_extension")
        self.assertEqual(att_ev_s[0]["score_contribution"], 25)

    def test_standalone_and_corroborating_mime_mismatch(self):
        """MIME mismatch with double ext gets 0 pts (corroborating); standalone mismatch gets 15 pts."""
        # A. Corroborating with double extension: 0 additional points
        parsed_corrob = {
            "headers": {"subject": "Invoice"},
            "attachments": [
                {
                    "filename": "receipt.pdf.exe",
                    "sanitized_filename": "receipt.pdf.exe",
                    "content_type": "application/pdf",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                    "mime_mismatch_details": {"declared": "application/pdf"},
                }
            ],
        }
        res_corrob = calculate_email_risk(parsed_email=parsed_corrob)
        ev_mismatch = next(e for e in res_corrob["evidence"] if e["id"] == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(ev_mismatch["score_contribution"], 0)
        self.assertEqual(ev_mismatch["base_points"], 0)
        self.assertIn("matches the deceptive decoy extension", ev_mismatch["explanation"])

        # B. Double extension with UNRELATED MIME mismatch: 15 points applied
        parsed_unrelated = {
            "headers": {"subject": "Invoice"},
            "attachments": [
                {
                    "filename": "receipt.pdf.exe",
                    "sanitized_filename": "receipt.pdf.exe",
                    "content_type": "image/jpeg",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                    "mime_mismatch_details": {"declared": "image/jpeg"},
                }
            ],
        }
        res_unrelated = calculate_email_risk(parsed_email=parsed_unrelated)
        ev_unrelated = next(e for e in res_unrelated["evidence"] if e["id"] == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(ev_unrelated["base_points"], 15)
        self.assertEqual(ev_unrelated["dampened_points"], 15)
        # Because pillar budget is 35, Hamilton-Hare apportions [30, 5, 15] -> [21, 3, 11]
        self.assertEqual(ev_unrelated["score_contribution"], 11)
        self.assertEqual(res_unrelated["pillar_scores"]["attachment_threats"]["score"], 35)
        self.assertIn("does not corroborate its deceptive decoy extension", ev_unrelated["explanation"])

        # C. Standalone MIME mismatch without double extension: 15 points
        parsed_standalone = {
            "headers": {"subject": "Document"},
            "attachments": [
                {
                    "filename": "statement.dat",
                    "sanitized_filename": "statement.dat",
                    "content_type": "application/pdf",
                    "is_dangerous_extension": False,
                    "has_double_extension": False,
                    "is_mime_mismatch": True,
                    "mime_mismatch_details": {"declared": "application/pdf"},
                }
            ],
        }
        res_standalone = calculate_email_risk(parsed_email=parsed_standalone)
        ev_standalone = next(e for e in res_standalone["evidence"] if e["id"] == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(ev_standalone["score_contribution"], 15)
        self.assertEqual(ev_standalone["base_points"], 15)

        # D. Exact MIME match with parameters normalized (e.g. '; charset=utf-8'): 0 points corroborating
        parsed_params = {
            "headers": {"subject": "Invoice"},
            "attachments": [
                {
                    "filename": "receipt.pdf.exe",
                    "sanitized_filename": "receipt.pdf.exe",
                    "content_type": "application/pdf; charset=utf-8",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                }
            ],
        }
        res_params = calculate_email_risk(parsed_email=parsed_params)
        ev_params = next(e for e in res_params["evidence"] if e["id"] == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(ev_params["base_points"], 0)
        self.assertIn("matches the deceptive decoy extension", ev_params["explanation"])

        # E. Near-match rejection (e.g. 'application/pdf-evil' must NOT match 'application/pdf'): 15 points
        parsed_near_match = {
            "headers": {"subject": "Invoice"},
            "attachments": [
                {
                    "filename": "receipt.pdf.exe",
                    "sanitized_filename": "receipt.pdf.exe",
                    "content_type": "application/pdf-evil",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                }
            ],
        }
        res_near_match = calculate_email_risk(parsed_email=parsed_near_match)
        ev_near = next(e for e in res_near_match["evidence"] if e["id"] == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(ev_near["base_points"], 15)
        self.assertIn("does not corroborate its deceptive decoy extension", ev_near["explanation"])

        # F. Actual Phase 1 metadata string format compatibility
        parsed_phase1_format = {
            "headers": {"subject": "Phase 1 Format"},
            "attachments": [
                {
                    "filename": "order.pdf.exe",
                    "sanitized_filename": "order.pdf.exe",
                    "content_type": "",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                    "mime_mismatch_details": "Dangerous extension '.exe' disguised with benign MIME type 'application/pdf'",
                }
            ],
        }
        res_phase1 = calculate_email_risk(parsed_email=parsed_phase1_format)
        ev_phase1 = next(e for e in res_phase1["evidence"] if e["id"] == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(ev_phase1["base_points"], 0)
        self.assertIn("matches the deceptive decoy extension", ev_phase1["explanation"])

    def test_routing_pillar_scoring_unaffected_by_attachment_work(self):
        """Regression test proving attachment work does not alter routing-pillar scoring."""
        routing_anomalies = {"anomalies_detected": True, "warnings": ["loop_detected", "relay_mismatch"]}

        # 1. Attachments None
        res1 = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}}, routing_result=routing_anomalies)
        self.assertEqual(res1["pillar_scores"]["routing_transport"]["score"], 10)

        # 2. Attachments empty list
        res2 = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}, "attachments": []}, routing_result=routing_anomalies)
        self.assertEqual(res2["pillar_scores"]["routing_transport"]["score"], 10)

        # 3. Safe attachment
        res3 = calculate_email_risk(parsed_email={
            "headers": {"subject": "Test"},
            "attachments": [{"filename": "doc.pdf", "sanitized_filename": "doc.pdf", "is_dangerous_extension": False}],
        }, routing_result=routing_anomalies)
        self.assertEqual(res3["pillar_scores"]["routing_transport"]["score"], 10)

        # 4. Critical executable attachment
        res4 = calculate_email_risk(parsed_email={
            "headers": {"subject": "Test"},
            "attachments": [{"filename": "trojan.exe", "sanitized_filename": "trojan.exe", "is_dangerous_extension": True, "detected_dangerous_extension": ".exe"}],
        }, routing_result=routing_anomalies)
        self.assertEqual(res4["pillar_scores"]["routing_transport"]["score"], 10)

    def test_zero_point_forensic_evidence_preserved(self):
        """Zero-point corroborating findings are retained in evidence ledger and PDF without dropping."""
        parsed = {
            "headers": {"subject": "Document"},
            "attachments": [
                {
                    "filename": "order.pdf.exe",
                    "sanitized_filename": "order.pdf.exe",
                    "content_type": "application/pdf",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                }
            ],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        zero_ev = [e for e in risk["evidence"] if e.get("score_contribution") == 0 and e.get("pillar") == "attachment_threats"]
        self.assertTrue(len(zero_ev) >= 1)
        self.assertEqual(zero_ev[0]["id"], "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(zero_ev[0]["score_contribution"], 0)

    def test_standalone_critical_executable_floor(self):
        """Standalone .exe (score 30) is elevated by the 40-point critical floor to medium risk."""
        parsed = {
            "headers": {"subject": "Invoice"},
            "attachments": [
                {
                    "filename": "invoice.exe",
                    "sanitized_filename": "invoice.exe",
                    "content_type": "application/octet-stream",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                }
            ],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        self.assertEqual(risk["pillar_scores"]["attachment_threats"]["score"], 30)
        self.assertEqual(risk["risk_score"], 40)
        self.assertEqual(risk["risk_level"], "medium")
        self.assertTrue(risk["scoring_metadata"]["critical_floor_applied"])
        self.assertEqual(risk["scoring_metadata"]["critical_floor_adjustment"], 10)
        self.assertIn("+ critical_floor_adjustment (10)", risk["scoring_metadata"]["mathematical_reconciliation"])

    def test_dll_and_excluded_extensions_do_not_trigger_floor(self):
        """Excluded extensions (.dll) do not trigger the 40-point floor independently."""
        parsed = {
            "headers": {"subject": "Plugin"},
            "attachments": [
                {
                    "filename": "helper.dll",
                    "sanitized_filename": "helper.dll",
                    "content_type": "application/octet-stream",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".dll",
                }
            ],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        self.assertEqual(risk["pillar_scores"]["attachment_threats"]["score"], 30)
        self.assertEqual(risk["risk_score"], 30)
        self.assertEqual(risk["risk_level"], "low")
        self.assertFalse(risk["scoring_metadata"]["critical_floor_applied"])
        self.assertEqual(risk["scoring_metadata"]["critical_floor_adjustment"], 0)

    def test_scoped_mitigation_revocation(self):
        """Mitigations are revoked ONLY when critical payload or critical executable attachment is present."""
        auth_data = {"dkim": {"status": "pass", "overall_result": "pass"}}

        # Case A: Critical executable (.exe) -> revokes mitigation
        parsed_exe = {
            "headers": {"subject": "Update"},
            "attachments": [{"filename": "update.exe", "sanitized_filename": "update.exe", "is_dangerous_extension": True, "detected_dangerous_extension": ".exe"}],
        }
        risk_exe = calculate_email_risk(parsed_email=parsed_exe, auth_result=auth_data)
        self.assertTrue(risk_exe["scoring_metadata"]["mitigation_revoked_by_critical_payload"])
        self.assertEqual(risk_exe["scoring_metadata"]["mitigation_discount"], 0)
        self.assertEqual(risk_exe["risk_score"], 40)

        # Case B: Macro-enabled document (.docm) -> does NOT revoke mitigation (DKIM pass reduces score)
        parsed_macro = {
            "headers": {"subject": "Invoice"},
            "attachments": [{"filename": "invoice.docm", "sanitized_filename": "invoice.docm", "is_dangerous_extension": True, "detected_dangerous_extension": ".docm"}],
        }
        risk_macro = calculate_email_risk(parsed_email=parsed_macro, auth_result=auth_data)
        self.assertFalse(risk_macro["scoring_metadata"]["mitigation_revoked_by_critical_payload"])
        self.assertEqual(risk_macro["scoring_metadata"]["mitigation_discount"], 10)
        # Macro (25) - Mitigation (10) = 15
        self.assertEqual(risk_macro["risk_score"], 15)

    def test_floor_does_not_lower_higher_scores(self):
        """Critical floor never reduces or alters scores that are already >= 40."""
        auth_fail = {"dmarc": {"status": "fail", "policy": {"p": "reject"}}, "dkim": {"status": "fail"}}

        # Standalone .exe (30) + auth fail (35) + synergy (10) = 75
        parsed_1 = {
            "headers": {"subject": "Urgent"},
            "attachments": [{"filename": "setup.exe", "sanitized_filename": "setup.exe", "is_dangerous_extension": True, "detected_dangerous_extension": ".exe"}],
        }
        risk_1 = calculate_email_risk(parsed_email=parsed_1, auth_result=auth_fail)
        self.assertEqual(risk_1["risk_score"], 75)
        self.assertFalse(risk_1["scoring_metadata"]["critical_floor_applied"])

        # Disguised .exe (35) + auth fail (35) + synergy (10) = 80
        parsed_2 = {
            "headers": {"subject": "Urgent"},
            "attachments": [
                {
                    "filename": "setup.pdf.exe",
                    "sanitized_filename": "setup.pdf.exe",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": ".pdf.exe",
                }
            ],
        }
        risk_2 = calculate_email_risk(parsed_email=parsed_2, auth_result=auth_fail)
        self.assertEqual(risk_2["risk_score"], 80)
        self.assertFalse(risk_2["scoring_metadata"]["critical_floor_applied"])

    def test_hamilton_hare_allocation_cases(self):
        """Verify Hamilton-Hare largest remainder allocation matches exact approved examples."""
        # Example 1: 30 + 25 with budget 35 -> 19 / 16
        ev_items_1 = [
            {"id": "EV1", "dampened_points": 30},
            {"id": "EV2", "dampened_points": 25},
        ]
        capped_1, uncapped_1, alloc_1 = _attribute_pillar_budget(ev_items_1, 35)
        self.assertEqual(capped_1, 35)
        self.assertEqual(uncapped_1, 55)
        self.assertEqual(alloc_1[0]["score_contribution"], 19)
        self.assertEqual(alloc_1[1]["score_contribution"], 16)

        # Example 2: 30 + 32 + 5 with budget 35 -> 16 / 17 / 2
        ev_items_2 = [
            {"id": "EV1", "dampened_points": 30},
            {"id": "EV2", "dampened_points": 32},
            {"id": "EV3", "dampened_points": 5},
        ]
        capped_2, uncapped_2, alloc_2 = _attribute_pillar_budget(ev_items_2, 35)
        self.assertEqual(capped_2, 35)
        self.assertEqual(uncapped_2, 67)
        self.assertEqual(alloc_2[0]["score_contribution"], 16)
        self.assertEqual(alloc_2[1]["score_contribution"], 17)
        self.assertEqual(alloc_2[2]["score_contribution"], 2)

    def test_malformed_attachment_metadata_handling(self):
        """Handle missing, empty, malformed, and mixed attachment metadata according to V5 spec."""
        # 1. Missing attachments key or None -> not_evaluated
        res_missing = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}})
        self.assertEqual(res_missing["pillar_scores"]["attachment_threats"]["status"], "unusable")

        # 2. Non-list attachments value -> not_evaluated with validation warning
        res_nonlist = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}, "attachments": "not_a_list"})
        self.assertEqual(res_nonlist["pillar_scores"]["attachment_threats"]["status"], "unusable")
        self.assertTrue(any("malformed" in m["reason"] for m in res_nonlist["missing_evidence"]))

        # 3. Empty list -> no_attachments
        res_empty = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}, "attachments": []})
        self.assertEqual(res_empty["pillar_scores"]["attachment_threats"]["status"], "no_attachments")

        # 4. List of only malformed entries -> not_evaluated with warning
        res_allmal = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}, "attachments": [None, 123, "invalid"]})
        self.assertEqual(res_allmal["pillar_scores"]["attachment_threats"]["status"], "unusable")
        self.assertTrue(any("malformed" in m["reason"] for m in res_allmal["missing_evidence"]))

        # 5. Mixed valid and malformed entries -> evaluate valid, record malformed in missing_evidence
        valid_att = {"filename": "safe.pdf", "sanitized_filename": "safe.pdf", "is_dangerous_extension": False}
        res_mixed = calculate_email_risk(parsed_email={"headers": {"subject": "Test"}, "attachments": [valid_att, "corrupt"]})
        self.assertEqual(res_mixed["pillar_scores"]["attachment_threats"]["status"], "partial")
        self.assertTrue(any("could not be evaluated" in m["reason"] for m in res_mixed["missing_evidence"]))
        self.assertFalse(any(p.get("indicator") == "safe_attachment" for p in res_mixed["positive_signals"]))

    def test_partial_dictionary_keeps_valid_threat_evidence_without_clean_signal(self):
        parsed = {"headers": {"subject": "Partial"}, "attachments": [
            {"filename": "payload.exe", "sanitized_filename": "payload.exe",
             "is_dangerous_extension": True, "detected_dangerous_extension": ".exe"}
        ]}
        risk = calculate_email_risk(parsed_email=parsed)
        self.assertEqual(risk["pillar_scores"]["attachment_threats"]["status"], "partial")
        self.assertEqual(risk["pillar_scores"]["attachment_threats"]["score"], 30)
        self.assertFalse(any(p.get("indicator") == "safe_attachment" for p in risk["positive_signals"]))

    def test_contradictory_filename_and_decoy_description_do_not_corroborate_mime(self):
        parsed = {"headers": {"subject": "Mismatch"}, "attachments": [{
            "filename": "invoice.jpg.exe", "sanitized_filename": "invoice.jpg.exe",
            "content_type": "application/pdf", "is_dangerous_extension": True,
            "detected_dangerous_extension": ".exe", "has_double_extension": True,
            "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
            "is_mime_mismatch": True,
        }]}
        risk = calculate_email_risk(parsed_email=parsed)
        mismatch = next(e for e in risk["evidence"] if e.get("id") == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(mismatch["base_points"], 15)

    def test_mime_corroboration_requires_both_description_extensions_to_match(self):
        cases = (
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.scr' concealed after decoy extension '.pdf'", 15),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.exe' concealed after decoy extension '.jpg'", 15),
            ("invoice.jpg.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", 15),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".scr", True,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", 15),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", False,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", 15),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", 0),
        )
        for filename, sanitized_filename, detected_ext, has_double, description, expected_points in cases:
            with self.subTest(filename=filename, sanitized_filename=sanitized_filename, description=description):
                parsed = {"headers": {"subject": "MIME corroboration"}, "attachments": [{
                    "filename": filename,
                    "sanitized_filename": sanitized_filename,
                    "content_type": "application/pdf",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": detected_ext,
                    "has_double_extension": has_double,
                    "double_extension_detected": description,
                    "is_mime_mismatch": True,
                }]}
                risk = calculate_email_risk(parsed_email=parsed)
                mismatch = next(e for e in risk["evidence"] if e.get("id") == "ATTACHMENT_MIME_MISMATCH")
                self.assertEqual(mismatch["base_points"], expected_points)

    def test_clamp_adjustment_and_reconciliation_extreme_threat(self):
        """Extreme cumulative threat reconciliation strictly matches V5 equation."""
        parsed = {
            "headers": {"subject": "Massive Threat"},
            "attachments": [
                {
                    "filename": "trojan.pdf.exe",
                    "sanitized_filename": "trojan.pdf.exe",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": ".pdf.exe",
                }
            ],
        }
        auth_data = {"dmarc": {"status": "fail", "policy": {"p": "reject"}}, "dkim": {"status": "fail"}}
        url_data = {"total_urls": 1, "indicators": [{"id": "EXECUTABLE_PAYLOAD", "severity": "critical"}]}
        ai_data = {"verdict": "phishing", "confidence": 0.99, "model_status": "loaded"}
        routing_data = {"anomalies_detected": True, "warnings": ["loop_detected", "relay_mismatch", "boundary_inversion"]}

        risk = calculate_email_risk(
            parsed_email=parsed,
            auth_result=auth_data,
            url_result=url_data,
            ai_result=ai_data,
            routing_result=routing_data,
        )

        meta = risk["scoring_metadata"]
        # Restored routing gives 10 points (single ROUTING_TRANSPORT_ANOMALY finding)
        # Capped pillar sum = 35 (Auth) + 35 (URL) + 25 (AI) + 10 (Routing) + 35 (Attachment) = 140
        self.assertEqual(meta["capped_pillar_scores_sum"], 140)
        self.assertEqual(meta["synergy_bonus"], 10)
        self.assertEqual(meta["mitigation_discount"], 0)
        self.assertEqual(meta["pre_clamp_score"], 150)
        self.assertEqual(risk["risk_score"], 100)
        self.assertEqual(meta["clamp_adjustment"], -50)

        expected_str = "final_risk_score (100) = capped_pillar_scores_sum (140) + synergy_bonus (10) - mitigation_discount (0) + clamp_adjustment (-50)"
        self.assertEqual(meta["mathematical_reconciliation"], expected_str)

    def test_binary_synergy_bonus_invariant(self):
        """Cross-vector synergy is binary (+10): 2 active pillars -> +10, 3 active pillars -> +10, 1 -> 0."""
        # 1. One active pillar (Auth = 35) -> 0 synergy
        risk1 = calculate_email_risk(auth_result={"dmarc": {"status": "fail", "policy": {"p": "reject"}}, "dkim": {"status": "fail"}})
        self.assertEqual(risk1["scoring_metadata"]["synergy_bonus"], 0)

        # 2. Two active pillars (Auth = 35, Attachment = 30) -> 10 synergy
        parsed_att = {"headers": {"subject": "Test"}, "attachments": [{"filename": "x.exe", "sanitized_filename": "x.exe", "is_dangerous_extension": True, "detected_dangerous_extension": ".exe"}]}
        risk2 = calculate_email_risk(
            parsed_email=parsed_att,
            auth_result={"dmarc": {"status": "fail", "policy": {"p": "reject"}}, "dkim": {"status": "fail"}},
        )
        self.assertEqual(risk2["scoring_metadata"]["synergy_bonus"], 10)

        # 3. Three active pillars (Auth = 35, Attachment = 30, AI = 25) -> still 10 synergy
        risk3 = calculate_email_risk(
            parsed_email=parsed_att,
            auth_result={"dmarc": {"status": "fail", "policy": {"p": "reject"}}, "dkim": {"status": "fail"}},
            ai_result={"verdict": "phishing", "confidence": 0.99, "model_status": "loaded"},
        )
        self.assertEqual(risk3["scoring_metadata"]["synergy_bonus"], 10)

    def test_mime_decoding_defects_scoring(self):
        """Attachment with MIME decoding defects triggers mime_decoding_defects indicator."""
        parsed = {
            "headers": {"subject": "Malformed Attachment", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "payload.dat",
                    "sanitized_filename": "payload.dat",
                    "content_type": "application/octet-stream",
                    "size_bytes": 500,
                    "is_dangerous_extension": False,
                    "has_double_extension": False,
                    "is_mime_mismatch": False,
                    "decoding_defects": ["InvalidBase64CharactersDefect", "InvalidBase64LengthDefect"],
                }
            ],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        p5 = risk["pillar_scores"]["attachment_threats"]
        self.assertEqual(p5["score"], 10)
        att_ev = [e for e in risk["evidence"] if e["pillar"] == "attachment_threats"]
        self.assertEqual(len(att_ev), 1)
        self.assertEqual(att_ev[0]["indicator"], "mime_decoding_defects")

    def test_payload_decoding_error_scoring(self):
        """Attachment with payload decode error triggers payload_decode_error indicator."""
        parsed = {
            "headers": {"subject": "Corrupt Attachment", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "broken.zip",
                    "sanitized_filename": "broken.zip",
                    "content_type": "application/zip",
                    "size_bytes": 0,
                    "is_dangerous_extension": False,
                    "has_double_extension": False,
                    "is_mime_mismatch": False,
                    "payload_error": "Failed to decode base64 payload: Incorrect padding",
                }
            ],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        p5 = risk["pillar_scores"]["attachment_threats"]
        self.assertEqual(p5["score"], 10)
        att_ev = [e for e in risk["evidence"] if e["pillar"] == "attachment_threats"]
        self.assertEqual(len(att_ev), 1)
        self.assertEqual(att_ev[0]["indicator"], "payload_decode_error")

    def test_multiple_attachments_diminishing_returns(self):
        """Multiple attachments with the same threat apply diminishing returns and observe pillar cap."""
        parsed = {
            "headers": {"subject": "Multiple Malware", "from": "evil@attacker.com"},
            "attachments": [
                {
                    "filename": f"part{i}.exe",
                    "sanitized_filename": f"part{i}.exe",
                    "content_type": "application/x-msdownload",
                    "size_bytes": 1000 * i,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                }
                for i in range(1, 4)
            ],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        p5 = risk["pillar_scores"]["attachment_threats"]
        # Raw score: 30 * 3 = 90
        self.assertEqual(p5["raw_score"], 90)
        # 3 occurrences: multiplier 1.5 -> dampened: round(30 * 1.5) = 45
        self.assertEqual(p5["uncapped_dampened_score"], 45)
        # Budget cap: 35
        self.assertEqual(p5["score"], 35)
        self.assertEqual(p5["cap_reduction"], 10)

    def test_attachment_exact_reconciliation_within_bounds(self):
        """When total score <= 100, all evidence contributions sum EXACTLY to pre-floor score."""
        parsed = {
            "headers": {"subject": "Config Attachment", "from": "admin@company.com"},
            "attachments": [
                {
                    "filename": "settings.reg",
                    "sanitized_filename": "settings.reg",
                    "content_type": "text/plain",
                    "size_bytes": 12345,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".reg",
                }
            ],
        }
        # Restricted extension = 20 pts.
        risk = calculate_email_risk(parsed_email=parsed)
        p5 = risk["pillar_scores"]["attachment_threats"]
        self.assertEqual(p5["score"], 20)

        # Attachment pillar evidence sum must EXACTLY equal attachment pillar score
        att_contrib = sum(e["score_contribution"] for e in risk["evidence"] if e["pillar"] == "attachment_threats")
        self.assertEqual(att_contrib, p5["score"])

        # All evidence contributions must EXACTLY equal final risk score
        all_ev_sum = sum(e["score_contribution"] for e in risk["evidence"])
        self.assertEqual(all_ev_sum, risk["risk_score"])
        self.assertEqual(risk["risk_score"], 20)
        self.assertEqual(risk["risk_level"], "low")

    def test_attachment_synergy_with_phishing_text(self):
        """Attachment threat (>= 20 pts) does NOT synergize with uncalibrated AI alone, but synergizes with auth failure."""
        parsed = {
            "headers": {"subject": "Urgent Action Required", "from": "support@service.com"},
            "attachments": [
                {
                    "filename": "patch.bat",
                    "sanitized_filename": "patch.bat",
                    "content_type": "application/x-bat",
                    "size_bytes": 1024,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".bat",
                }
            ],
        }
        ai_data = {"verdict": "phishing", "confidence": 0.95, "model_status": "loaded"}

        risk_ai_only = calculate_email_risk(parsed_email=parsed, ai_result=ai_data)
        self.assertEqual(risk_ai_only["scoring_metadata"]["synergy_bonus"], 0)

        auth_fail = {"dkim": {"overall_result": "fail"}}
        risk = calculate_email_risk(parsed_email=parsed, auth_result=auth_fail, ai_result=ai_data)
        meta = risk["scoring_metadata"]
        self.assertEqual(meta["synergy_bonus"], 10)
        self.assertTrue(any(e["id"] == "CROSS_VECTOR_SYNERGY_BONUS" for e in risk["evidence"]))

    def test_regression_no_attachment_sample_scores_unchanged(self):
        """Regression test confirming no-attachment sample produces neutral 0 attachment score."""
        parsed = {
            "headers": {"subject": "Clean Sample", "from": "clean@example.com"},
            "attachments": [],
        }
        risk = calculate_email_risk(parsed_email=parsed)
        self.assertEqual(risk["pillar_scores"]["attachment_threats"]["score"], 0)
        self.assertEqual(risk["pillar_scores"]["attachment_threats"]["status"], "no_attachments")
        self.assertEqual(risk["risk_score"], 0)

    def test_auto_analyze_defaults_to_offline_zero_dns(self):
        """calculate_email_risk(..., auto_analyze=True) performs zero live DNS or HTTP calls by default."""
        sample_path = os.path.join(SAMPLES_DIR, "phishing_sample.eml")
        if not os.path.exists(sample_path):
            self.skipTest(f"Sample not found: {sample_path}")
        parsed = parse_email_file(sample_path)
        with open(sample_path, "rb") as fh:
            raw_bytes = fh.read()

        with patch("src.auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected DNS")), \
             patch("src.auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            risk = calculate_email_risk(email_data=parsed, raw_bytes=raw_bytes, auto_analyze=True)

        self.assertEqual(risk["analysis_status"], "completed")
        self.assertGreaterEqual(risk["risk_score"], 70)

    def test_nested_angle_brackets_cannot_bypass_display_name_spoofing_or_domain_extraction(self):
        """Nested angle brackets in From header do not hide true sender domain or brand spoofing."""
        from risk_scorer import _extract_domain, _check_display_name_spoofing

        crafted_from = '"PayPal <legit@paypal.com>" <evil@attacker-domain.example>'
        self.assertEqual(_extract_domain(crafted_from), "attacker-domain.example")
        is_spoof, brand, dom = _check_display_name_spoofing(crafted_from)
        self.assertTrue(is_spoof)
        self.assertEqual(brand, "paypal")
        self.assertEqual(dom, "attacker-domain.example")

        parsed_crafted = {
            "email_metadata": {
                "from": crafted_from,
                "return_path": "<bounce@attacker-domain.example>",
            },
            "headers": {},
            "urls": [],
            "attachments": [],
        }
        risk = calculate_email_risk(parsed_email=parsed_crafted)
        ev_ids = {e["id"] for e in risk["evidence"]}
        self.assertIn("AUTH_DISPLAY_NAME_BRAND_MISMATCH", ev_ids)

    def test_no_headers_routing_reports_no_hops_and_unavailable_geoip_records_missing_evidence(self):
        """Zero Received headers map to status 'no_hops', and unavailable GeoIP populates ip_geolocation missing_evidence."""
        no_hdr_routing = analyze_email_routing([])
        risk_no_hops = calculate_email_risk(routing_result=no_hdr_routing)
        self.assertEqual(risk_no_hops["pillar_scores"]["routing_transport"]["status"], "no_hops")
        missing_fields = {m["field"] for m in risk_no_hops["missing_evidence"]}
        self.assertIn("ip_geolocation", missing_fields)

        missing_db_routing = analyze_email_routing(
            ["from relay ([93.184.216.34]) by mx.example; Mon, 20 Oct 2026 10:00:00 +0000"],
            config={"geoip_db_path": "C:/does_not_exist/GeoLite2-City.mmdb"},
        )
        risk_miss_geo = calculate_email_risk(routing_result=missing_db_routing)
        miss_fields2 = {m["field"] for m in risk_miss_geo["missing_evidence"]}
        self.assertIn("ip_geolocation", miss_fields2)

    def test_url_198_51_100_24_documentation_ip_score_reconciliation_preserves_weights(self):
        """198.51.100.24 TEST-NET-2 URL preserves 10pt non-public base weight without labeling it ordinary private."""
        from url_analyzer import analyze_urls

        url_res = analyze_urls("http://198.51.100.24/login")
        # Module 3 standalone heuristic: HTTP(+5) + IP_HOST_DOCUMENTATION(+25) + PHISHING_KEYWORD_PRESENT(+5) = 35
        self.assertEqual(url_res["max_risk_score"], 35)
        mod3_ids = {i["id"]: i["score_contribution"] for i in url_res["results"][0]["indicators"]}
        self.assertEqual(mod3_ids["INSECURE_HTTP_SCHEME"], 5)
        self.assertEqual(mod3_ids["IP_HOST_DOCUMENTATION"], 25)
        self.assertEqual(mod3_ids["PHISHING_KEYWORD_PRESENT"], 5)

        risk = calculate_email_risk(url_result=url_res)
        url_pillar = risk["pillar_scores"]["url_threats"]
        # Five-pillar normalization preserves 5 + 10 (non-public doc IP) + 5 = 20
        self.assertEqual(url_pillar["score"], 20)
        self.assertEqual(url_pillar["uncapped_dampened_score"], 20)
        self.assertEqual(url_pillar["cap_reduction"], 0)
        ev_map = {e["id"]: e["score_contribution"] for e in risk["evidence"] if e["pillar"] == "url_threats"}
        self.assertEqual(ev_map, {
            "URL_INSECURE_HTTP_SCHEME": 5,
            "URL_IP_HOST_DOCUMENTATION": 10,
            "URL_PHISHING_KEYWORD_PRESENT": 5,
        })
        self.assertEqual(sum(ev_map.values()), url_pillar["score"])

    def test_inert_js_attachment_text_mime_terminology_and_score_preserved(self):
        """Inert .js with text/plain uses metadata-accurate wording while preserving 40-pt critical floor."""
        email_inert_js = {
            "file_metadata": {"filename": "07_inert.eml", "size_bytes": 512, "sha256": "7" * 64},
            "email_metadata": {
                "from": "sender@example.com",
                "return_path": "sender@example.com",
                "to": "user@example.com",
                "subject": "PO Update",
            },
            "headers": {},
            "urls": [],
            "attachments": [
                {
                    "filename": "PurchaseOrder_Update.js",
                    "sanitized_filename": "PurchaseOrder_Update.js",
                    "content_type": "text/plain",
                    "content_disposition": "attachment",
                    "size_bytes": 120,
                    "sha256": "a" * 64,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".js",
                    "has_double_extension": False,
                    "double_extension_detected": None,
                    "is_mime_mismatch": True,
                    "mime_mismatch_details": "Dangerous extension '.js' disguised with benign MIME type 'text/plain'",
                    "is_inline": False,
                    "content_id": None,
                    "is_nameless": False,
                    "payload_error": None,
                    "decoding_defects": [],
                }
            ],
        }
        ai_benign = {
            "model_metadata": {"model_status": "loaded"},
            "classification": {"semantic_verdict": "legitimate", "confidence": 0.99},
        }
        risk = calculate_email_risk(email_data=email_inert_js, ai_data=ai_benign)

        # Scoring formulas, pillar budgets, caps, revocation, and critical floor remain unchanged
        self.assertEqual(risk["risk_score"], 40)
        self.assertEqual(risk["risk_level"], "medium")
        att_pillar = risk["pillar_scores"]["attachment_threats"]
        self.assertEqual(att_pillar["score"], 35)
        self.assertEqual(att_pillar["uncapped_dampened_score"], 45)
        self.assertEqual(att_pillar["cap_reduction"], 10)
        meta = risk["scoring_metadata"]
        self.assertTrue(meta["mitigation_revoked_by_critical_payload"])
        self.assertEqual(meta["mitigation_discount"], 0)
        self.assertTrue(meta["critical_floor_applied"])
        self.assertEqual(meta["critical_floor_adjustment"], 5)

        ext_ev = next(e for e in risk["evidence"] if e["id"] == "ATTACHMENT_EXECUTABLE_EXTENSION")
        self.assertNotIn("Executable Attachment Payload", ext_ev["title"])
        self.assertIn("Extension Detected (.js)", ext_ev["title"])
        self.assertIn("not inspected", ext_ev["explanation"].lower())
        self.assertEqual(ext_ev["effective_contribution"], 23)

        mismatch_ev = next(e for e in risk["evidence"] if e["id"] == "ATTACHMENT_MIME_MISMATCH")
        self.assertEqual(mismatch_ev["effective_contribution"], 12)
        self.assertIn("not inspected", mismatch_ev["explanation"].lower())
        self.assertNotIn("positive security verification", risk["summary"].lower())

    def test_benign_ai_and_clean_urls_never_suppress_incomplete_checks_or_claim_verification(self):
        """Benign AI and URL heuristics are separated from crypto auth and preserve incomplete warnings."""
        auth_unverified = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "unavailable"},
            "dmarc": {"result": "indeterminate"},
        }
        url_clean = {
            "total_urls_analyzed": 1,
            "max_risk_score": 0,
            "findings": [],
            "results": [{"url": "https://example.org", "risk_score": 0, "indicators": []}],
        }
        ai_benign = {
            "model_metadata": {"model_status": "loaded"},
            "classification": {"semantic_verdict": "legitimate", "confidence": 0.99},
        }
        risk = calculate_email_risk(
            auth_result=auth_unverified,
            url_result=url_clean,
            ai_result=ai_benign,
        )

        # Mitigation points preserved (5 URL + 8 AI = 13, clamped to 0), composite score unchanged
        self.assertEqual(risk["risk_score"], 0)
        self.assertEqual(risk["risk_level"], "none")
        self.assertEqual(risk["scoring_metadata"]["mitigation_discount"], 13)
        self.assertEqual(risk["scoring_metadata"]["clamp_adjustment"], 13)

        # Separated categories: 0 crypto verifications, 2 benign heuristics
        self.assertEqual(risk["cryptographic_verifications"], [])
        self.assertEqual(
            {s["id"] for s in risk["benign_heuristics"]},
            {"AI_LEGITIMATE_CONTENT_PREDICTION", "URL_ALL_CLEAN"},
        )

        # Never claims security verification confirmed; communicates incomplete verification accurately
        self.assertNotIn("positive security verification", risk["summary"].lower())
        self.assertIn("benign heuristic", risk["summary"].lower())
        self.assertIn("unverified or missing", risk["summary"].lower())
        self.assertIn("Incomplete Verification", risk["verdict_title"])
        self.assertTrue(
            any("incomplete or skipped" in rec.lower() for rec in risk["recommended_actions"])
        )

        # Status distinction preserved for not_checked / unavailable / indeterminate without penalty
        missing_by_field = {m["field"]: m.get("status") for m in risk["missing_evidence"]}
        self.assertEqual(missing_by_field.get("spf"), "not_checked")
        self.assertEqual(missing_by_field.get("dkim"), "unavailable")
        self.assertEqual(missing_by_field.get("dmarc"), "indeterminate")

    def test_verified_dkim_and_dmarc_reported_separately_from_heuristics(self):
        """Actual DKIM and DMARC passes populate cryptographic_verifications cleanly."""
        auth_verified = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass"},
            "dmarc": {"result": "pass"},
        }
        ai_benign = {
            "model_metadata": {"model_status": "loaded"},
            "classification": {"semantic_verdict": "legitimate", "confidence": 0.95},
        }
        risk = calculate_email_risk(auth_result=auth_verified, ai_result=ai_benign)

        self.assertEqual(risk["risk_score"], 0)
        self.assertEqual(
            {s["id"] for s in risk["cryptographic_verifications"]},
            {"AUTH_DKIM_PASS", "AUTH_DMARC_PASS"},
        )
        self.assertEqual(
            {s["id"] for s in risk["benign_heuristics"]},
            {"AI_LEGITIMATE_CONTENT_PREDICTION"},
        )
        self.assertIn("2 successful authentication check(s) verified", risk["summary"])
        self.assertIn("1 benign heuristic signal(s) observed", risk["summary"])


class TestAuthStatusesAndUncertainAIScoring(unittest.TestCase):
    """Verify full 7-status auth preservation, uncertain AI handling, and From==Return-Path non-mitigation."""

    def test_all_missing_and_error_auth_statuses_remain_neutral_zero_score(self):
        for status_val in ("not_checked", "none", "error", "temperror", "permerror", "not_applicable"):
            with self.subTest(auth_status=status_val):
                risk = calculate_email_risk(
                    auth_result={
                        "spf": {"independent_result": status_val},
                        "dkim": {"overall_result": status_val},
                        "dmarc": {"result": status_val},
                    }
                )
                self.assertEqual(risk["pillar_scores"]["identity_authentication"]["score"], 0)
                self.assertEqual(risk["risk_score"], 0)

    def test_from_matching_return_path_does_not_grant_cryptographic_mitigation(self):
        risk = calculate_email_risk(
            parsed_email={
                "email_metadata": {"from": "notify@example.org", "return_path": "notify@example.org"},
                "attachments": [],
            },
            auth_result={
                "spf": {"independent_result": "not_checked"},
                "dkim": {"overall_result": "not_checked"},
                "dmarc": {"result": "not_checked"},
            },
        )
        self.assertEqual(risk["cryptographic_verifications"], [])
        self.assertEqual(risk["scoring_metadata"]["mitigation_discount"], 0)

    def test_uncertain_ai_scores_zero_and_uncorroborated_phish_capped_below_max(self):
        risk_uncertain = calculate_email_risk(
            ai_result={
                "model_metadata": {"model_status": "loaded"},
                "classification": {
                    "semantic_verdict": "uncertain",
                    "output_policy": "UNCERTAIN",
                    "confidence": 0.9989,
                    "interpretation_status": "verified_label_mapping",
                },
            }
        )
        self.assertEqual(risk_uncertain["pillar_scores"]["ai_content_analysis"]["score"], 0)
        self.assertEqual(risk_uncertain["risk_score"], 0)

        risk_uncorr = calculate_email_risk(
            ai_result={
                "model_metadata": {"model_status": "loaded"},
                "classification": {
                    "semantic_verdict": "phishing",
                    "output_policy": "PHISHING INDICATORS DETECTED",
                    "confidence": 0.99,
                    "interpretation_status": "verified_label_mapping",
                    "intent_corroboration": "model_only_uncorroborated_by_text_cues",
                },
                "intent_analysis": {"intent_corroborated": False},
            }
        )
        self.assertLessEqual(risk_uncorr["pillar_scores"]["ai_content_analysis"]["score"], 15)
        self.assertEqual(risk_uncorr["scoring_metadata"]["synergy_bonus"], 0)

    def test_positive_floor_clamp_adjustment_on_mitigated_low_evidence(self):
        """Non-empty 5-pt HTTP signal mitigated by 10-pt DKIM pass produces clamp_adjustment=+5 and final_score=0."""
        risk = calculate_email_risk(
            auth_result={"spf": {"independent_result": "not_checked"}, "dkim": {"overall_result": "pass"}, "dmarc": {"result": "not_checked"}},
            url_result={
                "total_urls_analyzed": 1,
                "max_risk_score": 5,
                "results": [{"indicators": [{"id": "INSECURE_HTTP_SCHEME", "severity": "low", "score_contribution": 5}]}],
            },
        )
        self.assertEqual(risk["risk_score"], 0)
        meta = risk["scoring_metadata"]
        self.assertEqual(meta["capped_pillar_scores_sum"], 5)
        self.assertEqual(meta["mitigation_discount"], 10)
        self.assertEqual(meta["clamp_adjustment"], 5)
        self.assertIn("clamp_adjustment (5)", meta["mathematical_reconciliation"])

    def test_brand_name_mismatch_vs_brand_in_subdomain_and_redirect_indicator_labels(self):
        """Stage 4: Ledger preserves distinct indicator labels for domain squatting vs subdomain spoof vs redirectors."""
        from url_analyzer import analyze_urls

        u = analyze_urls([
            "https://paypal.co.in/login",
            "https://paypal-login.d1234.cloudfront.net/signin",
            "https://icicidirectsuper.onelink.me/1234abcd",
        ], context={"sender_domain": "icicidirect.com"})
        risk = calculate_email_risk(url_result=u)
        ind_map = {e["id"]: e["indicator"] for e in risk["evidence"]}
        self.assertEqual(ind_map.get("URL_BRAND_NAME_MISMATCH"), "brand_name_mismatch")
        self.assertEqual(ind_map.get("URL_BRAND_SPOOFING_IN_SUBDOMAIN"), "brand_in_subdomain")
        self.assertEqual(ind_map.get("URL_THIRD_PARTY_REDIRECT_DOMAIN"), "third_party_redirect_domain")

    def test_double_percent_encoding_preserves_medium_severity_while_traversal_null_byte_stay_high(self):
        """Stage 5.3: Module 6 preserves Module 3's medium/15pt severity for DOUBLE_PERCENT_ENCODING and high/18pt for traversal/null byte."""
        from url_analyzer import analyze_urls

        enc_url = analyze_urls("https://evil.example/portal/%252e%252e/home")
        enc_ind = enc_url["results"][0]["indicators"][0]
        self.assertEqual(enc_ind["id"], "DOUBLE_PERCENT_ENCODING")
        self.assertEqual(enc_ind["severity"], "medium")
        self.assertEqual(enc_ind["score_contribution"], 15)

        risk_enc = calculate_email_risk(url_result=enc_url)
        ev_enc = [e for e in risk_enc["evidence"] if e["id"] == "URL_DOUBLE_PERCENT_ENCODING"][0]
        self.assertEqual(ev_enc["severity"], "medium")
        self.assertEqual(ev_enc["base_points"], 15)
        self.assertEqual(ev_enc["raw_points"], 15)
        self.assertEqual(ev_enc["effective_contribution"], 15)
        self.assertEqual(risk_enc["pillar_scores"]["url_threats"]["score"], 15)

        trav_null = analyze_urls(["https://evil.example/../../etc/passwd", "https://evil.example/doc.jpg%00.exe"])
        risk_tn = calculate_email_risk(url_result=trav_null)
        ev_by_id = {e["id"]: e for e in risk_tn["evidence"]}
        self.assertEqual(ev_by_id["URL_PATH_TRAVERSAL_DETECTED"]["severity"], "high")
        self.assertEqual(ev_by_id["URL_PATH_TRAVERSAL_DETECTED"]["base_points"], 18)
        self.assertEqual(ev_by_id["URL_NULL_BYTE_INJECTION"]["severity"], "high")
        self.assertEqual(ev_by_id["URL_NULL_BYTE_INJECTION"]["base_points"], 18)


if __name__ == "__main__":
    unittest.main()
