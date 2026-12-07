"""
tests/test_dashboard_pipeline.py
================================
Automated test suite for Module 8 Pipeline Orchestrator.
SIH 2026 — AI-Powered Email Threat Detection Platform

TEST SUITE INVARIANTS:
1. Zero Network Access: Tests never open outbound internet connections.
2. Safe Temp File Handling: Any temporary disk files created during testing are cleaned up.
3. Strict Contract Verification: Verifies that the returned payload contains all 6 forensic
   analysis dictionaries required for the UI, evidence ledger, and PDF report.
4. Mathematical Reconciliation: Asserts that risk score and evidence ledger reconcile.
5. Defensive Error Handling: Verifies graceful degradation on corrupt, empty, and oversized files.
"""

import os
import sys
import unittest
from unittest.mock import patch

# Ensure src/ is in sys.path
SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from dashboard_pipeline import (
    run_forensic_pipeline,
    build_dashboard_view_data,
    validate_email_input,
    extract_safe_email_preview,
    defang_content_text,
    resolve_demo_fixture_dkim_dns,
    DKIM_DEMO_FIXTURE_SHA256,
    PIPELINE_VERSION,
)

SAMPLES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "samples"))
PHISHING_SAMPLE = os.path.join(SAMPLES_DIR, "phishing_sample.eml")
MULTIPART_SAMPLE = os.path.join(SAMPLES_DIR, "multipart.eml")
PLAIN_TEXT_SAMPLE = os.path.join(SAMPLES_DIR, "plain_text.eml")
DKIM_SIGNED_SAMPLE = os.path.join(SAMPLES_DIR, "dkim_signed.eml")


def run_pipeline_with_deterministic_dns(*args, **kwargs):
    """Run the real pipeline and auth verifier with DNS responses fixed for tests."""
    from auth_verifier import verify_authentication as real_verify_authentication

    def verify_with_offline_dns(parsed_email, raw_bytes, dkim_dnsfunc=None, **v_kwargs):
        return real_verify_authentication(
            parsed_email,
            raw_bytes,
            dkim_dnsfunc=lambda name, timeout=5: None,
            dns_txt_func=lambda domain: ([], "none", "NXDOMAIN"),
        )

    with (
        patch("dashboard_pipeline.verify_authentication", side_effect=verify_with_offline_dns),
        patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS lookup")),
        patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM lookup")),
    ):
        return run_forensic_pipeline(*args, **kwargs)


class TestDashboardPipelineBasics(unittest.TestCase):
    """Test validation and contract guarantees of dashboard_pipeline."""

    def test_validate_email_input_valid_filepath(self):
        """Valid .eml file path passes validation."""
        valid, err = validate_email_input(PHISHING_SAMPLE)
        self.assertTrue(valid)
        self.assertIsNone(err)

    def test_validate_email_input_valid_bytes(self):
        """Valid bytes with .eml filename passes validation."""
        valid, err = validate_email_input(b"From: test@example.com\r\n\r\nBody", "test.eml")
        self.assertTrue(valid)
        self.assertIsNone(err)

    def test_validate_email_input_empty_bytes(self):
        """Empty bytes are rejected."""
        valid, err = validate_email_input(b"", "empty.eml")
        self.assertFalse(valid)
        self.assertIn("empty", err.lower())

    def test_validate_email_input_wrong_extension(self):
        """Non-.eml extension is rejected."""
        valid, err = validate_email_input(b"test data", "malware.exe")
        self.assertFalse(valid)
        self.assertIn(".eml", err)

    def test_validate_email_input_nonexistent_file(self):
        """Non-existent file path returns clean error."""
        valid, err = validate_email_input("samples/does_not_exist_xyz.eml")
        self.assertFalse(valid)
        self.assertIn("not found", err.lower())

    def test_validate_email_input_oversized(self):
        """Payload exceeding 25 MB is rejected."""
        oversized_bytes = b"X" * (26 * 1024 * 1024)
        valid, err = validate_email_input(oversized_bytes, "oversized.eml")
        self.assertFalse(valid)
        self.assertIn("exceeds size limit", err)


class TestDashboardPipelineExecution(unittest.TestCase):
    """Test end-to-end execution of run_forensic_pipeline on sample artifacts."""

    def test_run_pipeline_with_phishing_sample_filepath(self):
        """Execute pipeline on phishing_sample.eml by file path."""
        res = run_pipeline_with_deterministic_dns(PHISHING_SAMPLE, case_id="CASE-TEST-001")

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["case_id"], "CASE-TEST-001")
        self.assertEqual(res["filename"], "phishing_sample.eml")
        self.assertGreater(res["file_size_bytes"], 0)
        self.assertIsInstance(res["raw_bytes"], bytes)

        # Verify all 6 module dictionaries are present
        self.assertIsNotNone(res["parsed_email"])
        self.assertIsNotNone(res["auth_result"])
        self.assertIsNotNone(res["url_result"])
        self.assertIsNotNone(res["routing_result"])
        self.assertIsNotNone(res["ai_result"])
        self.assertIsNotNone(res["risk_report"])

        # Verify risk score and forensic level
        risk = res["risk_report"]
        self.assertEqual(risk["risk_score"], 85)
        self.assertEqual(risk["risk_level"], "high")

        # Verify mathematical reconciliation
        metadata = risk.get("scoring_metadata", {})
        capped_pillars = metadata.get("capped_pillar_scores_sum", 0)
        synergy = metadata.get("synergy_bonus", 0)
        mitigation = metadata.get("mitigation_discount", 0)
        expected_final = min(100, max(0, capped_pillars + synergy - mitigation))
        self.assertEqual(risk["risk_score"], expected_final)

        # Ledger contribution sum must match final score
        ledger_sum = sum(e.get("effective_contribution", 0) for e in risk.get("evidence", []))
        self.assertEqual(risk["risk_score"], ledger_sum)

        # Verify safe preview is populated
        preview = res["safe_preview"]
        self.assertIsNotNone(preview)
        self.assertIn("PayPal", preview["subject"])
        self.assertGreater(preview["url_count"], 0)

    def test_run_pipeline_with_bytes_input(self):
        """Execute pipeline on in-memory raw bytes (simulating Streamlit file upload)."""
        with open(MULTIPART_SAMPLE, "rb") as fh:
            sample_bytes = fh.read()

        res = run_pipeline_with_deterministic_dns(
            sample_bytes,
            original_filename="multipart_upload.eml",
            case_id="UPLOAD-TEST-999",
        )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["filename"], "multipart_upload.eml")
        self.assertEqual(res["file_size_bytes"], len(sample_bytes))
        self.assertEqual(res["raw_bytes"], sample_bytes)
        self.assertIsNotNone(res["parsed_email"])
        self.assertIsNotNone(res["risk_report"])

    def test_run_pipeline_with_corrupt_file_returns_clean_error(self):
        """Corrupt or non-existent file returns clean error dict without throwing unhandled exceptions."""
        res = run_forensic_pipeline("non_existent_file.eml")
        self.assertEqual(res["status"], "error")
        self.assertGreater(len(res["errors"]), 0)
        self.assertIsNone(res["risk_report"])

    def test_defang_content_text(self):
        """Verify that defang_content_text neutralizes active web URLs."""
        text = "Please verify your account at https://phishing.evil-site.com/login now!"
        defanged = defang_content_text(text)
        self.assertNotIn("https://", defanged)
        self.assertIn("hxxps://", defanged)
        self.assertIn("[.]", defanged)

    def test_extract_safe_email_preview_handles_malformed_input(self):
        """Verify preview extractor handles None or malformed dictionaries gracefully."""
        preview = extract_safe_email_preview({})
        self.assertEqual(preview["subject"], "(No metadata)")
        self.assertEqual(preview["from"], "(Unknown)")

    @patch("dashboard_pipeline.verify_authentication")
    def test_pipeline_resilience_to_downstream_module_exception(self, mock_auth):
        """If an individual analysis module raises an exception, the pipeline records it and continues."""
        mock_auth.side_effect = RuntimeError("Simulated DNS failure during auth check")

        res = run_forensic_pipeline(PLAIN_TEXT_SAMPLE)

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["auth_result"]["overall_result"], "error")
        self.assertTrue(any("Simulated DNS failure" in err for err in res["errors"]))
        # Downstream risk scorer still ran
        self.assertIsNotNone(res["risk_report"])


class TestDashboardPipelineDKIMFixture(unittest.TestCase):
    """Regression tests for scoped offline DKIM demo fixture resolution."""

    def setUp(self):
        with open(DKIM_SIGNED_SAMPLE, "rb") as fh:
            self.fixture_bytes = fh.read()

    def test_exact_fixture_passes_dkim_in_pipeline(self):
        """The exact bundled samples/dkim_signed.eml passes DKIM verification through the pipeline."""
        from auth_verifier import verify_authentication as real_verify_authentication

        def verify_with_deterministic_dmarc(parsed_email, raw_bytes, dkim_dnsfunc=None, **v_kwargs):
            def offline_dns(domain):
                if domain == "_dmarc.example.com":
                    return ["v=DMARC1; p=none"], "retrieved", None
                return [], "none", "NXDOMAIN"

            return real_verify_authentication(
                parsed_email,
                raw_bytes,
                dkim_dnsfunc=dkim_dnsfunc,
                dns_txt_func=offline_dns,
            )

        with patch("dashboard_pipeline.verify_authentication", side_effect=verify_with_deterministic_dmarc):
            res = run_forensic_pipeline(DKIM_SIGNED_SAMPLE)
        self.assertEqual(res["status"], "success")
        self.assertIsNotNone(res["auth_result"])
        dkim_res = res["auth_result"]["dkim"]
        self.assertEqual(dkim_res["overall_result"], "pass")
        self.assertEqual(len(dkim_res["signatures"]), 1)
        sig = dkim_res["signatures"][0]
        self.assertEqual(sig["result"], "pass")
        self.assertEqual(sig["domain"], "example.com")
        self.assertEqual(sig["selector"], "test2026")
        self.assertTrue(sig["public_key_retrieved"])
        self.assertIsNone(sig["error"])
        # Overall auth passes via DKIM alignment
        self.assertEqual(res["auth_result"]["overall_result"], "pass")

    def test_modified_fixture_denied_local_demo_key(self):
        """A modified email using the same domain/selector is refused the local key."""
        # Tamper 1 byte in the body
        tampered_bytes = self.fixture_bytes.replace(b"This is a DKIM-signed", b"This is a TAMPERED-bytes")
        # Resolver check fails
        resolver = resolve_demo_fixture_dkim_dns(tampered_bytes)
        self.assertIsNone(resolver)

        # Pipeline runs the real verifier with deterministic no-key DNS responses.
        res = run_pipeline_with_deterministic_dns(
            tampered_bytes, original_filename="tampered_dkim.eml"
        )
        self.assertEqual(res["status"], "success")
        self.assertIsNotNone(res["auth_result"])
        dkim_res = res["auth_result"]["dkim"]
        self.assertNotEqual(dkim_res["overall_result"], "pass")
        self.assertEqual(dkim_res["overall_result"], "permerror")
        self.assertFalse(dkim_res["signatures"][0]["public_key_retrieved"])

    def test_ordinary_email_uses_existing_dns_path(self):
        """Ordinary emails (not matching fixture SHA-256) never trigger the demo resolver."""
        with open(PLAIN_TEXT_SAMPLE, "rb") as fh:
            plain_bytes = fh.read()
        self.assertIsNone(resolve_demo_fixture_dkim_dns(plain_bytes))

        with open(PHISHING_SAMPLE, "rb") as fh:
            phishing_bytes = fh.read()
        self.assertIsNone(resolve_demo_fixture_dkim_dns(phishing_bytes))

    def test_missing_mock_file_fails_explicitly(self):
        """Missing mock key file raises FileNotFoundError and fails closed with permerror."""
        from auth_verifier import verify_authentication
        from email_parser import parse_email_file

        parsed = parse_email_file(DKIM_SIGNED_SAMPLE)
        broken_resolver = resolve_demo_fixture_dkim_dns(
            self.fixture_bytes, mock_file_path=os.path.join(SAMPLES_DIR, "nonexistent_mock.txt")
        )
        self.assertIsNotNone(broken_resolver)

        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS lookup")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM lookup")):
            res = verify_authentication(parsed, self.fixture_bytes, dkim_dnsfunc=broken_resolver)
        self.assertEqual(res["dkim"]["overall_result"], "permerror")
        sig = res["dkim"]["signatures"][0]
        self.assertEqual(sig["result"], "permerror")
        self.assertFalse(sig["public_key_retrieved"])
        self.assertIn("not found", sig["error"].lower())

    def test_malformed_mock_data_fails_explicitly(self):
        """Malformed mock key data raises ValueError and fails closed with permerror."""
        from auth_verifier import verify_authentication
        from email_parser import parse_email_file

        parsed = parse_email_file(DKIM_SIGNED_SAMPLE)
        # Point to a file without v=DKIM1 / p= tags
        corrupt_resolver = resolve_demo_fixture_dkim_dns(
            self.fixture_bytes, mock_file_path=PLAIN_TEXT_SAMPLE
        )
        self.assertIsNotNone(corrupt_resolver)

        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS lookup")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM lookup")):
            res = verify_authentication(parsed, self.fixture_bytes, dkim_dnsfunc=corrupt_resolver)
        self.assertEqual(res["dkim"]["overall_result"], "permerror")
        sig = res["dkim"]["signatures"][0]
        self.assertEqual(sig["result"], "permerror")
        self.assertFalse(sig["public_key_retrieved"])
        self.assertIn("malformed", sig["error"].lower())


class TestStage1HybridAndAIIntegration(unittest.TestCase):
    """Regression tests for Stage 1 offline-first hybrid defaults and full email AI input."""

    def test_pipeline_default_offline_makes_zero_dns_or_http_calls(self):
        """Default run_forensic_pipeline performs zero live DNS or HuggingFace HTTP requests."""
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            res = run_forensic_pipeline(PHISHING_SAMPLE, case_id="CASE-OFFLINE-DEFAULT")

        self.assertEqual(res["status"], "success")
        self.assertFalse(res["pipeline_metadata"]["allow_live_dns"])
        self.assertFalse(res["pipeline_metadata"]["allow_model_download"])
        self.assertEqual(res["auth_result"]["spf"]["dns_policy"]["lookup_result"], "not_checked")
        self.assertEqual(res["auth_result"]["dmarc"]["result"], "not_checked")
        self.assertTrue(res["ai_result"]["model_metadata"]["local_files_only"])

    def test_pipeline_passes_subject_and_html_only_to_ai_without_attachments(self):
        """Pipeline passes full parsed_email (Subject + HTML-only fallback) to analyze_email_text."""
        html_only_eml = (
            b"From: Billing <billing@example.com>\r\n"
            b"To: user@example.org\r\n"
            b"Subject: URGENT Account Verification Required\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n"
            b"--B1\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body><script>bad()</script><p>Confirm password immediately.</p></body></html>\r\n"
            b"--B1\r\n"
            b"Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r\n"
            b"Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\n"
            b"MZ_FAKE_PAYLOAD_BYTES\r\n"
            b"--B1--\r\n"
        )
        captured_inputs = []
        from ai_text_analyzer import analyze_email_text as real_analyze_ai

        def spy_ai(email_data, config=None):
            captured_inputs.append((email_data, config))
            return real_analyze_ai(
                email_data,
                config={
                    **(config or {}),
                    "custom_classifier": lambda txt: {
                        "predicted_index": 1,
                        "raw_label": "LABEL_1",
                        "confidence": 0.92,
                        "probabilities": {"LABEL_0": 0.08, "LABEL_1": 0.92},
                        "is_truncated": False,
                    },
                },
            )

        with patch("dashboard_pipeline.analyze_email_text", side_effect=spy_ai), \
             patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")):
            res = run_forensic_pipeline(html_only_eml, original_filename="html_att.eml")

        self.assertEqual(res["status"], "success")
        self.assertEqual(len(captured_inputs), 1)
        passed_obj, passed_cfg = captured_inputs[0]
        self.assertIsInstance(passed_obj, dict)
        self.assertTrue(passed_cfg["local_files_only"])
        self.assertEqual(res["ai_result"]["text_extracted"]["subject"], "URGENT Account Verification Required")
        self.assertEqual(res["ai_result"]["text_extracted"]["text_source"], "html_stripped")
        self.assertIn("Confirm password immediately.", res["ai_result"]["text_extracted"]["body_preview"])
        self.assertNotIn("MZ_FAKE_PAYLOAD_BYTES", res["ai_result"]["text_extracted"]["body_preview"])

    def test_pipeline_forwards_explicit_opt_in_flags(self):
        """Explicit allow_live_dns and allow_model_download flags reach auth_verifier and ai_text_analyzer."""
        seen_auth_kwargs = []
        seen_ai_cfg = []

        def fake_auth(parsed_email, raw_bytes=b"", **kwargs):
            seen_auth_kwargs.append(kwargs)
            return {
                "overall_result": "not_checked",
                "spf": {"independent_result": "not_checked", "dns_policy": {"lookup_result": "not_checked"}},
                "dkim": {"overall_result": "none", "signatures": []},
                "dmarc": {"result": "not_checked", "dns_lookup": {"lookup_result": "not_checked"}},
                "warnings": [],
            }

        def fake_ai(email_data, config=None):
            seen_ai_cfg.append(config)
            return {
                "analysis_status": "unavailable",
                "classification": {"semantic_verdict": "unknown", "confidence": None},
                "model_metadata": {"model_status": "unavailable", "local_files_only": False},
                "warnings": [],
            }

        with patch("dashboard_pipeline.verify_authentication", side_effect=fake_auth), \
             patch("dashboard_pipeline.analyze_email_text", side_effect=fake_ai):
            res = run_forensic_pipeline(
                PLAIN_TEXT_SAMPLE,
                allow_live_dns=True,
                allow_model_download=True,
            )

        self.assertEqual(res["status"], "success")
        self.assertTrue(seen_auth_kwargs[0]["allow_live_dns"])
        self.assertFalse(seen_ai_cfg[0]["local_files_only"])
        self.assertTrue(seen_ai_cfg[0]["allow_model_download"])
        self.assertTrue(res["pipeline_metadata"]["allow_live_dns"])
        self.assertTrue(res["pipeline_metadata"]["allow_model_download"])

    def test_demo_resolver_blocks_other_selectors_when_live_dns_disabled(self):
        """Demo DKIM resolver never calls dkim.get_txt for unknown selectors when allow_live_dns=False."""
        with open(DKIM_SIGNED_SAMPLE, "rb") as fh:
            raw = fh.read()
        resolver = resolve_demo_fixture_dkim_dns(raw, allow_live_dns=False)
        self.assertIsNotNone(resolver)
        with patch("dkim.get_txt", side_effect=AssertionError("Should not call dkim.get_txt")):
            self.assertIsNone(resolver(b"other._domainkey.example.com", 5.0))

    def test_recommended_actions_consistent_across_normal_and_fallback_paths(self):
        """Normal and risk-scorer fallback pipeline outputs standardize on 'recommended_actions' for UI and PDF."""
        from dashboard_pipeline import build_dashboard_view_data

        normal_res = run_pipeline_with_deterministic_dns(PHISHING_SAMPLE)
        self.assertIn("recommended_actions", normal_res["risk_report"])
        self.assertNotIn("recommendations", normal_res["risk_report"])
        normal_view = build_dashboard_view_data(normal_res)
        self.assertEqual(normal_view["recommended_actions"], normal_res["risk_report"]["recommended_actions"])
        self.assertGreater(len(normal_view["recommended_actions"]), 0)

        with patch("dashboard_pipeline.calculate_email_risk", side_effect=RuntimeError("Scorer crash")), \
             patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")):
            fallback_res = run_forensic_pipeline(PLAIN_TEXT_SAMPLE)

        self.assertEqual(fallback_res["status"], "success")
        self.assertIn("recommended_actions", fallback_res["risk_report"])
        self.assertNotIn("recommendations", fallback_res["risk_report"])
        self.assertEqual(fallback_res["risk_report"]["recommended_actions"], ["Investigate email parsing errors."])
        fallback_view = build_dashboard_view_data(fallback_res)
        self.assertEqual(fallback_view["recommended_actions"], ["Investigate email parsing errors."])

    def test_fatal_parse_error_aborts_pipeline_with_error_status(self):
        """Fatal parser errors with empty raw_headers abort cleanly with status='error'."""
        with patch("dashboard_pipeline.parse_email_file") as mock_parse:
            mock_parse.return_value = {
                "headers": {"raw_headers": []},
                "email_metadata": {},
                "received_headers": [],
                "urls": [],
                "attachments": [],
                "errors": ["Corrupt message framing error"],
                "parse_warnings": [],
            }
            res = run_forensic_pipeline(b"corrupt", original_filename="bad.eml")

        self.assertEqual(res["status"], "error")
        self.assertIsNone(res["risk_report"])
        self.assertIn("Corrupt message framing error", res["errors"])

    def test_pipeline_forwards_trusted_hosts_geoip_and_surfaces_anomalies_and_reply_to(self):
        """Pipeline accepts optional trusted_hosts/geoip_db_path, strips scripts in HTML preview, and exposes Reply-To."""
        from dashboard_pipeline import build_dashboard_view_data, extract_safe_email_preview

        crafted_eml = (
            b"From: \"Bank Alert\" <alert@evil.example>\r\n"
            b"Reply-To: collect@other-evil.example\r\n"
            b"To: user@victim.example\r\n"
            b"Subject: Urgent check https://evil.example/login\r\n"
            b"Received: from relay1 ([10.0.0.5]) by mx.victim.example; Mon, 20 Oct 2026 10:05:00 +0000\r\n"
            b"Received: from edge ([93.184.216.34]) by relay1; Mon, 20 Oct 2026 10:00:00 +0000\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><style>.a{color:red}</style><body><script>evilCode()</script><p>Verify account now.</p></body></html>\r\n"
        )
        res = run_pipeline_with_deterministic_dns(
            crafted_eml,
            original_filename="crafted.eml",
            trusted_hosts=["mx.victim.example"],
            geoip_db_path="C:/missing/GeoLite2-City.mmdb",
        )
        self.assertEqual(res["status"], "success")
        self.assertTrue(res["pipeline_metadata"]["trusted_hosts_configured"])
        self.assertTrue(res["pipeline_metadata"]["geoip_db_configured"])
        self.assertEqual(res["safe_preview"]["reply_to"], "collect@other-evil.example")
        self.assertNotIn("evilCode", res["safe_preview"]["body_preview"])
        self.assertIn("Verify account now.", res["safe_preview"]["body_preview"])
        self.assertEqual(res["routing_result"]["hops"][0]["trust_label"], "verified_by_configured_source")
        self.assertEqual(res["routing_result"]["geolocation_summary"]["provider_used"], "OfflineGeoIPProvider (unavailable)")

        view = build_dashboard_view_data(res)
        self.assertEqual(view["hop_rows"][0]["Trust Label"], "verified_by_configured_source")
        self.assertIn("Anomalies", view["hop_rows"][0])


class TestDashboardPipelineBECIntegration(unittest.TestCase):
    """Phase 4B-2 tests for orthogonal BEC integration inside run_forensic_pipeline."""

    REQUIRED_BEC_KEYS = {
        "analysis_status",
        "bec_risk_level",
        "detected_patterns",
        "rule_evaluations",
        "triggered_rules",
        "corroborated_evidence",
        "identity_observations",
        "contextual_modifiers",
        "escalation_recommended",
        "limitations",
    }

    def test_genuine_gift_card_bec_sample_and_low_composite_escalation_separation(self):
        """Gift-card BEC sets bec_risk_level='high' & escalation_recommended=True even when composite score is LOW/NONE."""
        gift_card_eml = (
            b"From: \"CEO Robert Mercer\" <ceo.private99@acme.example>\r\n"
            b"Reply-To: \"Gift Desk\" <collector.task88@gmail.com>\r\n"
            b"To: finance@acme.example\r\n"
            b"Subject: Quick discreet favor\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Are you at your desk right now? Buy 5 Apple gift cards ASAP and email me photos of the codes.\r\n"
            b"Keep this strictly confidential between us.\r\n"
        )
        # Stub AI unavailable so composite score stays 0/100 (NONE/LOW) with zero URLs/attachments
        unavailable_ai = {
            "analysis_status": "unavailable",
            "model_metadata": {"model_status": "unavailable", "local_files_only": True},
            "classification": {"semantic_verdict": "unknown", "confidence": None},
            "warnings": ["offline test stub"],
        }
        with patch("dashboard_pipeline.analyze_email_text", return_value=unavailable_ai):
            res = run_pipeline_with_deterministic_dns(gift_card_eml, original_filename="gift_bec.eml")

        self.assertEqual(res["status"], "success")
        self.assertIn("bec_analyzer", res["pipeline_metadata"]["modules_executed"])
        bec = res["bec_analysis"]
        self.assertIsInstance(bec, dict)
        self.assertTrue(self.REQUIRED_BEC_KEYS.issubset(set(bec.keys())))
        self.assertEqual(bec["analysis_status"], "completed")
        self.assertEqual(bec["bec_risk_level"], "high")
        self.assertTrue(bec["escalation_recommended"])
        self.assertIn("gift_card_scam", bec["detected_patterns"])

        # BEC escalation remains separate: composite risk score stays LOW/NONE and budgets untouched
        self.assertLessEqual(res["risk_report"]["risk_score"], 25)
        # Raw email addresses & local-parts are not leaked in bec_analysis observations
        import json
        bec_json = json.dumps(bec)
        self.assertNotIn("ceo.private99", bec_json)
        self.assertNotIn("collector.task88", bec_json)
        self.assertNotIn("subscore", bec)

    def test_payment_diversion_sample_in_pipeline(self):
        """Vendor payment diversion + thread hijack + Reply-To divergence detected in pipeline output."""
        pay_eml = (
            b"From: \"Vendor AR\" <ar@supplier.example>\r\n"
            b"Reply-To: <ar-desk@supplier-pay.example>\r\n"
            b"To: ap@acme.example\r\n"
            b"Subject: Re: Invoice 9912 Wire Instructions\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"We changed our bank account 123456789012 due to audit. Redirect today's ACH payment to our new beneficiary.\r\n"
        )
        res = run_pipeline_with_deterministic_dns(pay_eml, original_filename="pay_div.eml")
        self.assertEqual(res["status"], "success")
        bec = res["bec_analysis"]
        self.assertEqual(bec["bec_risk_level"], "high")
        self.assertTrue(bec["escalation_recommended"])
        self.assertIn("payment_diversion", bec["detected_patterns"])
        import json
        bec_json = json.dumps(bec)
        self.assertNotIn("123456789012", bec_json)
        self.assertIn("[REDACTED-DIGITS]", bec_json)

    def test_benign_ordinary_email_has_none_bec_and_no_escalation(self):
        """Normal internal correspondence produces bec_risk_level='none' and escalation_recommended=False."""
        res = run_pipeline_with_deterministic_dns(PLAIN_TEXT_SAMPLE)
        self.assertEqual(res["status"], "success")
        bec = res["bec_analysis"]
        self.assertTrue(self.REQUIRED_BEC_KEYS.issubset(set(bec.keys())))
        self.assertEqual(bec["analysis_status"], "completed")
        self.assertEqual(bec["bec_risk_level"], "none")
        self.assertFalse(bec["escalation_recommended"])
        self.assertEqual(bec["detected_patterns"], [])

    def test_legitimate_external_executive_with_separate_reply_to(self):
        """External partner CEO with benign separate Reply-To stays 'none' even when trusted_org_domains set."""
        ext_exec_eml = (
            b"From: \"CEO Jane\" <jane@partnerco.example>\r\n"
            b"Reply-To: events@partnerco-events.example\r\n"
            b"To: bob@acme.example\r\n"
            b"Subject: Annual Summit Invite\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Join our annual industry tech summit next month!\r\n"
        )
        res = run_pipeline_with_deterministic_dns(
            ext_exec_eml,
            original_filename="ext_exec.eml",
            trusted_org_domains=["acme.example"],
        )
        bec = res["bec_analysis"]
        self.assertEqual(bec["bec_risk_level"], "none")
        self.assertFalse(bec["escalation_recommended"])
        self.assertEqual(bec["identity_observations"]["configured_trusted_org_domains"], ["acme.example"])
        self.assertTrue(res["pipeline_metadata"]["trusted_org_domains_configured"])

    def test_lookalike_sender_benign_content_respects_explicit_trusted_org_domains_only(self):
        """To/Cc domains are never promoted to trusted_org_domains; only explicit config triggers uncorroborated lookalike."""
        look_eml = (
            b"From: \"Billing\" <ap@n0rthstar.example>\r\n"
            b"To: finance@northstar.example\r\n"
            b"Subject: Monthly summary\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Please find our monthly service summary attached.\r\n"
        )
        # Without explicit trusted_org_domains -> NONE, never inferred from To: northstar.example
        res_unconf = run_pipeline_with_deterministic_dns(look_eml, original_filename="look_unconf.eml")
        self.assertEqual(res_unconf["bec_analysis"]["bec_risk_level"], "none")
        self.assertFalse(res_unconf["bec_analysis"]["escalation_recommended"])
        self.assertEqual(res_unconf["bec_analysis"]["identity_observations"]["configured_trusted_org_domains"], [])
        self.assertFalse(res_unconf["pipeline_metadata"]["trusted_org_domains_configured"])

        # With explicit trusted_org_domains=["northstar.example"] -> detected at MEDIUM (not HIGH)
        res_conf = run_pipeline_with_deterministic_dns(
            look_eml,
            original_filename="look_conf.eml",
            trusted_org_domains=["northstar.example"],
        )
        self.assertEqual(res_conf["bec_analysis"]["bec_risk_level"], "medium")
        self.assertIn(
            "BEC_LOOKALIKE_SENDER_DOMAIN",
            {r["rule_id"] for r in res_conf["bec_analysis"]["triggered_rules"]},
        )

    def test_bec_exception_and_malformed_return_never_crash_or_claim_safe(self):
        """BEC failure sets explicit 'unavailable' status/level (never 'none') while preserving ordinary analysis."""
        with patch("dashboard_pipeline.analyze_bec_indicators", side_effect=RuntimeError("Simulated BEC crash")):
            res_exc = run_pipeline_with_deterministic_dns(PHISHING_SAMPLE, case_id="CASE-BEC-ERR")

        self.assertEqual(res_exc["status"], "success")
        self.assertEqual(res_exc["risk_report"]["risk_score"], 85)
        self.assertNotIn("bec_analyzer", res_exc["pipeline_metadata"]["modules_executed"])
        self.assertTrue(any("BEC analyzer encountered an internal error" in e for e in res_exc["errors"]))
        bec = res_exc["bec_analysis"]
        self.assertEqual(bec["analysis_status"], "unavailable")
        self.assertNotEqual(bec["bec_risk_level"], "none")
        self.assertEqual(bec["bec_risk_level"], "unavailable")
        self.assertTrue(any("does NOT indicate this message is safe" in l for l in bec["limitations"]))

        # Malformed non-dict return is also flagged as unavailable, never 'none'
        with patch("dashboard_pipeline.analyze_bec_indicators", return_value="invalid-payload"):
            res_bad = run_pipeline_with_deterministic_dns(PLAIN_TEXT_SAMPLE)
        self.assertEqual(res_bad["status"], "success")
        self.assertEqual(res_bad["bec_analysis"]["analysis_status"], "unavailable")
        self.assertEqual(res_bad["bec_analysis"]["bec_risk_level"], "unavailable")

    def test_malformed_optional_bec_config_handled_with_warnings(self):
        """Malformed trusted_org_domains or bec_config degrades safely with warnings without crashing."""
        res = run_pipeline_with_deterministic_dns(
            PLAIN_TEXT_SAMPLE,
            trusted_org_domains=12345,  # type: ignore[arg-type]
            bec_config="invalid-config",  # type: ignore[arg-type]
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["bec_analysis"]["analysis_status"], "completed")
        self.assertFalse(res["pipeline_metadata"]["trusted_org_domains_configured"])
        warn_text = " ".join(res["warnings"]).lower()
        self.assertIn("bec_config", warn_text)
        self.assertIn("trusted_org_domains", warn_text)

    def test_same_parsed_email_reused_without_reparsing_and_scoring_invariant(self):
        """Pipeline parses once, forwards exact parsed_email to BEC, and preserves 5-pillar scores & formulas."""
        from email_parser import parse_email_file as real_parse

        captured_args = []
        from bec_analyzer import analyze_bec_indicators as real_bec

        def spy_bec(parsed_obj, config=None):
            captured_args.append((parsed_obj, config))
            return real_bec(parsed_obj, config=config)

        with patch("dashboard_pipeline.parse_email_file", wraps=real_parse) as mock_parse, \
             patch("dashboard_pipeline.analyze_bec_indicators", side_effect=spy_bec):
            res_normal = run_pipeline_with_deterministic_dns(PHISHING_SAMPLE)

        with patch("dashboard_pipeline.analyze_bec_indicators", side_effect=RuntimeError("Disabled")):
            res_no_bec = run_pipeline_with_deterministic_dns(PHISHING_SAMPLE)

        # Single parse only, exact parsed_email object identity reused
        self.assertEqual(mock_parse.call_count, 1)
        self.assertEqual(len(captured_args), 1)
        self.assertIs(captured_args[0][0], res_normal["parsed_email"])

        # Five-pillar composite score, pillar budgets, and reconciliation are 100% invariant
        self.assertEqual(res_normal["risk_report"]["risk_score"], res_no_bec["risk_report"]["risk_score"])
        self.assertEqual(res_normal["risk_report"]["risk_level"], res_no_bec["risk_report"]["risk_level"])
        self.assertEqual(
            res_normal["risk_report"]["scoring_metadata"]["mathematical_reconciliation"],
            res_no_bec["risk_report"]["scoring_metadata"]["mathematical_reconciliation"],
        )
        expected_caps = {
            "identity_authentication": 35,
            "url_threats": 35,
            "ai_content_analysis": 25,
            "routing_transport": 15,
            "attachment_threats": 35,
        }
        actual_caps = {
            k: v["max_possible"] for k, v in res_normal["risk_report"]["pillar_scores"].items()
        }
        self.assertEqual(actual_caps, expected_caps)


class TestBalancedLegitimateAndMaliciousCorpus(unittest.TestCase):
    """Section 10 end-to-end balanced corpus regression tests across pipeline, dashboard view, ledger, and PDF."""

    @staticmethod
    def _build_eml(from_hdr: str, subject: str, body: str, *, html_body: str | None = None, reply_to: str | None = None, return_path: str | None = None) -> bytes:
        hdrs = [
            f"From: {from_hdr}",
            f"To: recipient@acme.example",
            f"Subject: {subject}",
            "Date: Sun, 06 Dec 2026 12:00:00 +0000",
            "Message-ID: <corpus-test@acme.example>",
            "MIME-Version: 1.0",
        ]
        if reply_to:
            hdrs.insert(1, f"Reply-To: {reply_to}")
        if return_path:
            hdrs.insert(0, f"Return-Path: <{return_path}>")
        if html_body:
            b = "CORPUS_MIME_BOUNDARY"
            hdrs.append(f'Content-Type: multipart/alternative; boundary="{b}"')
            raw = "\r\n".join(hdrs) + f"\r\n\r\n--{b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n--{b}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html_body}\r\n--{b}--\r\n"
            return raw.encode("utf-8")
        hdrs.append("Content-Type: text/plain; charset=utf-8")
        return ("\r\n".join(hdrs) + "\r\n\r\n" + body + "\r\n").encode("utf-8")

    def test_icici_demat_and_google_fonts_worst_case_label1_stays_low_with_pdf_dashboard_parity(self):
        """Reproduce exact Demat + Google Fonts scenario under worst-case LABEL_1 (0.9989) without hardcoding exceptions."""
        import tempfile
        from report_generator import generate_forensic_pdf

        demat_html = (
            '<html><head><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400&display=swap"></head>'
            '<body><img src="https://www.assets.icici.bank.in/assets/banner.png" />'
            '<p>Dear Customer, Your monthly Demat account charge statement for DP ID 123456 is ready. '
            'Total monthly charges: Rs 59.00. No action is required. '
            'View font asset at https://fonts.gstatic.com/s/inter/v1/font.woff2</p>'
            '<p>Never share your OTP, PIN, or password with anyone.</p></body></html>'
        )
        eml = self._build_eml(
            '"ICICI Bank" <customernotification@icici.bank.in>',
            "Monthly Demat Account Charge Statement",
            "Dear Customer, Your monthly Demat account charge statement for DP ID 123456 is ready. Total monthly charges: Rs 59.00. No action is required. Never share your OTP, PIN, or password with anyone.",
            html_body=demat_html,
            return_path="customernotification@icici.bank.in",
        )

        # Simulate worst-case model checkpoint emitting LABEL_1 (99.89%) on financial text
        worst_case_loader = lambda **kw: ("tok", "mod", "loaded", None)
        with patch("ai_text_analyzer.load_model_and_tokenizer", side_effect=worst_case_loader), \
             patch("ai_text_analyzer.run_model_inference", return_value={
                 "predicted_index": 1,
                 "raw_label": "LABEL_1",
                 "confidence": 0.9989,
                 "probabilities": {"LABEL_0": 0.0011, "LABEL_1": 0.9989},
                 "is_truncated": False,
                 "token_count": 48,
             }):
            res = run_forensic_pipeline(eml, allow_live_dns=False)

        risk = res["risk_report"]
        ai = res["ai_result"]
        urls = res["url_result"]
        dash = build_dashboard_view_data(res)

        self.assertLessEqual(risk["risk_score"], 19)
        self.assertEqual(risk["pillar_scores"]["url_threats"]["score"], 0)
        self.assertEqual(risk["pillar_scores"]["ai_content_analysis"]["score"], 0)
        self.assertEqual(risk["scoring_metadata"]["synergy_bonus"], 0)
        self.assertEqual(ai["output_policy"], "UNCERTAIN")
        self.assertEqual(res["bec_analysis"]["bec_risk_level"], "none")
        for u in urls["results"]:
            self.assertFalse(any("BRAND" in ind["id"] for ind in u["indicators"]))

        # Verify PDF and Dashboard agree identically
        with tempfile.TemporaryDirectory() as tmpd:
            pdf_out = os.path.join(tmpd, "demat_repaired.pdf")
            pdf_res = generate_forensic_pdf(
                email_data=res["parsed_email"],
                auth_data=res["auth_result"],
                url_data=res["url_result"],
                routing_data=res["routing_result"],
                ai_data=res["ai_result"],
                bec_data=res["bec_analysis"],
                risk_data=risk,
                output_path=pdf_out,
                case_id="CORPUS-DEMAT-01",
            )
            self.assertEqual(pdf_res["status"], "success")
            self.assertEqual(pdf_res["risk_score"], risk["risk_score"])
            self.assertTrue(dash["score_equation"].endswith(f"= {risk['risk_score']}"))

    def test_legitimate_email_corpus_low_risk_and_non_malicious(self):
        """Balanced benign categories (banking, uni, job, orders, receipts, newsletters, CDN, PDF) stay <= 19."""
        benign_cases = [
            ("gmail_personal", '"Alex" <alex.user@gmail.com>', "Weekend brunch", "Hey, are we still meeting at 11 AM Saturday?"),
            ("other_bank", '"HDFC Bank Alerts" <alerts@hdfc.bank.in>', "Monthly Account Statement", "Your monthly account statement is available. No action is required."),
            ("university", '"Registrar Office" <registrar@university.edu.example>', "Semester Schedule", "Notice: updated examination timetable posted on the student portal https://portal.university.edu.example/schedule"),
            ("job_update", '"HR Recruiting" <careers@partnercorp.example>', "Application Update", "Thank you for applying for the Software Intern role. Interview schedule follows."),
            ("payment_receipt", '"Store Billing" <receipts@merchant.example>', "Payment Receipt #8821", "Thank you for your payment. Your payment receipt is ready for your records."),
            ("routine_invoice", '"Vendor AP" <billing@vendor.example>', "Invoice #402 Summary", "Monthly SaaS invoice summary attached for your records."),
            ("order_conf", '"Shop Orders" <orders@retail.example>', "Order Confirmation #199", "Order confirmation: your parcel will arrive Thursday. Track at https://retail.example/orders/199"),
            ("pwd_reset_info", '"Account Notice" <noreply@service.example>', "Password reset confirmation", "You requested a password reset. If this was you, ignore this informational receipt."),
            ("subscription", '"Cloud Reader" <billing@reader.example>', "Subscription Renewal Notice", "Your annual subscription renewal processed cleanly for your records."),
            ("newsletter_cdn", '"Tech Digest" <news@digest.example>', "Weekly Newsletter", "Read issues at https://digest.example/issue12 asset https://fonts.googleapis.com/css2?family=Open+Sans and https://cdn.jsdelivr.net/npm/lib/style.css"),
        ]
        benign_ai = {
            "analysis_status": "success",
            "output_policy": "NO STRONG PHISHING INDICATORS DETECTED",
            "classification": {"semantic_verdict": "legitimate", "output_policy": "NO STRONG PHISHING INDICATORS DETECTED", "confidence": 0.94},
            "model_metadata": {"model_status": "loaded", "model_id": "stub"},
        }
        with patch("dashboard_pipeline.analyze_email_text", return_value=benign_ai):
            for name, sender, subj, body in benign_cases:
                with self.subTest(case=name):
                    eml = self._build_eml(sender, subj, body)
                    res = run_forensic_pipeline(eml, allow_live_dns=False)
                    self.assertLessEqual(res["risk_report"]["risk_score"], 19, msg=f"False positive on {name}: {res['risk_report']}")
                    self.assertEqual(res["bec_analysis"]["bec_risk_level"], "none")

    def test_malicious_corpus_retains_threat_and_escalation_detection(self):
        """Malicious phishing, impersonation, OTP lures, attachments, homographs, and BEC remain accurately flagged."""
        malicious_cases = [
            (
                "bank_impersonation",
                '"ICICI Security" <alert@evil-bank-verify.example>',
                "URGENT Account Suspended",
                "Suspicious activity detected. Verify your credentials and OTP immediately at https://icici-kyc-verify.evil.example/login",
                True,
            ),
            (
                "typosquat_cred_otp",
                '"PayPal Support" <help@paypa1-restore.example>',
                "Urgent: Confirm your OTP now",
                "Your account will be suspended. Enter your password and share your OTP at http://secure.paypa1-restore.evil.example/login",
                True,
            ),
            (
                "homograph_url",
                '"Account Notice" <notice@alerts.example>',
                "Security check required",
                "Confirm your login at https://xn--pple-43d.evil.example/verify",
                True,
            ),
            (
                "path_traversal_redirect",
                '"Billing Desk" <bill@portal.example>',
                "Verify billing",
                "Inspect https://evil.example/portal/../../login?next=http://drop.example/verify and verify credentials immediately",
                True,
            ),
        ]
        phish_ai = {
            "analysis_status": "success",
            "output_policy": "PHISHING INDICATORS DETECTED",
            "classification": {"semantic_verdict": "phishing", "output_policy": "PHISHING INDICATORS DETECTED", "confidence": 0.99, "intent_corroboration": "corroborated_by_actionable_intent"},
            "intent_analysis": {"intent_corroborated": True, "phishing_intent_cues": ["credential_harvesting_lure"]},
            "model_metadata": {"model_status": "loaded", "model_id": "stub"},
        }
        with patch("dashboard_pipeline.analyze_email_text", return_value=phish_ai):
            for name, sender, subj, body, expect_elevated in malicious_cases:
                with self.subTest(case=name):
                    eml = self._build_eml(sender, subj, body)
                    res = run_forensic_pipeline(eml, allow_live_dns=False)
                    if expect_elevated:
                        self.assertGreaterEqual(res["risk_report"]["risk_score"], 40, msg=f"Missed threat {name}: {res['risk_report']}")

        # Verify bundled attachment_mismatch_demo.eml & bec_gift_card_demo.eml retain full detections
        with patch("dashboard_pipeline.analyze_email_text", return_value=phish_ai):
            att_res = run_forensic_pipeline(os.path.join(SAMPLES_DIR, "attachment_mismatch_demo.eml"), allow_live_dns=False)
            bec_res = run_forensic_pipeline(os.path.join(SAMPLES_DIR, "bec_gift_card_demo.eml"), trusted_org_domains=["acme.example"], allow_live_dns=False)
        self.assertGreaterEqual(att_res["risk_report"]["risk_score"], 40)
        self.assertEqual(att_res["risk_report"]["pillar_scores"]["attachment_threats"]["score"], 35)
        self.assertEqual(bec_res["bec_analysis"]["bec_risk_level"], "high")
        self.assertTrue(bec_res["bec_analysis"]["escalation_recommended"])

    def test_icici_direct_synthetic_email_offline_reconciliation_and_pdf_parity(self):
        """Stage 4: Synthetic ICICI Direct email with LABEL_1 99.66%, DKIM/DMARC PASS, SPF NOT_CHECKED stays low risk."""
        import tempfile
        from report_generator import generate_forensic_pdf

        html_body = (
            '<html><head><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400"></head>'
            '<body><img src="https://www.icicidirect.com/assets/logo.png" />'
            '<p>Dear Investor, Your ICICI Direct portfolio summary and mutual funds SIP statement are ready. '
            'Investments in securities market are subject to market risks. Customer care is available at '
            '<a href="https://www.icicidirect.com">icicidirect</a> or '
            '<a href="https://mailcontent.icicidirect.com/digest">digest</a> or '
            '<a href="https://secure.icicidirect.com/Trading/Home">portal</a> or '
            '<a href="https://icicidirectsuper.onelink.me/1234abcd">app</a>. '
            'Never share your OTP, PIN, or password with anyone.</p></body></html>'
        )
        eml = self._build_eml(
            '"ICICIdirect" <alerts@mailcontent.icicidirect.com>',
            "ICICIdirect Portfolio Summary & Market Digest",
            "Dear Investor, Your ICICI Direct portfolio summary and mutual funds SIP statement are ready. Never share your OTP, PIN, or password.",
            html_body=html_body,
            return_path="alerts@mailcontent.icicidirect.com",
        )
        auth_ok = {
            "spf": {"independent_result": "not_checked", "dns_policy": {"lookup_result": "not_checked"}},
            "dkim": {"overall_result": "pass", "signatures": [{"domain": "mailcontent.icicidirect.com", "selector": "s1"}]},
            "dmarc": {"result": "pass", "policy": {"p": "reject"}, "alignment": {"dkim": {"result": "pass", "mode": "relaxed"}}},
            "spoofing_detected": False,
        }
        worst_case_loader = lambda **kw: ("tok", "mod", "loaded", None)
        with patch("dashboard_pipeline.verify_authentication", return_value=auth_ok), \
             patch("ai_text_analyzer.load_model_and_tokenizer", side_effect=worst_case_loader), \
             patch("ai_text_analyzer.run_model_inference", return_value={
                 "predicted_index": 1, "raw_label": "LABEL_1", "confidence": 0.9966,
                 "probabilities": {"LABEL_0": 0.0034, "LABEL_1": 0.9966}, "is_truncated": False, "token_count": 42,
             }):
            res = run_forensic_pipeline(eml, allow_live_dns=False)

        risk = res["risk_report"]
        self.assertLessEqual(risk["risk_score"], 19)
        self.assertEqual(risk["pillar_scores"]["url_threats"]["score"], 5)
        self.assertEqual(risk["pillar_scores"]["ai_content_analysis"]["score"], 0)
        self.assertEqual(risk["scoring_metadata"]["synergy_bonus"], 0)
        self.assertEqual(risk["scoring_metadata"]["mitigation_discount"], 20)
        self.assertEqual(res["ai_result"]["output_policy"], "UNCERTAIN")
        self.assertEqual(res["bec_analysis"]["bec_risk_level"], "none")
        self.assertEqual(res["routing_result"]["geolocation_summary"]["provider_used"], "None")

        dash = build_dashboard_view_data(res)
        with tempfile.TemporaryDirectory() as tmpd:
            pdf_out = os.path.join(tmpd, "icicidirect_stage4.pdf")
            pdf_res = generate_forensic_pdf(
                email_data=res["parsed_email"], auth_data=res["auth_result"], url_data=res["url_result"],
                routing_data=res["routing_result"], ai_data=res["ai_result"], bec_data=res["bec_analysis"],
                risk_data=risk, output_path=pdf_out, case_id="STAGE4-DIRECT-01",
            )
            self.assertEqual(pdf_res["status"], "success")
            self.assertEqual(pdf_res["risk_score"], risk["risk_score"])
            self.assertTrue(dash["score_equation"].endswith(f"= {risk['risk_score']}"))

    def test_stock_sip_notification_worst_case_label1_zero_synergy_and_build_ref(self):
        """Stage 5: Stock SIP notification with Auth not_checked and LABEL_1 99.66% yields UNCERTAIN AI, 0 synergy, <20 risk."""
        from dashboard_pipeline import get_local_build_ref, build_soc_header_html

        html_body = (
            '<html><head><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400"></head>'
            '<body><p>Your Stock SIP order has been placed on NSE/BSE. '
            '<a href="https://www.icicidirect.com">Home</a> '
            '<a href="https://mailcontent.icicidirect.com/sip">SIP</a> '
            '<a href="https://secure.icicidirect.com/Trading/Home">Portal</a> '
            '<a href="https://icicidirectsuper.onelink.me/1234?pid=email&amp;af_web_dp=https%3A%2F%2Fwww.icicidirect.com">App</a>'
            "</p></body></html>"
        )
        eml = self._build_eml(
            '"ICICIdirect" <alerts@mailcontent.icicidirect.com>',
            "Stock SIP Order Alert",
            "Your Stock SIP order has been placed. Explore details on www.icicidirect.com.",
            html_body=html_body,
            return_path="alerts@mailcontent.icicidirect.com",
        )
        worst_case_loader = lambda **kw: ("tok", "mod", "loaded", None)
        with patch("ai_text_analyzer.load_model_and_tokenizer", side_effect=worst_case_loader), \
             patch("ai_text_analyzer.run_model_inference", return_value={
                 "predicted_index": 1, "raw_label": "LABEL_1", "confidence": 0.9966,
                 "probabilities": {"LABEL_0": 0.0034, "LABEL_1": 0.9966}, "is_truncated": False, "token_count": 30,
             }):
            res = run_forensic_pipeline(eml, allow_live_dns=False)

        risk = res["risk_report"]
        self.assertEqual(res["ai_result"]["output_policy"], "UNCERTAIN")
        self.assertEqual(risk["pillar_scores"]["ai_content_analysis"]["score"], 0)
        self.assertEqual(risk["scoring_metadata"]["synergy_bonus"], 0)
        self.assertLess(risk["risk_score"], 20)

        build_ref = get_local_build_ref()
        self.assertTrue(build_ref)
        hdr = build_soc_header_html("CASE-SIP-01", build_ref=build_ref)
        self.assertIn("BUILD:", hdr)

    def test_pipeline_authenticated_vs_forged_from_redirect_alignment(self):
        """Stage 5.1: Pipeline grants redirect alignment ONLY for DKIM/DMARC aligned pass; forged From cannot suppress spoofing."""
        eml = self._build_eml(
            '"ICICIdirect" <alerts@mailcontent.icicidirect.com>',
            "Stock SIP Order Notification",
            "Your Stock SIP order has been placed. Track app link at https://icicidirect.onelink.me/1234?pid=email&c=stock_sip",
            return_path="alerts@mailcontent.icicidirect.com",
        )
        uncertain_ai = {
            "analysis_status": "success",
            "output_policy": "UNCERTAIN",
            "classification": {"semantic_verdict": "uncertain", "output_policy": "UNCERTAIN", "confidence": 0.9966},
            "intent_analysis": {"intent_corroborated": False, "is_routine_without_phishing_intent": True},
            "model_metadata": {"model_status": "loaded", "model_id": "stub"},
        }

        # Case 1: Unauthenticated forged From (DKIM none, DMARC not_checked) -> brand spoofing NOT suppressed
        auth_unverified = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "none", "signatures": []},
            "dmarc": {"result": "not_checked"},
            "spoofing_detected": False,
        }
        with patch("dashboard_pipeline.verify_authentication", return_value=auth_unverified), \
             patch("dashboard_pipeline.analyze_email_text", return_value=uncertain_ai):
            res_forged = run_forensic_pipeline(eml, allow_live_dns=False)
        u_forged = res_forged["url_result"]["results"][0]
        self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", [i["id"] for i in u_forged["indicators"]])
        self.assertEqual(u_forged["domain_info"]["sender_authentication_status"], "unauthenticated_claim")
        self.assertGreater(res_forged["risk_report"]["pillar_scores"]["url_threats"]["score"], 5)

        # Case 2: Unrelated DKIM signer -> brand spoofing NOT suppressed
        auth_unrelated = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass", "signatures": [{"domain": "evil-esp.example", "result": "pass"}]},
            "dmarc": {"result": "indeterminate", "alignment": {"dkim": {"result": "fail"}}},
            "spoofing_detected": False,
        }
        with patch("dashboard_pipeline.verify_authentication", return_value=auth_unrelated), \
             patch("dashboard_pipeline.analyze_email_text", return_value=uncertain_ai):
            res_unrel = run_forensic_pipeline(eml, allow_live_dns=False)
        self.assertIn("BRAND_SPOOFING_IN_SUBDOMAIN", [i["id"] for i in res_unrel["url_result"]["results"][0]["indicators"]])

        # Case 3: Verified aligned DKIM + DMARC pass -> Stock SIP campaign link stays low risk (<= 5 / 0 mitigated)
        auth_aligned = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass", "signatures": [{"domain": "mailcontent.icicidirect.com", "result": "pass"}]},
            "dmarc": {"result": "pass", "domain_checked": "mailcontent.icicidirect.com", "alignment": {"dkim": {"result": "pass", "dkim_d_domain": "mailcontent.icicidirect.com"}}},
            "spoofing_detected": False,
        }
        with patch("dashboard_pipeline.verify_authentication", return_value=auth_aligned), \
             patch("dashboard_pipeline.analyze_email_text", return_value=uncertain_ai):
            res_ok = run_forensic_pipeline(eml, allow_live_dns=False)
        u_ok = res_ok["url_result"]["results"][0]
        self.assertNotIn("BRAND_SPOOFING_IN_SUBDOMAIN", [i["id"] for i in u_ok["indicators"]])
        self.assertEqual([i["id"] for i in u_ok["indicators"]], ["THIRD_PARTY_REDIRECT_DOMAIN"])
        self.assertEqual(u_ok["domain_info"]["sender_authentication_status"], "authenticated_aligned")
        self.assertEqual(res_ok["risk_report"]["risk_score"], 0)
        self.assertEqual(res_ok["risk_report"]["scoring_metadata"]["synergy_bonus"], 0)

    def test_stage5_3_icici_stock_sip_shape_offline_and_opt_in_scores_consistently(self):
        """Stage 5.3: Stock SIP email with nested query route, long CDN font, and First-Party login scores <=5 offline and 0 authenticated."""
        html_body = (
            '<html><head>'
            '<link href="https://fonts.googleapis.com/css2?family=Montserrat:ital,wght@0,100..900;1,100..900&amp;family=Mulish:ital,wght@0,200..1000;1,200..1000&amp;display=swap" rel="stylesheet" />'
            '</head><body>'
            '<p>Dear Customer, As per the Stock SIP request(s) placed by you in your ICICI Direct Account, the Buy order(s) on NSE will be placed.</p>'
            '<p>View <a href="https://secure.icicidirect.com/Customer/login?urlpara=trading%252fequity%252fsepexisting">Existing Stock SIP</a>.</p>'
            '<p><a href="https://icicidirectsuper.onelink.me/t0c6/nogfm536">ICICI Direct</a> '
            '<a href="https://www.icicidirect.com/services/customer-care">Care</a> '
            '<a href="https://mailcontent.icicidirect.com/mailcontent/disclaimer.pdf">Disclaimer</a></p>'
            '</body></html>'
        )
        eml = self._build_eml(
            "service@icicidirect.com",
            "Upcoming Stock SIP Order Placement",
            "As per the Stock SIP request placed, view Existing Stock SIP.",
            html_body=html_body,
            return_path="service@icicidirect.com",
        )
        unavail_ai = {
            "analysis_status": "unavailable",
            "output_policy": "MODEL UNAVAILABLE",
            "raw_model_output": None,
            "classification": {
                "semantic_verdict": "unknown",
                "output_policy": "MODEL UNAVAILABLE",
                "confidence": None,
                "interpretation_status": "model_unavailable",
            },
            "model_metadata": {"model_status": "unavailable", "model_id": "aamoshdahal/email-phishing-distilbert-finetuned", "local_files_only": True},
        }
        with patch("dashboard_pipeline.analyze_email_text", return_value=unavail_ai):
            res_offline = run_forensic_pipeline(eml, allow_live_dns=False, allow_model_download=False)

        self.assertEqual(res_offline["risk_report"]["pillar_scores"]["url_threats"]["score"], 5)
        self.assertEqual(res_offline["risk_report"]["risk_score"], 5)
        self.assertEqual(res_offline["risk_report"]["risk_level"], "none")
        view_offline = build_dashboard_view_data(res_offline)
        self.assertEqual(view_offline["ai_summary"]["model_status_label"], "MODEL UNAVAILABLE")
        self.assertEqual(view_offline["url_reconciliation"]["capped_pillar_score"], 5)

        auth_verified = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass", "signatures": [{"domain": "icicidirect.com", "result": "pass"}]},
            "dmarc": {"result": "pass", "domain_checked": "icicidirect.com", "alignment": {"dkim": {"result": "pass", "dkim_d_domain": "icicidirect.com"}}},
            "spoofing_detected": False,
        }
        with patch("dashboard_pipeline.verify_authentication", return_value=auth_verified), \
             patch("src.ai_text_analyzer.load_model_and_tokenizer", return_value=("tok", "mod", "loaded", None)), \
             patch("src.ai_text_analyzer.run_model_inference", return_value={
                 "predicted_index": 1, "raw_label": "LABEL_1", "confidence": 0.9968,
                 "probabilities": {"LABEL_0": 0.0032, "LABEL_1": 0.9968}, "is_truncated": False, "token_count": 35,
             }):
            res_optin = run_forensic_pipeline(eml, allow_live_dns=True, allow_model_download=True)
        self.assertEqual(res_optin["risk_report"]["pillar_scores"]["url_threats"]["score"], 5)
        self.assertEqual(res_optin["risk_report"]["risk_score"], 0)
        self.assertEqual(build_dashboard_view_data(res_optin)["ai_summary"]["model_status_label"], "MODEL LOADED")


if __name__ == "__main__":
    unittest.main()

