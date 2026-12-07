"""
tests/test_ai_text_analyzer.py
==============================
Automated test suite for Module 5: AI-Based Phishing and Scam-Text Classification Engine.

SIH 2026 — AI-Powered Email Threat Detection Platform

TEST COVERAGE & INVARIANTS:
1. Zero Network Access: Every test runs strictly offline without network,
   socket, DNS, or HTTP calls.
2. Valid Benign-like & Phishing-like Classifications: Verifies mocked inference paths.
3. Verified vs Unknown Semantic Labels: Ensures raw labels are mapped only with
   verified evidence; unmapped labels default to 'unknown'.
4. Raw Output Preservation: Validates that predicted index, raw label, and class
   probabilities are preserved intact alongside semantic verdicts.
5. Missing or Empty Subject and Body: Ensures empty input produces 'empty_input'
   and 'inconclusive' status without running inference.
6. Malformed and Non-String Inputs: Validates safe handling of None, numbers,
   and corrupt structures without crashing.
7. Confidence Extraction & Range Validation: Confirms scores remain strictly in [0.0, 1.0].
8. Model-Loading & Dependency Failures: Verifies graceful degradation to 'unavailable'
   when packages or model files are absent.
9. Inference Forward-Pass Errors: Tests handling of runtime exceptions during inference.
10. Context Truncation: Verifies max_length enforcement and warning generation.
11. Model Caching & Reuse: Confirms cached model instances are reused across calls.
12. Module 1 Integration: Confirms seamless consumption of parse_email_file output.
13. JSON Serialization: Ensures the returned report is 100% JSON serializable.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from ai_text_analyzer import (
    DEFAULT_LABEL_MAPPING,
    DEFAULT_MAX_LENGTH,
    DEFAULT_MODEL_ID,
    INTERP_EMPTY_INPUT,
    INTERP_INFERENCE_ERROR,
    INTERP_MODEL_UNAVAILABLE,
    INTERP_UNVERIFIED,
    INTERP_VERIFIED,
    MODEL_STATUS_ERROR,
    MODEL_STATUS_LOADED,
    MODEL_STATUS_NOT_RUN,
    MODEL_STATUS_UNAVAILABLE,
    STATUS_EMPTY_INPUT,
    STATUS_ERROR,
    STATUS_SUCCESS,
    STATUS_UNAVAILABLE,
    VERDICT_INCONCLUSIVE,
    VERDICT_LEGITIMATE,
    VERDICT_PHISHING,
    VERDICT_UNKNOWN,
    analyze_email_text,
    check_ai_dependencies,
    clear_model_cache,
    extract_clean_text,
    get_cached_model,
    interpret_model_label,
    load_model_and_tokenizer,
)
from email_parser import parse_email_file


class TestNetworkSafetyGuarantees(unittest.TestCase):
    """Verify that AI text analysis never performs live network activity."""

    def test_zero_network_calls_during_analysis(self):
        """Socket connections must never be opened during text analysis."""
        mock_classifier = lambda text: {
            "predicted_index": 1,
            "raw_label": "LABEL_1",
            "confidence": 0.985,
            "probabilities": {"LABEL_0": 0.015, "LABEL_1": 0.985},
            "is_truncated": False,
        }

        with patch("socket.socket") as mock_sock, \
             patch("socket.gethostbyname") as mock_gethost, \
             patch("socket.getaddrinfo") as mock_getaddr:
            report = analyze_email_text(
                "Urgent: Verify your account immediately",
                config={"custom_classifier": mock_classifier},
            )
            mock_sock.assert_not_called()
            mock_gethost.assert_not_called()
            mock_getaddr.assert_not_called()

        self.assertEqual(report["analysis_status"], STATUS_SUCCESS)


class TestTextExtractionAndCleaning(unittest.TestCase):
    """Test safe extraction and normalization of email text from various input types."""

    def test_extract_from_plain_text_dict(self):
        data = {
            "email_metadata": {"subject": "Meeting Notes"},
            "body": {"plain_text": "Here are the notes from today."},
        }
        subj, body, combined, source = extract_clean_text(data)
        self.assertEqual(subj, "Meeting Notes")
        self.assertEqual(body, "Here are the notes from today.")
        self.assertEqual(combined, "Subject: Meeting Notes\n\nHere are the notes from today.")
        self.assertEqual(source, "plain_text")

    def test_extract_from_html_stripped(self):
        data = {
            "email_metadata": {"subject": "Security Alert"},
            "body": {
                "plain_text": None,
                "html": "<html><body><p>Your account was <b>locked</b>.</p></body></html>",
            },
        }
        subj, body, combined, source = extract_clean_text(data)
        self.assertEqual(subj, "Security Alert")
        self.assertIn("Your account was locked.", body)
        self.assertEqual(source, "html_stripped")

    def test_extract_from_raw_string(self):
        subj, body, combined, source = extract_clean_text("Direct email content string")
        self.assertEqual(subj, "")
        self.assertEqual(body, "Direct email content string")
        self.assertEqual(combined, "Direct email content string")
        self.assertEqual(source, "raw_string")

    def test_extract_from_empty_and_none(self):
        for empty_val in [None, "", {}, {"body": {}}, {"body": {"plain_text": "   "}}]:
            subj, body, combined, source = extract_clean_text(empty_val)
            self.assertEqual(combined, "")
            self.assertEqual(source, "empty")

    def test_extract_from_non_string_types(self):
        subj, body, combined, source = extract_clean_text(12345)
        self.assertEqual(combined, "")
        self.assertEqual(source, "empty")


class TestLabelInterpretationAndEvidence(unittest.TestCase):
    """Test verified semantic label mapping, unmapped labels, and raw output preservation."""

    def test_verified_phishing_label_mapping(self):
        # Index 1 and LABEL_1 must map to phishing based on verified evidence
        verdict, status, evidence = interpret_model_label("LABEL_1", 1)
        self.assertEqual(verdict, VERDICT_PHISHING)
        self.assertEqual(status, INTERP_VERIFIED)
        self.assertIn("model card", evidence.lower())

    def test_verified_legitimate_label_mapping(self):
        # Index 0 and LABEL_0 must map to legitimate based on verified evidence
        verdict, status, evidence = interpret_model_label("LABEL_0", 0)
        self.assertEqual(verdict, VERDICT_LEGITIMATE)
        self.assertEqual(status, INTERP_VERIFIED)

    def test_unverified_unknown_label_mapping(self):
        # An unmapped raw label like LABEL_9 must be marked unknown
        verdict, status, evidence = interpret_model_label("LABEL_9", 9)
        self.assertEqual(verdict, VERDICT_UNKNOWN)
        self.assertEqual(status, INTERP_UNVERIFIED)
        self.assertIn("no verified semantic interpretation", evidence.lower())

    def test_custom_label_mapping_override(self):
        custom_map = {0: "ham", 1: "spam"}
        verdict, status, evidence = interpret_model_label(
            "LABEL_1", 1, label_mapping=custom_map, custom_evidence="Custom trained spam classifier."
        )
        self.assertEqual(verdict, "spam")
        self.assertEqual(status, INTERP_VERIFIED)
        self.assertEqual(evidence, "Custom trained spam classifier.")


class TestInferenceAndConfidenceBehavior(unittest.TestCase):
    """Test mocked inference, confidence extraction, range validation, and risk indications."""

    def test_phishing_prediction_high_confidence(self):
        mock_classifier = lambda text: {
            "predicted_index": 1,
            "raw_label": "LABEL_1",
            "confidence": 0.9921,
            "probabilities": {"LABEL_0": 0.0079, "LABEL_1": 0.9921},
            "is_truncated": False,
        }

        report = analyze_email_text(
            "Dear customer, please verify your credentials.",
            config={"custom_classifier": mock_classifier},
        )

        self.assertEqual(report["analysis_status"], STATUS_SUCCESS)
        self.assertEqual(report["model_metadata"]["model_status"], MODEL_STATUS_LOADED)

        # Raw output preserved
        raw = report["raw_model_output"]
        self.assertEqual(raw["predicted_index"], 1)
        self.assertEqual(raw["raw_label"], "LABEL_1")
        self.assertEqual(raw["confidence"], 0.9921)
        self.assertEqual(raw["probabilities"]["LABEL_1"], 0.9921)

        # Semantic classification
        cls = report["classification"]
        self.assertEqual(cls["semantic_verdict"], VERDICT_PHISHING)
        self.assertEqual(cls["interpretation_status"], INTERP_VERIFIED)
        self.assertEqual(cls["confidence"], 0.9921)

        # Risk indication
        self.assertEqual(report["risk_indication"], "high")

        # Uncalibrated confidence note
        self.assertIn("statistical softmax", report["confidence_assessment"]["calibrated_risk_note"].lower())

    def test_legitimate_prediction_high_confidence(self):
        mock_classifier = lambda text: {
            "predicted_index": 0,
            "raw_label": "LABEL_0",
            "confidence": 0.9540,
            "probabilities": {"LABEL_0": 0.9540, "LABEL_1": 0.0460},
            "is_truncated": False,
        }

        report = analyze_email_text(
            "Here is the project report for review.",
            config={"custom_classifier": mock_classifier},
        )

        self.assertEqual(report["analysis_status"], STATUS_SUCCESS)
        self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_LEGITIMATE)
        self.assertEqual(report["risk_indication"], "none")

    def test_moderate_confidence_phishing_gives_medium_risk(self):
        mock_classifier = lambda text: {
            "predicted_index": 1,
            "raw_label": "LABEL_1",
            "confidence": 0.6500,
            "probabilities": {"LABEL_0": 0.3500, "LABEL_1": 0.6500},
            "is_truncated": False,
        }

        report = analyze_email_text(
            "Please check this link.",
            config={"custom_classifier": mock_classifier},
        )
        self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_PHISHING)
        self.assertEqual(report["risk_indication"], "medium")

    def test_unknown_label_produces_inconclusive_risk(self):
        mock_classifier = lambda text: {
            "predicted_index": 2,
            "raw_label": "LABEL_2",
            "confidence": 0.8800,
            "probabilities": {"LABEL_0": 0.05, "LABEL_1": 0.07, "LABEL_2": 0.88},
            "is_truncated": False,
        }

        report = analyze_email_text(
            "Some ambiguous email content.",
            config={"custom_classifier": mock_classifier},
        )
        self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_UNKNOWN)
        self.assertEqual(report["classification"]["interpretation_status"], INTERP_UNVERIFIED)
        self.assertEqual(report["risk_indication"], "inconclusive")

    def test_truncation_warning(self):
        mock_classifier = lambda text: {
            "predicted_index": 1,
            "raw_label": "LABEL_1",
            "confidence": 0.90,
            "probabilities": {"LABEL_0": 0.10, "LABEL_1": 0.90},
            "is_truncated": True,
        }

        report = analyze_email_text(
            "Very long text " * 500,
            config={"custom_classifier": mock_classifier, "max_length": 512},
        )
        self.assertTrue(report["model_metadata"]["is_truncated"])
        self.assertTrue(any("truncated" in w.lower() for w in report["warnings"]))


class TestEmptyAndMalformedInputs(unittest.TestCase):
    """Test handling of empty text, null values, and corrupted data structures."""

    def test_empty_string_input(self):
        report = analyze_email_text("")
        self.assertEqual(report["analysis_status"], STATUS_EMPTY_INPUT)
        self.assertEqual(report["model_metadata"]["model_status"], MODEL_STATUS_NOT_RUN)
        self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(report["classification"]["interpretation_status"], INTERP_EMPTY_INPUT)
        self.assertIsNone(report["raw_model_output"])
        self.assertTrue(len(report["warnings"]) > 0)

    def test_none_input(self):
        report = analyze_email_text(None)
        self.assertEqual(report["analysis_status"], STATUS_EMPTY_INPUT)
        self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_INCONCLUSIVE)

    def test_empty_dict_input(self):
        report = analyze_email_text({})
        self.assertEqual(report["analysis_status"], STATUS_EMPTY_INPUT)

    def test_whitespace_only_input(self):
        report = analyze_email_text("   \n\t  ")
        self.assertEqual(report["analysis_status"], STATUS_EMPTY_INPUT)


class TestModelFailureAndMissingDependencies(unittest.TestCase):
    """Test graceful handling of missing libraries, unavailable models, and inference errors."""

    def test_missing_dependencies_reports_unavailable(self):
        # Simulate torch/transformers missing
        with patch("ai_text_analyzer.check_ai_dependencies", return_value=(False, "PyTorch missing")):
            clear_model_cache()
            report = analyze_email_text("Test email body")
            self.assertEqual(report["analysis_status"], STATUS_UNAVAILABLE)
            self.assertEqual(report["model_metadata"]["model_status"], MODEL_STATUS_UNAVAILABLE)
            self.assertIn("PyTorch missing", report["model_metadata"]["error_reason"])
            self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_UNKNOWN)
            self.assertEqual(report["classification"]["interpretation_status"], INTERP_MODEL_UNAVAILABLE)

    def test_model_loading_failure_reports_unavailable(self):
        def failing_loader(**kwargs):
            return None, None, MODEL_STATUS_UNAVAILABLE, "Model weights file not found."

        report = analyze_email_text(
            "Test email body",
            config={"model_loader": failing_loader},
        )
        self.assertEqual(report["analysis_status"], STATUS_UNAVAILABLE)
        self.assertEqual(report["model_metadata"]["model_status"], MODEL_STATUS_UNAVAILABLE)
        self.assertIn("not found", report["model_metadata"]["error_reason"].lower())

    def test_inference_runtime_exception_reports_error(self):
        def broken_classifier(text):
            raise RuntimeError("Out of memory on GPU during forward pass")

        report = analyze_email_text(
            "Test email body",
            config={"custom_classifier": broken_classifier},
        )
        self.assertEqual(report["analysis_status"], STATUS_ERROR)
        self.assertEqual(report["model_metadata"]["model_status"], MODEL_STATUS_ERROR)
        self.assertEqual(report["classification"]["interpretation_status"], INTERP_INFERENCE_ERROR)
        self.assertTrue(any("out of memory" in w.lower() for w in report["warnings"]))


class TestModelCachingAndReuse(unittest.TestCase):
    """Verify thread-safe model caching and cache invalidation."""

    def test_model_caching_and_clear(self):
        clear_model_cache()
        self.assertIsNone(get_cached_model(f"{DEFAULT_MODEL_ID}::None::True"))

        # Inject fake loaded model into cache
        mock_tok = MagicMock()
        mock_mod = MagicMock()
        cache_key = f"{DEFAULT_MODEL_ID}::None::True"

        from ai_text_analyzer import _MODEL_CACHE, _CACHE_LOCK
        with _CACHE_LOCK:
            _MODEL_CACHE[cache_key] = (mock_tok, mock_mod)

        tok, mod, status, err = load_model_and_tokenizer(DEFAULT_MODEL_ID)
        self.assertEqual(status, MODEL_STATUS_LOADED)
        self.assertIs(tok, mock_tok)
        self.assertIs(mod, mock_mod)

        clear_model_cache()
        self.assertIsNone(get_cached_model(cache_key))

    def test_default_local_files_only_is_true_and_download_opt_in_toggles_it(self):
        """Model loading defaults to local_files_only=True and enables Hub download only on opt-in."""
        seen_calls = []

        def fake_loader(**kwargs):
            seen_calls.append(kwargs)
            return None, None, MODEL_STATUS_UNAVAILABLE, "Local model missing."

        res_default = analyze_email_text("Verify account", config={"model_loader": fake_loader})
        self.assertEqual(len(seen_calls), 1)
        self.assertTrue(seen_calls[0]["local_files_only"])
        self.assertTrue(res_default["model_metadata"]["local_files_only"])
        self.assertFalse(res_default["model_metadata"]["download_authorized"])
        self.assertEqual(res_default["analysis_status"], STATUS_UNAVAILABLE)
        self.assertEqual(res_default["classification"]["semantic_verdict"], VERDICT_UNKNOWN)
        self.assertEqual(res_default["risk_indication"], "inconclusive")

        res_opt_in = analyze_email_text(
            "Verify account",
            config={"model_loader": fake_loader, "allow_model_download": True},
        )
        self.assertEqual(len(seen_calls), 2)
        self.assertFalse(seen_calls[1]["local_files_only"])
        self.assertFalse(res_opt_in["model_metadata"]["local_files_only"])
        self.assertTrue(res_opt_in["model_metadata"]["download_authorized"])

    def test_missing_local_model_loader_calls_transformers_with_local_files_only_true(self):
        """Direct load_model_and_tokenizer defaults to local_files_only=True and returns unavailable on OSError."""
        clear_model_cache()
        with patch("transformers.AutoTokenizer.from_pretrained", side_effect=OSError("Not in local cache")) as mock_tok, \
             patch("transformers.AutoModelForSequenceClassification.from_pretrained") as mock_mod:
            tok, mod, status, err = load_model_and_tokenizer(DEFAULT_MODEL_ID)

        self.assertIsNone(tok)
        self.assertIsNone(mod)
        self.assertEqual(status, MODEL_STATUS_UNAVAILABLE)
        self.assertIn("disabled by default", err)
        self.assertTrue(mock_tok.call_args.kwargs["local_files_only"])
        mock_mod.assert_not_called()

    def test_subject_only_html_only_and_attachments_excluded(self):
        """Subject-only and HTML-only parsed emails reach classifier cleanly without attachment payloads."""
        captured = []

        def capture_classifier(text):
            captured.append(text)
            return {
                "predicted_index": 1,
                "raw_label": "LABEL_1",
                "confidence": 0.91,
                "probabilities": {"LABEL_0": 0.09, "LABEL_1": 0.91},
                "is_truncated": False,
            }

        subject_only_email = {
            "email_metadata": {"subject": "URGENT Wire Transfer Needed"},
            "body": {"plain_text": None, "html": None},
            "attachments": [{"filename": "SECRET_ATTACHMENT_MARKER.exe", "sha256": "deadbeef"}],
        }
        res_subj = analyze_email_text(subject_only_email, config={"custom_classifier": capture_classifier})
        self.assertEqual(res_subj["analysis_status"], STATUS_SUCCESS)
        self.assertEqual(res_subj["text_extracted"]["text_source"], "subject_only")
        self.assertIn("URGENT Wire Transfer Needed", captured[0])
        self.assertNotIn("SECRET_ATTACHMENT_MARKER", captured[0])

        html_only_email = {
            "email_metadata": {"subject": "Invoice Ready"},
            "body": {
                "plain_text": None,
                "html": "<html><head><style>.x{color:red}</style></head><body><script>evil()</script><p>Click <b>here</b> to confirm.</p></body></html>",
            },
            "attachments": [{"filename": "ANOTHER_ATTACHMENT_MARKER.pdf"}],
        }
        res_html = analyze_email_text(html_only_email, config={"custom_classifier": capture_classifier})
        self.assertEqual(res_html["analysis_status"], STATUS_SUCCESS)
        self.assertEqual(res_html["text_extracted"]["text_source"], "html_stripped")
        self.assertIn("Subject: Invoice Ready", captured[1])
        self.assertIn("Click here to confirm.", captured[1])
        self.assertNotIn("<script>", captured[1])
        self.assertNotIn("evil()", captured[1])
        self.assertNotIn("ANOTHER_ATTACHMENT_MARKER", captured[1])


class TestIntegrationWithModule1(unittest.TestCase):
    """Test consuming real output dictionaries produced by Module 1's parse_email_file."""

    def test_consume_module1_sample_phishing_email(self):
        sample_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "samples", "phishing_sample.eml")
        )
        self.assertTrue(os.path.isfile(sample_path))

        parsed_email = parse_email_file(sample_path)
        self.assertEqual(parsed_email["errors"], [])

        # Mock the classifier to simulate prediction on this email
        captured_text = []

        def mock_classifier(text):
            captured_text.append(text)
            return {
                "predicted_index": 1,
                "raw_label": "LABEL_1",
                "confidence": 0.9945,
                "probabilities": {"LABEL_0": 0.0055, "LABEL_1": 0.9945},
                "is_truncated": False,
            }

        report = analyze_email_text(
            parsed_email,
            config={"custom_classifier": mock_classifier},
        )

        self.assertEqual(report["analysis_status"], STATUS_SUCCESS)
        self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_PHISHING)
        self.assertEqual(report["risk_indication"], "high")

        # Verify subject and body were both captured and combined
        self.assertEqual(len(captured_text), 1)
        self.assertIn("Subject: URGENT: Your PayPal account has been suspended", captured_text[0])
        self.assertIn("SUSPICIOUS ACTIVITY on your PayPal account", captured_text[0])

    def test_consume_module1_plain_text_email(self):
        sample_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "samples", "plain_text.eml")
        )
        parsed_email = parse_email_file(sample_path)

        mock_classifier = lambda text: {
            "predicted_index": 0,
            "raw_label": "LABEL_0",
            "confidence": 0.9612,
            "probabilities": {"LABEL_0": 0.9612, "LABEL_1": 0.0388},
            "is_truncated": False,
        }

        report = analyze_email_text(
            parsed_email,
            config={"custom_classifier": mock_classifier},
        )
        self.assertEqual(report["analysis_status"], STATUS_SUCCESS)
        self.assertEqual(report["classification"]["semantic_verdict"], VERDICT_LEGITIMATE)
        self.assertEqual(report["risk_indication"], "none")


class TestReportSchemaAndJSONSerialization(unittest.TestCase):
    """Ensure report complies with standard schema and serializes to JSON without error."""

    def test_json_serialization_success(self):
        mock_classifier = lambda text: {
            "predicted_index": 1,
            "raw_label": "LABEL_1",
            "confidence": 0.985,
            "probabilities": {"LABEL_0": 0.015, "LABEL_1": 0.985},
            "is_truncated": False,
        }

        report = analyze_email_text(
            {"subject": "Alert", "body": "Verify account"},
            config={"custom_classifier": mock_classifier},
        )

        required_keys = {
            "model_metadata",
            "text_extracted",
            "raw_model_output",
            "classification",
            "risk_indication",
            "confidence_assessment",
            "warnings",
            "limitations",
            "analysis_status",
        }
        self.assertTrue(required_keys.issubset(report.keys()))

        json_str = json.dumps(report, indent=2)
        self.assertIsInstance(json_str, str)
        self.assertIn("confidence_assessment", json_str)
        self.assertIn("raw_model_output", json_str)


class TestAIOutputPolicyAndFinancialFalsePositiveGuard(unittest.TestCase):
    """Verify the 5 explicit output policies and routine financial-statement guard."""

    def _phish_stub(self, conf=0.9989, raw_label="LABEL_1", idx=1):
        return lambda text: {
            "predicted_index": idx,
            "raw_label": raw_label,
            "confidence": conf,
            "probabilities": {"LABEL_0": round(1 - conf, 4), raw_label: conf},
            "is_truncated": False,
        }

    def test_routine_financial_statement_label1_downgraded_to_uncertain(self):
        for body in (
            "Subject: ICICI Bank Monthly Demat Account Charge Statement\n\nDear Customer, Your monthly Demat statement for DP ID 123456 shows total maintenance charges of Rs 59.00. No action is required. Never share your OTP, PIN, or password with anyone.",
            "Subject: Transaction Confirmation & Payment Receipt\n\nYour payment receipt for order #4412 is attached for your records.",
            "Subject: University Examination Timetable Notice\n\nPlease review the updated semester examination schedule on the university portal.",
        ):
            with self.subTest(snippet=body[:45]):
                rep = analyze_email_text(body, config={"custom_classifier": self._phish_stub()})
                self.assertEqual(rep["raw_model_output"]["raw_label"], "LABEL_1")
                self.assertEqual(rep["output_policy"], "UNCERTAIN")
                self.assertEqual(rep["classification"]["output_policy"], "UNCERTAIN")
                self.assertEqual(rep["classification"]["semantic_verdict"], "uncertain")
                self.assertEqual(rep["risk_indication"], "inconclusive")

    def test_genuine_phishing_with_intent_cues_produces_phishing_detected(self):
        rep = analyze_email_text(
            "Subject: URGENT Account Suspended\n\nSuspicious activity detected on your account. Click here to verify your credentials and share your OTP within 24 hours.",
            config={"custom_classifier": self._phish_stub()},
        )
        self.assertEqual(rep["output_policy"], "PHISHING INDICATORS DETECTED")
        self.assertEqual(rep["classification"]["semantic_verdict"], VERDICT_PHISHING)
        self.assertTrue(rep["intent_analysis"]["intent_corroborated"])
        self.assertEqual(rep["risk_indication"], "high")

    def test_output_policy_covers_unavailable_unsupported_and_no_strong_phishing(self):
        rep_unavail = analyze_email_text(
            "Hello",
            config={"model_loader": lambda **kw: (None, None, MODEL_STATUS_UNAVAILABLE, "Missing weights")},
        )
        self.assertEqual(rep_unavail["output_policy"], "MODEL UNAVAILABLE")

        rep_unsupported = analyze_email_text(
            "Ambiguous text",
            config={"custom_classifier": self._phish_stub(conf=0.88, raw_label="LABEL_9", idx=9)},
        )
        self.assertEqual(rep_unsupported["output_policy"], "UNSUPPORTED MODEL LABELS")

        rep_benign = analyze_email_text(
            "Team meeting moved to 3 PM.",
            config={"custom_classifier": self._phish_stub(conf=0.95, raw_label="LABEL_0", idx=0)},
        )
        self.assertEqual(rep_benign["output_policy"], "NO STRONG PHISHING INDICATORS DETECTED")

    def test_brokerage_sip_and_routine_investor_mail_downgraded_while_payment_theft_caught(self):
        """Stage 4: Routine brokerage/SIP/digest emails emitting LABEL_1 become UNCERTAIN, while phishing stays HIGH."""
        for routine_msg in (
            "Subject: Mutual Fund SIP Execution Alert\n\nYour systematic investment plan installment of Rs 5000 has been processed cleanly.",
            "Subject: Contract Note & Trade Confirmation\n\nDear Investor, Your NSE/BSE equity delivery contract note and portfolio summary are ready. Investments in securities market are subject to market risks.",
            "Subject: ICICIdirect Weekly Market Digest\n\nExplore our weekly market digest and mutual funds insights for your portfolio.",
        ):
            with self.subTest(snippet=routine_msg[:42]):
                rep = analyze_email_text(routine_msg, config={"custom_classifier": self._phish_stub(conf=0.9966)})
                self.assertEqual(rep["raw_model_output"]["raw_label"], "LABEL_1")
                self.assertEqual(rep["output_policy"], "UNCERTAIN")
                self.assertEqual(rep["classification"]["semantic_verdict"], "uncertain")

        # Actionable credential theft + urgent account suspension stays corroborated PHISHING even with mutual-fund words
        phish_msg = (
            "Subject: URGENT Mutual Fund Account Suspended\n\n"
            "Suspicious login detected. Verify your credentials and share your OTP immediately or your account will be frozen."
        )
        rep_phish = analyze_email_text(phish_msg, config={"custom_classifier": self._phish_stub(conf=0.9966)})
        self.assertEqual(rep_phish["output_policy"], "PHISHING INDICATORS DETECTED")
        self.assertEqual(rep_phish["classification"]["semantic_verdict"], VERDICT_PHISHING)
        self.assertTrue(rep_phish["intent_analysis"]["intent_corroborated"])
        self.assertEqual(rep_phish["risk_indication"], "high")

    def test_stock_sip_and_equity_sip_notifications_downgraded_while_otp_lure_caught(self):
        """Stage 5: Stock SIP / Equity SIP notifications emitting LABEL_1 downgrade to UNCERTAIN; OTP phishing stays HIGH."""
        for snippet in (
            "Subject: Stock SIP Order Alert\n\nYour Stock SIP order has been placed. Explore details on www.icicidirect.com.",
            "Subject: Upcoming Equity SIP Instalment Reminder\n\nYour auto-debit mandate on NSE will execute per schedule.",
        ):
            with self.subTest(snippet=snippet[:45]):
                rep = analyze_email_text(snippet, config={"custom_classifier": self._phish_stub(conf=0.9966)})
                self.assertEqual(rep["raw_model_output"]["raw_label"], "LABEL_1")
                self.assertEqual(rep["output_policy"], "UNCERTAIN")
                self.assertEqual(rep["classification"]["semantic_verdict"], "uncertain")

        phish_sip = (
            "Subject: URGENT Stock SIP Order Blocked\n\n"
            "Suspicious login detected. Verify your KYC and share your OTP immediately or your account will be frozen."
        )
        rep_phish = analyze_email_text(phish_sip, config={"custom_classifier": self._phish_stub(conf=0.9966)})
        self.assertEqual(rep_phish["output_policy"], "PHISHING INDICATORS DETECTED")
        self.assertTrue(rep_phish["intent_analysis"]["intent_corroborated"])
        self.assertEqual(rep_phish["risk_indication"], "high")

    def test_stage5_3_model_loaded_unavailable_and_error_states_strictly_distinguished(self):
        """Stage 5.3: Distinguish MODEL LOADED, MODEL UNAVAILABLE (missing cache), and MODEL ERROR cleanly."""
        from ai_text_analyzer import POLICY_MODEL_ERROR, format_model_status_label

        self.assertEqual(format_model_status_label("loaded"), "MODEL LOADED")
        self.assertEqual(format_model_status_label("unavailable"), "MODEL UNAVAILABLE")
        self.assertEqual(format_model_status_label("error"), "MODEL ERROR")

        # 1. Missing local cache under cache-only default -> MODEL UNAVAILABLE (never auto-download or benign)
        rep_unavail = analyze_email_text(
            "Subject: Routine Statement\n\nStatement ready.",
            config={
                "local_files_only": True,
                "model_loader": lambda **kw: (None, None, MODEL_STATUS_UNAVAILABLE, "Missing local cache"),
            },
        )
        self.assertEqual(rep_unavail["analysis_status"], "unavailable")
        self.assertEqual(rep_unavail["model_metadata"]["model_status"], MODEL_STATUS_UNAVAILABLE)
        self.assertTrue(rep_unavail["model_metadata"]["local_files_only"])
        self.assertFalse(rep_unavail["model_metadata"]["download_authorized"])
        self.assertEqual(rep_unavail["output_policy"], "MODEL UNAVAILABLE")
        self.assertEqual(rep_unavail["classification"]["semantic_verdict"], "unknown")
        self.assertIsNone(rep_unavail["classification"]["confidence"])
        self.assertIn("disabled by default", rep_unavail["confidence_assessment"]["calibrated_risk_note"])

        # 2. Loading/inference runtime error -> MODEL ERROR (distinct from MODEL UNAVAILABLE)
        rep_err = analyze_email_text(
            "Subject: Routine Statement\n\nStatement ready.",
            config={"model_loader": lambda **kw: (None, None, MODEL_STATUS_ERROR, "CUDA OOM / weight parse error")},
        )
        self.assertEqual(rep_err["analysis_status"], "error")
        self.assertEqual(rep_err["model_metadata"]["model_status"], MODEL_STATUS_ERROR)
        self.assertEqual(rep_err["output_policy"], POLICY_MODEL_ERROR)
        self.assertEqual(rep_err["classification"]["output_policy"], "MODEL ERROR")
        self.assertEqual(rep_err["classification"]["semantic_verdict"], "unknown")
        self.assertIsNone(rep_err["classification"]["confidence"])

        # 3. Successful load + uncertain prediction preserves raw_model_output and loaded status
        rep_unc = analyze_email_text(
            "Subject: Stock SIP\n\nYour Stock SIP order has been placed.",
            config={"custom_classifier": self._phish_stub(conf=0.9968)},
        )
        self.assertEqual(rep_unc["model_metadata"]["model_status"], MODEL_STATUS_LOADED)
        self.assertEqual(rep_unc["raw_model_output"]["raw_label"], "LABEL_1")
        self.assertEqual(rep_unc["output_policy"], "UNCERTAIN")
        self.assertEqual(rep_unc["model_metadata"]["status_detail"], "MODEL OUTPUT UNCERTAIN")

        # 4. Offline missing cache status_detail explains offline cache-only + download disabled
        self.assertIn("MODEL NOT CACHED / UNAVAILABLE IN OFFLINE MODE", rep_unavail["model_metadata"]["status_detail"])
        self.assertIn("MODEL DOWNLOAD DISABLED", rep_unavail["model_metadata"]["status_detail"])

        # 5. Distinguish MODEL LOAD ERROR vs MODEL INFERENCE ERROR vs MODEL OUTPUT INVALID
        self.assertEqual(rep_err["model_metadata"]["status_detail"], "MODEL LOAD ERROR")

        def _failing_classifier(_text):
            raise RuntimeError("forward pass tensor mismatch")

        rep_inf_err = analyze_email_text(
            "Subject: Routine Statement\n\nStatement ready.",
            config={"custom_classifier": _failing_classifier},
        )
        self.assertEqual(rep_inf_err["output_policy"], POLICY_MODEL_ERROR)
        self.assertEqual(rep_inf_err["model_metadata"]["failure_stage"], "inference")
        self.assertEqual(rep_inf_err["model_metadata"]["status_detail"], "MODEL INFERENCE ERROR")

        for bad_out in (
            {"predicted_index": 0, "raw_label": "", "confidence": 0.9},
            {"predicted_index": 1, "raw_label": "LABEL_1", "confidence": float("nan")},
            {"predicted_index": "bad", "raw_label": "LABEL_1", "confidence": 0.95},
        ):
            with self.subTest(bad_out=bad_out):
                rep_bad = analyze_email_text(
                    "Subject: Test\n\nBody text.",
                    config={"custom_classifier": lambda _t, o=bad_out: o},
                )
                self.assertEqual(rep_bad["output_policy"], "MODEL OUTPUT INVALID")
                self.assertEqual(rep_bad["classification"]["semantic_verdict"], "unknown")
                self.assertIsNone(rep_bad["classification"]["confidence"])
                self.assertEqual(rep_bad["model_metadata"]["status_detail"], "MODEL OUTPUT INVALID")


if __name__ == "__main__":
    unittest.main()
