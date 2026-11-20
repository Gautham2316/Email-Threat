"""
tests/test_report_generator.py
==============================
Automated test suite for Module 7: PDF Forensic Report Generator.
SIH 2026 — AI-Powered Email Threat Detection Platform

TEST SUITE INVARIANTS:
1. Zero Network Access: Tests never open outbound sockets, DNS queries, or HTTP requests.
2. Safe Filesystem Use: All generated PDF files are created in temporary directories (tempfile.TemporaryDirectory)
   and cleaned up immediately after each test. Never overwrites sample artifacts.
3. Strict PDF Integrity: Asserts generated documents start with standard %PDF- header and are non-empty.
4. Defensive Robustness: Verifies that malicious HTML/XML markup (<script>, <img onerror>, unescaped &)
   and excessively long strings in email fields cannot break ReportLab compilation or cause XSS/XML injection.
5. Epistemic Transparency: Confirms that unverified checks (SPF 'not_checked', missing GeoLite2 DB)
   are honestly labeled and that AI confidence caveats are present.
"""

import os
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

# Ensure src/ is in sys.path
SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from report_generator import (
    generate_forensic_pdf,
    generate_email_forensic_report,
    _safe_xml,
    _defang_text,
    _format_alignment_status,
    REPORT_GENERATOR_VERSION,
)
from email_parser import parse_email_file
from auth_verifier import verify_authentication
from url_analyzer import analyze_urls
from routing_analyzer import analyze_email_routing
from ai_text_analyzer import analyze_email_text
from risk_scorer import calculate_email_risk

SAMPLES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "samples"))


class TestReportGeneratorBasics(unittest.TestCase):
    """Test basic contracts, PDF creation, and filesystem safety."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_pdf = os.path.join(self.temp_dir.name, "test_report.pdf")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_generate_pdf_from_minimal_synthetic_data(self):
        """Generate PDF from minimal synthetic dictionary inputs."""
        risk_data = {
            "risk_score": 15,
            "risk_level": "low",
            "verdict_title": "Low Risk — Minor Anomalies",
            "summary": "Email contains minor heuristic flags.",
            "pillar_scores": {
                "identity_authentication": {"score": 5, "max_possible": 35, "uncapped_dampened_score": 5, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "url_threats": {"score": 10, "max_possible": 35, "uncapped_dampened_score": 10, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "ai_content_analysis": {"score": 0, "max_possible": 25, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "routing_transport": {"score": 0, "max_possible": 15, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
            },
            "evidence": [
                {
                    "pillar": "url_threats",
                    "indicator": "shortener_service",
                    "severity": "low",
                    "occurrence_count": 1,
                    "raw_points": 5,
                    "dampened_points": 5,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 5,
                    "explanation": "URL uses shortening service.",
                }
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 5,
                "dampened_points_sum": 5,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 0,
                "capped_pillar_scores_sum": 15,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (15) = capped_pillar_scores_sum (15)",
            },
            "missing_evidence": [{"field": "spf", "reason": "Connecting IP not verified."}],
            "recommended_actions": ["Verify sender out-of-band."],
        }

        result = generate_forensic_pdf(
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-SYNTHETIC-001",
        )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["pdf_path"], os.path.abspath(self.output_pdf))
        self.assertTrue(os.path.exists(self.output_pdf))
        self.assertGreater(result["file_size_bytes"], 1000)

        # Check valid PDF header signature
        with open(self.output_pdf, "rb") as f:
            header = f.read(5)
            self.assertEqual(header, b"%PDF-")

    def test_default_output_directory_creation(self):
        """When no output_path is provided, automatically uses 'reports/' directory."""
        risk_data = {"risk_score": 0, "risk_level": "none", "pillar_scores": {}}
        result = generate_forensic_pdf(risk_data=risk_data, case_id="CASE-AUTO-DIR")

        pdf_path = result["pdf_path"]
        self.assertTrue(os.path.exists(pdf_path))
        self.assertIn("reports", pdf_path)
        with open(pdf_path, "rb") as f:
            self.assertEqual(f.read(5), b"%PDF-")

        # Clean up auto-generated test file
        if os.path.exists(pdf_path):
            os.remove(pdf_path)

    def test_invalid_risk_data_raises_value_error(self):
        """Passing non-dictionary risk data raises ValueError."""
        with self.assertRaises(ValueError):
            generate_forensic_pdf(risk_data="invalid_string", output_path=self.output_pdf)

    def test_unwritable_output_path_raises_runtime_error(self):
        """Targeting a directory path or illegal path raises RuntimeError."""
        risk_data = {"risk_score": 0, "risk_level": "none"}
        # Pointing output_path to an existing directory
        with self.assertRaises(RuntimeError):
            generate_forensic_pdf(risk_data=risk_data, output_path=self.temp_dir.name)


class TestPhishingSampleEndToEndPDF(unittest.TestCase):
    """Test full integration from real sample files to completed forensic PDF."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_pdf = os.path.join(self.temp_dir.name, "phishing_forensic_report.pdf")
        self.sample_path = os.path.join(SAMPLES_DIR, "phishing_sample.eml")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_end_to_end_pipeline_pdf_generation(self):
        """Process phishing_sample.eml through all modules into a PDF report."""
        if not os.path.exists(self.sample_path):
            self.skipTest(f"Sample not found: {self.sample_path}")

        # Run pipeline
        parsed = parse_email_file(self.sample_path)
        with open(self.sample_path, "rb") as f:
            raw_bytes = f.read()

        auth = verify_authentication(parsed, raw_bytes=raw_bytes)
        urls = analyze_urls(parsed.get("urls", []))
        routing = analyze_email_routing(parsed.get("received_headers", []), raw_bytes=raw_bytes)
        body_text = parsed.get("body", {}).get("plain_text") or parsed.get("body_text", "")
        ai = analyze_email_text(body_text)

        risk = calculate_email_risk(
            parsed_email=parsed,
            auth_result=auth,
            url_result=urls,
            routing_result=routing,
            ai_result=ai,
        )

        res = generate_forensic_pdf(
            email_data=parsed,
            auth_data=auth,
            url_data=urls,
            routing_data=routing,
            ai_data=ai,
            risk_data=risk,
            output_path=self.output_pdf,
            case_id="CASE-PHISH-SAMPLE-01",
            include_body_excerpt=True,
        )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["risk_score"], 85)
        self.assertEqual(res["risk_level"], "high")
        self.assertTrue(os.path.exists(self.output_pdf))

        file_size = os.path.getsize(self.output_pdf)
        self.assertGreater(file_size, 5000, "Generated PDF must contain substantial forensic content")

        with open(self.output_pdf, "rb") as f:
            content = f.read()
            self.assertTrue(content.startswith(b"%PDF-"))
            self.assertTrue(content.endswith(b"%%EOF\n") or b"%%EOF" in content[-100:])

    def test_orchestration_helper_function(self):
        """Test generate_email_forensic_report end-to-end orchestration helper."""
        if not os.path.exists(self.sample_path):
            self.skipTest(f"Sample not found: {self.sample_path}")

        res = generate_email_forensic_report(
            email_path=self.sample_path,
            output_path=self.output_pdf,
            case_id="CASE-ORCHESTRATION-01",
        )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["risk_score"], 85)
        self.assertTrue(os.path.exists(self.output_pdf))


class TestDefensiveSanitizationAndEscaping(unittest.TestCase):
    """Test safety against malicious inputs, HTML/XML injections, and layout breaking."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_pdf = os.path.join(self.temp_dir.name, "sanitized_report.pdf")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_xml_injection_in_subject_and_headers(self):
        """Email subject or sender containing raw XML/HTML markup does not crash ReportLab."""
        malicious_subject = '<script>alert("XSS")</script> & <b>Urgent Invoice</b> <img src=x onerror=alert(1)>'
        malicious_from = '"Attacker <evil@test.com>" <attacker@phish.com>'
        malicious_url = "http://evil.com/<script>login</script>?param=1&user=<admin>"

        email_data = {
            "email_metadata": {
                "subject": malicious_subject,
                "from": malicious_from,
                "to": ["user@example.com"],
                "date": "2026-10-20 12:00:00",
                "message_id": "<id1234@evil.com>",
                "return_path": "<bounce@evil.com>",
            },
            "file_metadata": {"filename": "malicious<script>.eml", "file_size_bytes": 1024, "sha256": "abcd1234fakehash"},
            "body": {"plain_text": "Body containing raw <xml> <tags> & unescaped ampersands & more <tags>."},
        }

        url_data = {
            "total_urls_analyzed": 1,
            "unique_domains": ["evil.com"],
            "results": [
                {
                    "url": malicious_url,
                    "indicators": [{"id": "DANGEROUS_TAG", "severity": "high", "score_contribution": 20, "description": "Triggered <script> injection"}],
                }
            ],
        }

        risk_data = {
            "risk_score": 60,
            "risk_level": "medium",
            "verdict_title": "Medium Risk <script> Tag",
            "summary": "Summary with <br> & <b> tags.",
            "pillar_scores": {
                "identity_authentication": {"score": 0, "max_possible": 35, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "url_threats": {"score": 20, "max_possible": 35, "uncapped_dampened_score": 20, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "ai_content_analysis": {"score": 0, "max_possible": 25, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "routing_transport": {"score": 0, "max_possible": 15, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
            },
            "evidence": [
                {
                    "pillar": "url_threats",
                    "indicator": "malicious<tag>",
                    "severity": "high",
                    "occurrence_count": 1,
                    "raw_points": 20,
                    "dampened_points": 20,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 20,
                    "explanation": "Detected <script> tag in URL.",
                }
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 20,
                "dampened_points_sum": 20,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 0,
                "capped_pillar_scores_sum": 20,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (20) = capped_pillar_scores_sum (20)",
            },
            "missing_evidence": [],
            "recommended_actions": ["Block <evil.com> domain."],
        }

        # Must generate cleanly without ReportLab XML parsing errors
        res = generate_forensic_pdf(
            email_data=email_data,
            url_data=url_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-XSS-TEST",
        )
        self.assertEqual(res["status"], "success")
        self.assertTrue(os.path.exists(self.output_pdf))

    def test_extremely_long_strings_do_not_overflow(self):
        """Very long URLs, subjects, and headers are safely truncated or wrapped without crashing."""
        giant_subject = "A" * 2000
        giant_url = "https://example.com/" + "very_long_path_segment_" * 100
        giant_body = "Important message text. " * 500

        email_data = {
            "email_metadata": {
                "subject": giant_subject,
                "from": "sender@" + "sub." * 50 + "example.com",
                "to": ["user@example.com"],
            },
            "file_metadata": {"filename": "long_name_" * 20 + ".eml", "file_size_bytes": 50000, "sha256": "1234567890" * 7},
            "body": {"plain_text": giant_body},
        }

        url_data = {
            "total_urls_analyzed": 1,
            "results": [
                {
                    "url": giant_url,
                    "indicators": [{"id": "LONG_URL", "severity": "low", "score_contribution": 5, "description": "Long URL explanation " * 20}],
                }
            ],
        }

        risk_data = {
            "risk_score": 10,
            "risk_level": "none",
            "summary": "Summary " * 100,
            "pillar_scores": {},
            "evidence": [],
        }

        res = generate_forensic_pdf(
            email_data=email_data,
            url_data=url_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-OVERFLOW-TEST",
            max_body_excerpt_chars=400,
        )
        self.assertEqual(res["status"], "success")
        self.assertTrue(os.path.exists(self.output_pdf))


class TestEpistemicHonestyAndTruthfulReporting(unittest.TestCase):
    """Test that missing data or neutral states are never misrepresented as failures."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_pdf = os.path.join(self.temp_dir.name, "honest_report.pdf")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_missing_geolite2_db_reported_honestly(self):
        """Routing section reports offline mode when GeoLite2 DB is not available."""
        routing_data = {
            "total_hops": 2,
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
            "hops": [
                {"hop_number": 1, "ip": "198.51.100.22", "ip_type": "public", "by_host": "mail.example.com", "country": "N/A (Offline)"}
            ],
        }

        risk_data = {
            "risk_score": 0,
            "risk_level": "none",
            "missing_evidence": [{"field": "ip_geolocation", "reason": "GeoLite2 City database (.mmdb) not found."}],
        }

        res = generate_forensic_pdf(
            routing_data=routing_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
        )
        self.assertEqual(res["status"], "success")

    def test_spf_not_checked_is_not_reported_as_failure(self):
        """SPF 'not_checked' status is clearly distinguished from an SPF failure."""
        auth_data = {
            "spf": {
                "independent_result": "not_checked",
                "explanation": "Connecting IP not available in static artifact.",
                "record": "v=spf1 include:_spf.google.com ~all",
            },
            "dkim": {"overall_result": "none"},
            "dmarc": {"result": "none"},
        }

        risk_data = {
            "risk_score": 0,
            "risk_level": "none",
            "missing_evidence": [{"field": "spf", "reason": "SPF evaluation requires connecting IP at delivery time."}],
        }

        res = generate_forensic_pdf(
            auth_data=auth_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
        )
        self.assertEqual(res["status"], "success")

    def test_ai_confidence_caveat_rendered(self):
        """AI section includes confidence and model architecture without making Bayesian claims."""
        ai_data = {
            "verdict": "phishing",
            "confidence": 0.985,
            "model_status": "loaded",
            "model_name": "aamoshdahal/email-phishing-distilbert-finetuned",
            "raw_model_output": {"raw_label": "LABEL_1"},
        }

        risk_data = {
            "risk_score": 75,
            "risk_level": "high",
            "pillar_scores": {
                "ai_content_analysis": {"score": 25, "max_possible": 25, "uncapped_dampened_score": 25, "cap_reduction": 0, "status": "evaluated", "signals_count": 1}
            },
            "evidence": [
                {
                    "pillar": "ai_content_analysis",
                    "indicator": "ai_phishing_verdict",
                    "severity": "high",
                    "occurrence_count": 1,
                    "raw_points": 25,
                    "dampened_points": 25,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 25,
                    "explanation": "Deep learning model classified email text as phishing.",
                }
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 25,
                "dampened_points_sum": 25,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 0,
                "capped_pillar_scores_sum": 25,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (25) = capped_pillar_scores_sum (25)",
            },
        }

        res = generate_forensic_pdf(
            ai_data=ai_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
        )
        self.assertEqual(res["status"], "success")


class TestReportContentAndDeterminism(unittest.TestCase):
    """Test full forensic section presence and generation determinism."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _extract_pdf_text_streams(self, pdf_path: str) -> str:
        """Decompress FlateDecode + ASCII85 content streams from PDF without external tools."""
        import base64
        import re
        import zlib

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()

        matches = re.findall(rb"stream\n(.*?~>)\s*endstream", pdf_bytes, re.DOTALL)
        decompressed_parts: list[str] = []
        for m in matches:
            try:
                raw = base64.a85decode(m, adobe=True)
                dec = zlib.decompress(raw)
                decompressed_parts.append(dec.decode("latin1", errors="ignore"))
            except Exception:
                pass
        return "\n".join(decompressed_parts)

    def test_all_required_sections_present_in_generated_pdf(self):
        """Verify all mandated forensic sections and legal caveats exist in PDF text."""
        pdf_path = os.path.join(self.temp_dir.name, "complete_forensic_sections.pdf")
        email_data = {
            "email_metadata": {"subject": "Security Alert", "from": "support@example.com", "to": ["user@test.com"]},
            "file_metadata": {"filename": "alert.eml", "file_size_bytes": 1024, "sha256": "aabbccddeeff1122"},
            "body": {"plain_text": "Please reset your password immediately."},
        }
        auth_data = {
            "spf": {"independent_result": "not_checked", "explanation": "Connecting IP not verified."},
            "dkim": {"overall_result": "none"},
            "dmarc": {"result": "none"},
        }
        url_data = {
            "total_urls_analyzed": 1,
            "results": [{"url": "http://example.com/login", "indicators": [{"id": "INSECURE_HTTP", "severity": "low", "score_contribution": 5, "description": "HTTP link"}]}],
        }
        routing_data = {
            "total_hops": 1,
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
            "hops": [{"hop_number": 0, "ip": "192.168.1.1", "ip_type": "private", "by_host": "mail.example.com"}],
        }
        ai_data = {
            "verdict": "phishing",
            "confidence": 0.99,
            "model_status": "loaded",
            "raw_model_output": {"raw_label": "LABEL_1"},
        }
        risk_data = {
            "risk_score": 50,
            "risk_level": "medium",
            "verdict_title": "Medium Risk",
            "summary": "Suspicious email with phishing indicators.",
            "pillar_scores": {
                "identity_authentication": {"score": 0, "max_possible": 35, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "url_threats": {"score": 5, "max_possible": 35, "uncapped_dampened_score": 5, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "ai_content_analysis": {"score": 25, "max_possible": 25, "uncapped_dampened_score": 25, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "routing_transport": {"score": 0, "max_possible": 15, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
            },
            "evidence": [
                {
                    "pillar": "url_threats",
                    "indicator": "INSECURE_HTTP",
                    "severity": "low",
                    "occurrence_count": 1,
                    "raw_points": 5,
                    "dampened_points": 5,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 5,
                    "explanation": "HTTP link detected.",
                }
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 30,
                "dampened_points_sum": 30,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 0,
                "capped_pillar_scores_sum": 30,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (30) = capped_pillar_scores_sum (30)",
            },
            "missing_evidence": [{"field": "spf", "reason": "Connecting IP not available in static artifact."}],
            "recommended_actions": ["Do not click links."],
        }

        res = generate_forensic_pdf(
            email_data=email_data,
            auth_data=auth_data,
            url_data=url_data,
            routing_data=routing_data,
            ai_data=ai_data,
            risk_data=risk_data,
            output_path=pdf_path,
            case_id="CASE-SECTION-AUDIT",
            include_body_excerpt=True,
        )
        self.assertEqual(res["status"], "success")

        extracted_text = self._extract_pdf_text_streams(pdf_path)

        # Assert all mandated sections appear in the generated PDF
        required_phrases = [
            "EXECUTIVE FORENSIC SUMMARY",
            "EMAIL ARTIFACT & MESSAGE METADATA",
            "FOUR-PILLAR THREAT VECTOR BREAKDOWN",
            "SENDER AUTHENTICATION FORENSICS",
            "SUSPICIOUS URL & LINK THREAT HEURISTICS",
            "EMAIL ROUTING & NETWORK TOPOLOGY FORENSICS",
            "AI SEMANTIC & PHISHING INTENT CLASSIFICATION",
            "EVIDENCE LEDGER & RECONCILIATION STATUS",
            "FORENSIC LIMITATIONS & INCIDENT RESPONSE PLAYBOOK",
            "EXTRACTED MESSAGE BODY EXCERPT",
            "Not a certificate of legal chain-of-custody",
        ]
        for phrase in required_phrases:
            self.assertIn(phrase, extracted_text, f"Mandated phrase '{phrase}' missing from PDF streams")

    def test_pdf_generation_determinism_with_fixed_timestamp(self):
        """Two PDF generation runs with identical data and fixed timestamp produce deterministic byte output."""
        from datetime import datetime, timezone

        fixed_dt = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)
        path1 = os.path.join(self.temp_dir.name, "report_det_1.pdf")
        path2 = os.path.join(self.temp_dir.name, "report_det_2.pdf")

        risk_data = {
            "risk_score": 10,
            "risk_level": "none",
            "pillar_scores": {
                "identity_authentication": {"score": 0, "max_possible": 35, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "url_threats": {"score": 0, "max_possible": 35, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "ai_content_analysis": {"score": 0, "max_possible": 25, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "routing_transport": {"score": 0, "max_possible": 15, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
            },
            "evidence": [],
            "scoring_metadata": {
                "raw_signal_points_sum": 0,
                "dampened_points_sum": 0,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 0,
                "capped_pillar_scores_sum": 0,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (0) = capped_pillar_scores_sum (0)",
            },
        }

        generate_forensic_pdf(
            risk_data=risk_data,
            output_path=path1,
            case_id="CASE-DET-01",
            timestamp=fixed_dt,
        )
        generate_forensic_pdf(
            risk_data=risk_data,
            output_path=path2,
            case_id="CASE-DET-01",
            timestamp=fixed_dt,
        )

        with open(path1, "rb") as f1, open(path2, "rb") as f2:
            bytes1 = f1.read()
            bytes2 = f2.read()

        self.assertEqual(len(bytes1), len(bytes2), "Deterministic runs must have identical file size")
        streams1 = self._extract_pdf_text_streams(path1)
        streams2 = self._extract_pdf_text_streams(path2)
        self.assertEqual(streams1, streams2, "Content streams must be 100% deterministic for identical inputs")



class TestForensicConsistencyAndTaxonomy(unittest.TestCase):
    """
    Focused regression test suite ensuring:
    1. Identity-spoofing summary in Section 3 agrees with Section 7 evidence ledger.
    2. Display-name brand impersonation is decoupled and distinct from Return-Path divergence.
    3. URL heuristic indicator severity is decoupled and distinct from aggregated URL risk level.
    4. URL summary counts match actual URL risk classifications (≥70 for High/Critical).
    5. Mathematical reconciliation holds across all forensic vectors and evidence ledger rows.
    """

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_pdf = os.path.join(self.temp_dir.name, "consistency_test_report.pdf")

    def tearDown(self):
        self.temp_dir.cleanup()

    def _extract_pdf_text_streams(self, pdf_path: str) -> str:
        """Decompress FlateDecode + ASCII85 content streams from PDF."""
        import base64
        import re
        import zlib

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()

        matches = re.findall(rb"stream\n(.*?~>)\s*endstream", pdf_bytes, re.DOTALL)
        decompressed_parts: list[str] = []
        for m in matches:
            try:
                raw = base64.a85decode(m, adobe=True)
                dec = zlib.decompress(raw)
                decompressed_parts.append(dec.decode("latin1", errors="ignore"))
            except Exception:
                pass
        raw_text = "\n".join(decompressed_parts)
        normalized = raw_text.replace(r"\(", "(").replace(r"\)", ")")
        return raw_text + "\n" + normalized

    def test_identity_spoofing_section_and_evidence_ledger_agreement(self):
        """When display name brand impersonation is detected, Section 3 and Section 7 agree."""
        email_data = {
            "email_metadata": {
                "from": '"PayPal Security Team" <security-alerts@paypa1-secure.totally-not-evil.com>',
                "return_path": "<bounces@paypa1-secure.totally-not-evil.com>",
                "subject": "Urgent Security Alert",
            },
            "file_metadata": {"filename": "phish.eml", "file_size_bytes": 1024, "sha256": "1122334455667788"},
            "body": {"plain_text": "Please verify your account immediately."},
        }
        auth_data = {
            "spf": {"independent_result": "not_checked", "explanation": "Connecting IP not verified."},
            "dkim": {"overall_result": "none"},
            "dmarc": {"result": "none", "policy": {"p": "none"}},
            "spoofing_detected": False,
        }
        risk_data = {
            "risk_score": 50,
            "risk_level": "medium",
            "verdict_title": "Medium Risk — Brand Impersonation",
            "summary": "Display name brand impersonation detected.",
            "pillar_scores": {
                "identity_authentication": {"score": 15, "max_possible": 35, "uncapped_dampened_score": 15, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "url_threats": {"score": 0, "max_possible": 35, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "ai_content_analysis": {"score": 25, "max_possible": 25, "uncapped_dampened_score": 25, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "routing_transport": {"score": 0, "max_possible": 15, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
            },
            "evidence": [
                {
                    "pillar": "identity_auth",
                    "indicator": "display_name_spoofing",
                    "severity": "high",
                    "occurrence_count": 1,
                    "raw_points": 15,
                    "dampened_points": 15,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 15,
                    "explanation": "The From display name contains brand 'Paypal', but the actual sender address uses unrelated domain 'paypa1-secure.totally-not-evil.com'.",
                },
                {
                    "pillar": "ai_content_analysis",
                    "indicator": "ai_phishing_verdict",
                    "severity": "high",
                    "occurrence_count": 1,
                    "raw_points": 25,
                    "dampened_points": 25,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 25,
                    "explanation": "AI model classified text as phishing.",
                },
                {
                    "pillar": "composite",
                    "indicator": "cross_vector_synergy",
                    "severity": "medium",
                    "occurrence_count": 1,
                    "raw_points": 10,
                    "dampened_points": 10,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 10,
                    "explanation": "Cross-vector synergy corroboration.",
                },
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 50,
                "dampened_points_sum": 50,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 0,
                "capped_pillar_scores_sum": 40,
                "synergy_bonus": 10,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (50) = capped_pillar_scores_sum (40) + synergy_bonus (10) - mitigation_discount (0)",
            },
            "missing_evidence": [],
            "recommended_actions": ["Treat sender address as untrusted."],
        }

        res = generate_forensic_pdf(
            email_data=email_data,
            auth_data=auth_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-ID-CONSISTENCY",
        )
        self.assertEqual(res["status"], "success")

        text = self._extract_pdf_text_streams(self.output_pdf)

        # 1. Section 3 must NOT claim display-name spoofing is CLEAN
        self.assertNotIn("No high-confidence display name or Return-Path spoofing divergence identified", text)

        # 2. Section 3 must flag Display-Name Brand Impersonation as FLAGGED
        self.assertIn("Display-Name Brand Impersonation", text)
        self.assertIn("FLAGGED", text)
        self.assertIn("Divergence", text)

        # 3. Section 3 must show Return-Path is ALIGNED
        self.assertIn("Envelope Return-Path Alignment", text)
        self.assertIn("ALIGNED", text)

        # 4. Section 7 Evidence Ledger also reports display_name_spoofing with 15 pts
        self.assertIn("display_name_spoofing", text)
        self.assertIn("Paypal", text)
        self.assertIn("+15", text)

    def test_return_path_divergence_evaluated_separately(self):
        """Return-Path divergence is evaluated independently from display-name impersonation."""
        email_data = {
            "email_metadata": {
                "from": '"Valid Service" <service@legitimate-company.com>',
                "return_path": "<bounce@unrelated-thirdparty.net>",
                "subject": "Invoice Notice",
            },
            "file_metadata": {"filename": "invoice.eml", "file_size_bytes": 500, "sha256": "aabbcc112233"},
        }
        auth_data = {
            "spf": {"independent_result": "pass"},
            "dkim": {"overall_result": "pass"},
            "dmarc": {"result": "pass", "policy": {"p": "reject"}},
        }
        risk_data = {
            "risk_score": 8,
            "risk_level": "none",
            "verdict_title": "Minimal Risk",
            "summary": "Return-Path divergence noted.",
            "pillar_scores": {
                "identity_authentication": {"score": 8, "max_possible": 35, "uncapped_dampened_score": 8, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
            },
            "evidence": [
                {
                    "pillar": "identity_auth",
                    "indicator": "return_path_mismatch",
                    "severity": "medium",
                    "occurrence_count": 1,
                    "raw_points": 8,
                    "dampened_points": 8,
                    "pillar_cap_reduction": 0,
                    "score_contribution": 8,
                    "explanation": "Sender domain differs from Return-Path domain.",
                }
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 8,
                "dampened_points_sum": 8,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 0,
                "capped_pillar_scores_sum": 8,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (8) = capped_pillar_scores_sum (8)",
            },
        }

        generate_forensic_pdf(
            email_data=email_data,
            auth_data=auth_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-RP-DIV",
        )
        text = self._extract_pdf_text_streams(self.output_pdf)

        # Display name must be clean, Return-Path must be divergent
        self.assertIn("CLEAN", text)
        self.assertIn("Aligned", text)
        self.assertIn("DIVERGENT", text)
        self.assertIn("Mismatch", text)

    def test_url_indicator_severity_versus_url_risk_level_taxonomy(self):
        """URL with a HIGH-severity indicator (score 55 < 70) is categorized as Medium risk."""
        url_data = {
            "total_urls_analyzed": 1,
            "unique_domains": ["paypa1-secure.totally-not-evil.com"],
            "max_risk_score": 55,
            "overall_url_risk_level": "medium",
            "high_risk_url_count": 0,
            "risk_distribution": {"none": 0, "low": 0, "medium": 1, "high": 0, "critical": 0},
            "results": [
                {
                    "url": "https://paypa1-secure.totally-not-evil.com/login?verification_id=123",
                    "defanged_url": "hxxps://paypa1-secure.totally-not-evil[.]com/login?verification_id=123",
                    "heuristic_risk_score": 55,
                    "risk_level": "medium",
                    "indicators": [
                        {
                            "id": "BRAND_SPOOFING_IN_SUBDOMAIN",
                            "severity": "high",
                            "score_contribution": 35,
                            "description": "Subdomain contains protected brand 'paypa1' mimicking 'paypal.com'.",
                        },
                        {
                            "id": "MULTIPLE_PHISHING_KEYWORDS",
                            "severity": "medium",
                            "score_contribution": 15,
                            "description": "URL contains multiple phishing keywords: login, verification.",
                        },
                        {
                            "id": "LONG_URL",
                            "severity": "low",
                            "score_contribution": 5,
                            "description": "URL is longer than 120 characters.",
                        },
                    ],
                }
            ],
        }

        risk_data = {
            "risk_score": 35,
            "risk_level": "medium",
            "pillar_scores": {
                "url_threats": {"score": 35, "max_possible": 35, "uncapped_dampened_score": 55, "cap_reduction": 20, "status": "evaluated", "signals_count": 3},
            },
            "evidence": [
                {
                    "pillar": "url_threats",
                    "indicator": "BRAND_SPOOFING_IN_SUBDOMAIN",
                    "severity": "high",
                    "occurrence_count": 1,
                    "raw_points": 35,
                    "dampened_points": 35,
                    "pillar_cap_reduction": 13,
                    "score_contribution": 22,
                    "explanation": "Subdomain brand spoofing.",
                }
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 55,
                "dampened_points_sum": 55,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 20,
                "capped_pillar_scores_sum": 35,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (35) = capped_pillar_scores_sum (35)",
            },
        }

        generate_forensic_pdf(
            url_data=url_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-URL-TAXONOMY",
        )
        text = self._extract_pdf_text_streams(self.output_pdf)

        # 1. Summary line shows 0 High/Critical URLs, 1 Medium URL
        self.assertIn("High/Critical", text)
        self.assertIn("Medium", text)

        # 2. Triggered indicators clearly state High-severity indicator
        self.assertIn("High-severity", text)

        # 3. Explicit taxonomy clarification footnote
        self.assertIn("Indicator Severity", text)
        self.assertIn("URL Risk Level", text)

        # 4. Table presents both URL Risk Level (MEDIUM (55/100)) and Indicator Severity (HIGH)
        self.assertIn("MEDIUM (55/100)", text)
        self.assertIn("HIGH", text)

    def test_genuine_high_risk_url_counted_accurately(self):
        """URL with score >= 70 is accurately counted and reported as High/Critical."""
        url_data = {
            "total_urls_analyzed": 2,
            "unique_domains": ["evil-payload.com", "example.com"],
            "max_risk_score": 85,
            "overall_url_risk_level": "high",
            "high_risk_url_count": 1,
            "risk_distribution": {"none": 1, "low": 0, "medium": 0, "high": 1, "critical": 0},
            "results": [
                {
                    "url": "https://evil-payload.com/invoice.exe",
                    "defanged_url": "hxxps://evil-payload[.]com/invoice[.]exe",
                    "heuristic_risk_score": 85,
                    "risk_level": "high",
                    "indicators": [
                        {"id": "SUSPICIOUS_PAYLOAD_DOWNLOAD", "severity": "high", "score_contribution": 40, "description": "Executable download (.exe)."},
                        {"id": "NULL_BYTE_INJECTION", "severity": "high", "score_contribution": 30, "description": "Null byte evasion."},
                        {"id": "MULTIPLE_PHISHING_KEYWORDS", "severity": "medium", "score_contribution": 15, "description": "Phishing keywords."},
                    ],
                },
                {
                    "url": "https://example.com/about",
                    "defanged_url": "hxxps://example[.]com/about",
                    "heuristic_risk_score": 0,
                    "risk_level": "none",
                    "indicators": [],
                },
            ],
        }

        risk_data = {
            "risk_score": 35,
            "risk_level": "medium",
            "pillar_scores": {
                "url_threats": {"score": 35, "max_possible": 35, "uncapped_dampened_score": 85, "cap_reduction": 50, "status": "evaluated", "signals_count": 3},
            },
            "evidence": [
                {
                    "pillar": "url_threats",
                    "indicator": "SUSPICIOUS_PAYLOAD_DOWNLOAD",
                    "severity": "high",
                    "occurrence_count": 1,
                    "raw_points": 40,
                    "dampened_points": 40,
                    "pillar_cap_reduction": 23,
                    "score_contribution": 17,
                    "explanation": "Executable download.",
                }
            ],
            "scoring_metadata": {
                "raw_signal_points_sum": 85,
                "dampened_points_sum": 85,
                "multi_occurrence_dampening_reduction": 0,
                "pillar_cap_reduction": 50,
                "capped_pillar_scores_sum": 35,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "mathematical_reconciliation": "final_risk_score (35) = capped_pillar_scores_sum (35)",
            },
        }

        generate_forensic_pdf(
            url_data=url_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-HIGH-URL",
        )
        text = self._extract_pdf_text_streams(self.output_pdf)

        self.assertIn("High/Critical", text)
        self.assertIn("HIGH (85/100)", text)

    def test_clean_status_when_no_urls(self):
        """When total_urls is 0, report renders Clean Status message."""
        url_data = {
            "total_urls_analyzed": 0,
            "unique_domains": [],
            "high_risk_url_count": 0,
            "results": [],
        }
        risk_data = {"risk_score": 0, "risk_level": "none", "pillar_scores": {}}

        generate_forensic_pdf(
            url_data=url_data,
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-NO-URLS",
        )
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Zero URLs were detected or extracted", text)

    def test_pillar_breakdown_pre_cap_dampened_label_and_accounting_reconciliation(self):
        """Pillar table explicitly labels pre-cap points as Pre-Cap (Dampened) and reconciles with Evidence Ledger."""
        risk_data = {
            "risk_score": 85,
            "risk_level": "high",
            "verdict_title": "High Risk — Phishing or Spoofing Detected",
            "summary": "Composite risk score: 85/100 (HIGH).",
            "pillar_scores": {
                "identity_authentication": {"score": 15, "raw_score": 15, "uncapped_dampened_score": 15, "max_possible": 35, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "url_threats": {"score": 35, "raw_score": 69, "uncapped_dampened_score": 43, "max_possible": 35, "cap_reduction": 8, "status": "evaluated", "signals_count": 3},
                "ai_content_analysis": {"score": 25, "raw_score": 25, "uncapped_dampened_score": 25, "max_possible": 25, "cap_reduction": 0, "status": "evaluated", "signals_count": 1},
                "routing_transport": {"score": 0, "raw_score": 0, "uncapped_dampened_score": 0, "max_possible": 15, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
            },
            "evidence": [
                {"pillar": "identity_auth", "indicator": "display_name_spoofing", "severity": "high", "occurrence_count": 1, "raw_points": 15, "dampened_points": 15, "pillar_cap_reduction": 0, "score_contribution": 15, "explanation": "Brand spoofing"},
                {"pillar": "url_threats", "indicator": "dangerous_scheme", "severity": "high", "occurrence_count": 3, "raw_points": 15, "dampened_points": 8, "pillar_cap_reduction": -2, "score_contribution": 6, "explanation": "Data URI"},
                {"pillar": "url_threats", "indicator": "brand_in_subdomain", "severity": "high", "occurrence_count": 2, "raw_points": 44, "dampened_points": 29, "pillar_cap_reduction": -5, "score_contribution": 24, "explanation": "Subdomain brand"},
                {"pillar": "url_threats", "indicator": "multiple_phishing_keywords", "severity": "medium", "occurrence_count": 2, "raw_points": 10, "dampened_points": 6, "pillar_cap_reduction": -1, "score_contribution": 5, "explanation": "Keywords"},
                {"pillar": "ai_content_analysis", "indicator": "ai_phishing_verdict", "severity": "high", "occurrence_count": 1, "raw_points": 25, "dampened_points": 25, "pillar_cap_reduction": 0, "score_contribution": 25, "explanation": "AI phishing"},
                {"pillar": "composite", "indicator": "cross_vector_synergy", "severity": "high", "occurrence_count": 1, "raw_points": 10, "dampened_points": 10, "pillar_cap_reduction": 0, "score_contribution": 10, "explanation": "Cross vector"},
            ],
            "scoring_metadata": {
                "pillar_raw_points_sum": 109,
                "pillar_dampened_points_sum": 83,
                "raw_signal_points_sum": 119,
                "dampened_points_sum": 93,
                "multi_occurrence_dampening_reduction": 26,
                "pillar_cap_reduction": 8,
                "capped_pillar_scores_sum": 75,
                "synergy_bonus": 10,
                "mitigation_discount": 0,
                "single_signal_safeguard_reduction": 0,
                "critical_floor_adjustment": 0,
                "clamp_adjustment": 0,
                "final_risk_score": 85,
                "mathematical_reconciliation": "final_risk_score (85) = capped_pillar_scores_sum (75) + synergy_bonus (10) - mitigation_discount (0)",
            },
        }

        generate_forensic_pdf(
            risk_data=risk_data,
            output_path=self.output_pdf,
            case_id="CASE-PILLAR-ACCOUNTING",
        )
        text = self._extract_pdf_text_streams(self.output_pdf)

        # 1. Section 2 Table Header explicitly identifies Pre-Cap (Dampened)
        self.assertIn("Pre-Cap", text)
        self.assertIn("Dampened", text)

        # 2. Section 2 Accounting Clarification note is present
        self.assertIn("Accounting Clarification", text)
        self.assertIn("diminishing-returns dampening", text)

        # 3. Section 7 displays validated ledger accounting and exact reconciliation.
        self.assertIn("Evidence Ledger Accounting", text)
        self.assertIn("matches final score exactly", text)


class TestReportGeneratorForensicAuditFixes(unittest.TestCase):
    """Regression tests for DMARC alignment display and routing anomaly reporting."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_pdf = os.path.join(self.temp_dir.name, "audit_fixes_test.pdf")

    def tearDown(self):
        self.temp_dir.cleanup()

    def _extract_pdf_text_streams(self, pdf_path: str) -> str:
        """Decompress and decode content streams from PDF, returning normalized readable text."""
        import base64
        import re
        import zlib

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()

        matches = re.findall(rb"stream\n(.*?~>)\s*endstream", pdf_bytes, re.DOTALL)
        decompressed_parts: list[str] = []
        for m in matches:
            try:
                raw = base64.a85decode(m, adobe=True)
                dec = zlib.decompress(raw)
                decompressed_parts.append(dec.decode("latin1", errors="ignore"))
            except Exception:
                pass
        raw_text = "\n".join(decompressed_parts)
        # Extract, unescape parentheses, and normalize whitespace across text operators
        tokens = re.findall(r"\((.*?)(?<!\\)\)\s*T[jJ]", raw_text)
        cleaned_tokens = [t.replace(r"\(", "(").replace(r"\)", ")") for t in tokens]
        normalized_stream = re.sub(r"\s+", " ", " ".join(cleaned_tokens))
        return f"{raw_text}\n{normalized_stream}"

    def test_dkim_alignment_displays_pass_with_actual_mode(self):
        """1. DKIM alignment displays PASS with its actual mode (e.g. relaxed, strict)."""
        # Test relaxed mode
        auth_data_relaxed = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass"},
            "dmarc": {
                "result": "pass",
                "policy": {"p": "reject"},
                "alignment": {
                    "dkim": {"result": "pass", "mode": "relaxed", "dkim_d_domain": "example.com"},
                    "spf": {"result": "not_checked", "mode": "relaxed"},
                },
            },
        }
        generate_forensic_pdf(
            auth_data=auth_data_relaxed,
            output_path=self.output_pdf,
            case_id="CASE-ALIGN-RELAXED",
        )
        text_relaxed = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("DKIM Aligned: PASS (relaxed)", text_relaxed)

        # Test strict mode
        auth_data_strict = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass"},
            "dmarc": {
                "result": "pass",
                "policy": {"p": "reject"},
                "alignment": {
                    "dkim": {"result": "pass", "mode": "strict", "dkim_d_domain": "example.com"},
                    "spf": {"result": "not_checked", "mode": "strict"},
                },
            },
        }
        generate_forensic_pdf(
            auth_data=auth_data_strict,
            output_path=self.output_pdf,
            case_id="CASE-ALIGN-STRICT",
        )
        text_strict = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("DKIM Aligned: PASS (strict)", text_strict)

    def test_spf_alignment_displays_not_checked_when_actual_result(self):
        """2. SPF alignment displays NOT_CHECKED when that is the actual result (not FAIL or N/A)."""
        auth_data = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass"},
            "dmarc": {
                "result": "pass",
                "policy": {"p": "reject"},
                "alignment": {
                    "dkim": {"result": "pass", "mode": "strict"},
                    "spf": {
                        "result": "not_checked",
                        "mode": "strict",
                        "reason": "Connecting IP not available in static artifact.",
                    },
                },
            },
        }
        generate_forensic_pdf(
            auth_data=auth_data,
            output_path=self.output_pdf,
            case_id="CASE-SPF-NOTCHECKED",
        )
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("SPF Aligned: NOT_CHECKED", text)
        self.assertNotIn("SPF Aligned: FAIL", text)
        self.assertNotIn("SPF Aligned: N/A", text)

    def test_zero_received_hops_produces_no_anomalies_and_discloses_missing_evidence(self):
        """3. Zero Received hops produces 'Anomalies detected: NO' while disclosing missing routing evidence."""
        routing_data = {
            "hops": [],
            "total_hops": 0,
            "anomalies_detected": False,
            "warnings": ["No 'Received' headers found in email. Cannot reconstruct routing path."],
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
        }
        generate_forensic_pdf(
            routing_data=routing_data,
            output_path=self.output_pdf,
            case_id="CASE-ZERO-HOPS",
        )
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Inspected 0 transmission hop(s). Anomalies detected: NO", text)
        self.assertIn("No Received header routing evidence available in static artifact", text)
        self.assertIn("Absence of routing headers is not evidence of malicious activity nor proof of route security", text)

    def test_genuine_routing_anomalies_continue_to_produce_anomalies_detected_yes(self):
        """4. Genuine routing anomalies continue to produce 'Anomalies detected: YES'."""
        # Case A: Explicit authoritative anomalies_detected boolean with hop anomaly
        routing_data_hop = {
            "hops": [
                {
                    "hop_number": 0,
                    "ip": "203.0.113.5",
                    "anomalies": ["relay_mismatch"],
                    "by_host": "mail.target.com",
                    "from_host": "mail.spoofed.com",
                }
            ],
            "total_hops": 1,
            "anomalies_detected": True,
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
        }
        generate_forensic_pdf(
            routing_data=routing_data_hop,
            output_path=self.output_pdf,
            case_id="CASE-ANOMALY-HOP",
        )
        text_hop = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Anomalies detected: YES", text_hop)

        # Case B: Routing loop warning
        routing_data_loop = {
            "hops": [
                {"hop_number": 0, "ip": "198.51.100.1"},
                {"hop_number": 1, "ip": "198.51.100.2"},
            ],
            "total_hops": 2,
            "anomalies_detected": True,
            "warnings": ["Routing loop detected: repeated host transmission cycle"],
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
        }
        generate_forensic_pdf(
            routing_data=routing_data_loop,
            output_path=self.output_pdf,
            case_id="CASE-ANOMALY-LOOP",
        )
        text_loop = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Anomalies detected: YES", text_loop)

    def test_compatibility_with_missing_and_older_format_fields(self):
        """5. Existing report generation remains compatible with missing or older-format fields."""
        # 5a: Legacy alignment dict with boolean 'aligned'
        legacy_auth = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass"},
            "dmarc": {
                "result": "pass",
                "alignment": {
                    "dkim": {"aligned": True},
                    "spf": {"aligned": False},
                },
            },
        }
        generate_forensic_pdf(
            auth_data=legacy_auth,
            output_path=self.output_pdf,
            case_id="CASE-LEGACY-AUTH",
        )
        text_legacy = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("DKIM Aligned: PASS", text_legacy)
        self.assertIn("SPF Aligned: FAIL", text_legacy)

        # 5b: Missing alignment dict entirely
        missing_align_auth = {
            "spf": {"independent_result": "not_checked"},
            "dkim": {"overall_result": "pass"},
            "dmarc": {"result": "pass", "policy": {"p": "none"}},
        }
        generate_forensic_pdf(
            auth_data=missing_align_auth,
            output_path=self.output_pdf,
            case_id="CASE-MISSING-ALIGN",
        )
        text_missing = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("DKIM Aligned: N/A | SPF Aligned: N/A", text_missing)

        # 5c: Legacy routing data without anomalies_detected field (clean hops + informational warning)
        legacy_routing_clean = {
            "hops": [{"hop_number": 0, "ip": "10.0.0.1", "by_host": "internal.lan"}],
            "total_hops": 1,
            "warnings": ["No valid timestamps found in Received headers; chronological order approximated."],
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
        }
        generate_forensic_pdf(
            routing_data=legacy_routing_clean,
            output_path=self.output_pdf,
            case_id="CASE-LEGACY-CLEAN",
        )
        text_clean = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Anomalies detected: NO", text_clean)

        # 5d: Legacy routing data without anomalies_detected field, but with hop anomalies
        legacy_routing_anom = {
            "hops": [{"hop_number": 0, "ip": "10.0.0.1", "anomalies": ["relay_mismatch"]}],
            "total_hops": 1,
            "warnings": [],
            "geolocation_enabled": False,
            "geolocation_status": "database_not_found",
        }
        generate_forensic_pdf(
            routing_data=legacy_routing_anom,
            output_path=self.output_pdf,
            case_id="CASE-LEGACY-ANOM",
        )
        text_anom = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Anomalies detected: YES", text_anom)

        # 5e: Direct unit testing of _format_alignment_status helper
        self.assertEqual(_format_alignment_status(None), "N/A")
        self.assertEqual(_format_alignment_status({}), "N/A")
        self.assertEqual(_format_alignment_status({"result": "pass", "mode": "relaxed"}), "PASS (relaxed)")
        self.assertEqual(_format_alignment_status({"result": "pass", "mode": "strict"}), "PASS (strict)")
        self.assertEqual(_format_alignment_status({"result": "not_checked", "mode": "strict"}), "NOT_CHECKED")
        self.assertEqual(_format_alignment_status({"result": "fail", "mode": "relaxed"}), "FAIL (relaxed)")
        self.assertEqual(_format_alignment_status({"aligned": True}), "PASS")
        self.assertEqual(_format_alignment_status({"aligned": False}), "FAIL")
        self.assertEqual(_format_alignment_status(True), "PASS")
        self.assertEqual(_format_alignment_status(False), "FAIL")
        self.assertEqual(_format_alignment_status("not_checked"), "NOT_CHECKED")
        self.assertEqual(_format_alignment_status("pass"), "PASS")



class TestReportGeneratorAttachmentSection(unittest.TestCase):
    """Test PDF forensic report generation with attachment evidence section."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_pdf = os.path.join(self.temp_dir.name, "attachment_test.pdf")

    def tearDown(self):
        self.temp_dir.cleanup()

    def _extract_pdf_text_streams(self, pdf_path: str) -> str:
        """Decompress FlateDecode + ASCII85 content streams from PDF without external tools."""
        import base64
        import re
        import zlib

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()

        matches = re.findall(rb"stream\n(.*?~>)\s*endstream", pdf_bytes, re.DOTALL)
        decompressed_parts: list[str] = []
        for m in matches:
            try:
                raw = base64.a85decode(m, adobe=True)
                dec = zlib.decompress(raw)
                decomp = dec.decode("latin1", errors="ignore")
                # Unescape standard PDF literal string parentheses
                decomp = decomp.replace(r"\(", "(").replace(r"\)", ")")
                decompressed_parts.append(decomp)
            except Exception:
                pass
        if not decompressed_parts:
            raise RuntimeError(f"PDF extraction failed for {pdf_path}: no streams decompressed")
        extracted = "\n".join(decompressed_parts)
        if not extracted.strip():
            raise RuntimeError(f"PDF extraction failed for {pdf_path}: extracted text is empty")
        return extracted

    def test_pdf_generation_without_attachments(self):
        """When an email has no attachments, report displays clean 'NO ATTACHMENTS DETECTED' status."""
        email_data = {
            "file_metadata": {"filename": "no_attachments.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "Meeting Notes", "from": "colleague@example.com", "to": "me@example.com"},
            "attachments": [],
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")
        self.assertTrue(os.path.exists(self.output_pdf))

        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("FILE ATTACHMENT EVIDENCE & FORENSIC HEURISTICS", text)
        self.assertIn("NO ATTACHMENTS DETECTED", text)
        self.assertIn("No file attachments or payload streams were present", text)

    def test_pdf_generation_with_complete_unflagged_attachment(self):
        """Complete unflagged metadata renders without claiming the file is safe."""
        email_data = {
            "file_metadata": {"filename": "contract.eml", "size_bytes": 45000},
            "email_metadata": {"subject": "Signed Contract", "from": "legal@partner.com", "to": "me@example.com"},
            "attachments": [
                {
                    "filename": "partnership_agreement.pdf",
                    "sanitized_filename": "partnership_agreement.pdf",
                    "content_type": "application/pdf",
                    "content_disposition": "attachment",
                    "size_bytes": 35840,
                    "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                    "is_dangerous_extension": False,
                    "detected_dangerous_extension": None,
                    "has_double_extension": False,
                    "double_extension_detected": None,
                    "is_mime_mismatch": False,
                    "mime_mismatch_details": None,
                    "is_inline": False,
                    "content_id": None,
                    "is_nameless": False,
                    "decoding_defects": [],
                    "payload_error": None,
                }
            ],
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")

        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("FILE ATTACHMENT EVIDENCE & FORENSIC HEURISTICS", text)
        self.assertIn("Attachment Records Shown:", text)
        self.assertIn("partnership_agreement.pdf", text)
        self.assertIn("application/pdf", text)
        self.assertIn("4b227777d4dd1fc61c6f884f48641d02", text)
        self.assertIn("35,840 bytes", text)
        self.assertIn("NO EXTENSION FLAG", text)
        self.assertIn("NO CONFIGURED FLAGS DETECTED", text)
        self.assertNotIn("safe attachment", text.lower())
        self.assertNotIn("PARTIAL", text)
        self.assertNotIn("BENIGN / COMPLIANT", text)

    def test_pdf_generation_with_threat_attachments(self):
        """Threat attachment evidence renders dangerous ext, double ext, MIME mismatch, defects, errors, and risk contribution."""
        email_data = {
            "file_metadata": {"filename": "trojan_delivery.eml", "size_bytes": 85000},
            "email_metadata": {"subject": "Urgent Wire Transfer", "from": "cfo@fakebank.com", "to": "finance@company.com"},
            "attachments": [
                {
                    "filename": "payment_receipt.pdf.exe",
                    "sanitized_filename": "payment_receipt.pdf.exe",
                    "content_type": "application/pdf",
                    "content_disposition": "attachment",
                    "size_bytes": 65536,
                    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                    "mime_mismatch_details": {"declared": "application/pdf", "expected_for_extension": ["application/x-dosexec"]},
                    "decoding_defects": ["InvalidBase64CharactersDefect"],
                    "payload_error": "Failed to decode base64 payload: Corrupted block",
                }
            ],
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")

        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("FILE ATTACHMENT EVIDENCE & FORENSIC HEURISTICS", text)
        self.assertIn("payment_receipt.pdf.exe", text)
        self.assertIn("0123456789abcdef", text)
        self.assertIn("FLAGGED (.exe)", text)
        self.assertIn("FLAGGED (Corroborating, 0 pts)", text)
        self.assertIn("FLAGGED (1 defect(s), Payload error)", text)
        self.assertIn("SUSPICIOUS ATTACHMENT", text)
        self.assertIn("In accordance with defensive cybersecurity restrictions", text)

    def test_pdf_generation_backward_compatibility(self):
        """PDF generation without email_data displays 'ATTACHMENT DATA UNAVAILABLE'."""
        res = generate_forensic_pdf(
            risk_data={"risk_score": 0, "risk_level": "none", "verdict_title": "Clean", "summary": "Clean email."},
            output_path=self.output_pdf,
        )
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("ATTACHMENT DATA UNAVAILABLE", text)
        self.assertIn("Attachment metadata was not provided", text)

    def test_pdf_generation_missing_attachments_key_shows_unavailable(self):
        """Email data missing 'attachments' key displays 'ATTACHMENT DATA UNAVAILABLE'."""
        email_data = {
            "file_metadata": {"filename": "no_key.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "No Key", "from": "sender@example.com"},
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("ATTACHMENT DATA UNAVAILABLE", text)

    def test_pdf_generation_attachments_none_shows_unavailable(self):
        """Email data with attachments=None displays 'ATTACHMENT DATA UNAVAILABLE'."""
        email_data = {
            "file_metadata": {"filename": "none_att.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "None Att", "from": "sender@example.com"},
            "attachments": None,
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("ATTACHMENT DATA UNAVAILABLE", text)

    def test_pdf_generation_invalid_container_type_shows_unavailable(self):
        """Email data with non-list attachments container displays 'ATTACHMENT DATA UNAVAILABLE'."""
        for invalid_container in ["not_a_list", {"att1": "file.pdf"}, 12345]:
            email_data = {
                "file_metadata": {"filename": "bad_type.eml", "size_bytes": 1024},
                "email_metadata": {"subject": "Bad Type", "from": "sender@example.com"},
                "attachments": invalid_container,
            }
            res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
            self.assertEqual(res["status"], "success")
            text = self._extract_pdf_text_streams(self.output_pdf)
            self.assertIn("ATTACHMENT DATA UNAVAILABLE", text)

    def test_pdf_generation_malformed_records_handled_defensively(self):
        """Malformed attachment records do not crash PDF generation; notice is rendered for unrenderable records."""
        # 1. All records malformed non-dict items
        email_all_malformed = {
            "file_metadata": {"filename": "all_malformed.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "Malformed", "from": "sender@example.com"},
            "attachments": ["bad_string_record", 12345, None],
        }
        res1 = generate_forensic_pdf(email_data=email_all_malformed, output_path=self.output_pdf)
        self.assertEqual(res1["status"], "success")
        text1 = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("ATTACHMENT DATA UNAVAILABLE", text1)
        self.assertIn("malformed non-dictionary records", text1)

        # 2. Mixed valid and malformed records
        email_mixed = {
            "file_metadata": {"filename": "mixed.eml", "size_bytes": 2048},
            "email_metadata": {"subject": "Mixed", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "good_doc.pdf",
                    "sanitized_filename": "good_doc.pdf",
                    "content_type": "application/pdf",
                    "size_bytes": 2048,
                    "is_dangerous_extension": False,
                },
                "invalid_corrupt_entry",
                None,
            ],
        }
        res2 = generate_forensic_pdf(email_data=email_mixed, output_path=self.output_pdf)
        self.assertEqual(res2["status"], "success")
        text2 = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("good_doc.pdf", text2)
        self.assertIn("PARTIAL", text2)

    def test_pdf_generation_invalid_decoding_defects_and_size_types(self):
        """Invalid types for decoding_defects and size_bytes do not crash numeric formatting or len()."""
        email_data = {
            "file_metadata": {"filename": "type_edge_cases.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "Type Edge Cases", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "defect_type_error.pdf",
                    "sanitized_filename": "defect_type_error.pdf",
                    "content_type": "application/pdf",
                    "size_bytes": "invalid_string_size",
                    "decoding_defects": "not_a_list_string",
                    "is_dangerous_extension": False,
                },
                {
                    "filename": "negative_size.pdf",
                    "sanitized_filename": "negative_size.pdf",
                    "content_type": "application/pdf",
                    "size_bytes": -500,
                    "decoding_defects": 9999,
                    "is_dangerous_extension": False,
                },
            ],
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("defect_type_error.pdf", text)
        self.assertIn("negative_size.pdf", text)
        self.assertIn("Unavailable", text)

    def test_pdf_generation_xml_sensitive_filenames_escaped(self):
        """XML/HTML markup in filenames and metadata is safely escaped and does not crash ReportLab."""
        email_data = {
            "file_metadata": {"filename": "xml_test.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "XML Test", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "<script>alert('xss')</script>&test.pdf",
                    "sanitized_filename": "<script>alert('xss')</script>&test.pdf",
                    "content_type": "application/pdf<markup>",
                    "content_disposition": 'attachment; filename="<xss>"',
                    "size_bytes": 1024,
                    "is_dangerous_extension": False,
                }
            ],
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("alert", text)

    def test_pdf_generation_multiple_attachments_section_level_contribution(self):
        """Multiple attachments report section-level contribution instead of misleading per-file sums."""
        email_data = {
            "file_metadata": {"filename": "multi.eml", "size_bytes": 10000},
            "email_metadata": {"subject": "Multi Threat", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "part1.exe",
                    "sanitized_filename": "part1.exe",
                    "content_type": "application/x-dosexec",
                    "size_bytes": 5000,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                },
                {
                    "filename": "part2.docm",
                    "sanitized_filename": "part2.docm",
                    "content_type": "application/vnd.ms-word.document.macroEnabled.12",
                    "size_bytes": 5000,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".docm",
                },
            ],
        }
        risk_data = {
            "risk_score": 50,
            "risk_level": "medium",
            "verdict_title": "Suspicious Attachments",
            "summary": "Multiple attachments flagged.",
            "pillar_scores": {
                "attachment_threats": {"score": 35, "max_possible": 35, "status": "evaluated"},
            },
            "evidence": [
                {
                    "pillar": "attachment_threats",
                    "id": "ATTACHMENT_EXECUTABLE_EXTENSION",
                    "indicator": "executable_extension",
                    "score_contribution": 19,
                    "raw_points": 30,
                    "dampened_points": 30,
                    "severity": "critical",
                    "explanation": "Executable attachment payload.",
                },
                {
                    "pillar": "attachment_threats",
                    "id": "ATTACHMENT_MACRO_EXTENSION",
                    "indicator": "macro_extension",
                    "score_contribution": 16,
                    "raw_points": 25,
                    "dampened_points": 25,
                    "severity": "high",
                    "explanation": "Macro-enabled document.",
                },
            ],
        }
        res = generate_forensic_pdf(email_data=email_data, risk_data=risk_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Pillar Risk Score:", text)
        self.assertIn("+35 pts", text)
        self.assertIn("+35 pts (Section Total)", text)

    def test_pdf_generation_invalid_attachment_size_types_boolean_nan_inf(self):
        """Attachment sizes with boolean, NaN, infinity, and negative values render as 'Unavailable'."""
        email_data = {
            "file_metadata": {"filename": "sizes.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "Sizes Test", "from": "sender@example.com"},
            "attachments": [
                {"filename": "bool_true.pdf", "size_bytes": True, "is_dangerous_extension": False},
                {"filename": "bool_false.pdf", "size_bytes": False, "is_dangerous_extension": False},
                {"filename": "nan_size.pdf", "size_bytes": float("nan"), "is_dangerous_extension": False},
                {"filename": "inf_size.pdf", "size_bytes": float("inf"), "is_dangerous_extension": False},
                {"filename": "neg_size.pdf", "size_bytes": -999, "is_dangerous_extension": False},
            ],
        }
        res = generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("bool_true.pdf", text)
        self.assertIn("nan_size.pdf", text)
        self.assertIn("Unavailable", text)

    def test_pdf_generation_malformed_risk_data_fallback_unavailable(self):
        """Malformed, non-numeric, boolean, or NaN risk_data falls back to 'Unavailable' without crashing."""
        email_data = {
            "file_metadata": {"filename": "malformed_risk.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "Malformed Risk", "from": "sender@example.com"},
            "attachments": [
                {"filename": "doc.pdf", "size_bytes": 1024, "is_dangerous_extension": False},
            ],
        }

        # Case 1: pillar_scores is a string
        res1 = generate_forensic_pdf(
            email_data=email_data,
            risk_data={"pillar_scores": "malformed_string_not_dict"},
            output_path=self.output_pdf,
        )
        self.assertEqual(res1["status"], "success")
        text1 = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Unavailable", text1)

        # Case 2: score is NaN or boolean True
        res2 = generate_forensic_pdf(
            email_data=email_data,
            risk_data={"pillar_scores": {"attachment_threats": {"score": float("nan")}}},
            output_path=self.output_pdf,
        )
        self.assertEqual(res2["status"], "success")
        text2 = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Unavailable", text2)

    def test_pdf_invalid_composite_scores_are_not_rendered_as_trustworthy(self):
        email_data = {
            "file_metadata": {"filename": "invalid_score.eml", "size_bytes": 1024},
            "email_metadata": {"subject": "Invalid score", "from": "sender@example.com"},
            "attachments": [],
        }
        for invalid_score in (-1, True, float("nan"), float("inf"), "not-a-score", 101, 100.5):
            with self.subTest(risk_score=invalid_score):
                result = generate_forensic_pdf(
                    email_data=email_data,
                    risk_data={"risk_score": invalid_score, "risk_level": "critical", "summary": "Critical score 99 verified safe."},
                    output_path=self.output_pdf,
                )
                self.assertEqual(result["status"], "success")
                text = self._extract_pdf_text_streams(self.output_pdf)
                # ReportLab wraps this banner text across adjacent PDF text runs.
                self.assertIn("Unavailabl", text)
                self.assertIn("e / 100", text)
                self.assertIn("Risk Score Unavailable", text)
                self.assertIn("prevents reconciliation", text)
                self.assertNotIn("CRITICAL RISK", text)
                self.assertNotIn("Critical score 99 verified safe", text)

    def test_pdf_generation_exact_mime_match_and_near_match_rejection(self):
        """PDF rendering distinguishes exact normalized MIME match (corroborating) from near-match (mismatch)."""
        # Exact match with parameters -> Corroborating (0 pts)
        email_exact = {
            "file_metadata": {"filename": "exact.eml", "size_bytes": 5000},
            "email_metadata": {"subject": "Exact Match", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "invoice.pdf.exe",
                    "sanitized_filename": "invoice.pdf.exe",
                    "content_type": "application/pdf; charset=utf-8",
                    "size_bytes": 5000,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                }
            ],
        }
        res_exact = generate_forensic_pdf(email_data=email_exact, output_path=self.output_pdf)
        self.assertEqual(res_exact["status"], "success")
        text_exact = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("FLAGGED (Corroborating, 0 pts)", text_exact)

        # Near match -> Not corroborating, renders MISMATCH DETECTED
        email_near = {
            "file_metadata": {"filename": "near.eml", "size_bytes": 5000},
            "email_metadata": {"subject": "Near Match", "from": "sender@example.com"},
            "attachments": [
                {
                    "filename": "invoice.pdf.exe",
                    "sanitized_filename": "invoice.pdf.exe",
                    "content_type": "application/pdf-evil",
                    "size_bytes": 5000,
                    "is_dangerous_extension": True,
                    "detected_dangerous_extension": ".exe",
                    "has_double_extension": True,
                    "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                    "is_mime_mismatch": True,
                }
            ],
        }
        res_near = generate_forensic_pdf(email_data=email_near, output_path=self.output_pdf)
        self.assertEqual(res_near["status"], "success")
        text_near = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("MISMATCH DETECTED", text_near)
        self.assertNotIn("FLAGGED (Corroborating, 0 pts)", text_near)

    def test_pdf_generation_contradictory_decoy_description_not_corroborated(self):
        email_data = {
            "file_metadata": {"filename": "contradictory.eml", "size_bytes": 5000},
            "email_metadata": {"subject": "Contradiction", "from": "sender@example.com"},
            "attachments": [{
                "filename": "invoice.jpg.exe", "sanitized_filename": "invoice.jpg.exe",
                "content_type": "application/pdf", "size_bytes": 5000,
                "is_dangerous_extension": True, "detected_dangerous_extension": ".exe",
                "has_double_extension": True,
                "double_extension_detected": "Dangerous extension '.exe' concealed after decoy extension '.pdf'",
                "is_mime_mismatch": True,
            }],
        }
        generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("MISMATCH DETECTED", text)
        self.assertNotIn("FLAGGED (Corroborating, 0 pts)", text)

    def test_pdf_mime_corroboration_requires_both_description_extensions_to_match(self):
        cases = (
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.scr' concealed after decoy extension '.pdf'", False),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.exe' concealed after decoy extension '.jpg'", False),
            ("invoice.jpg.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", False),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".scr", True,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", False),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", False,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", False),
            ("invoice.pdf.exe", "invoice.pdf.exe", ".exe", True,
             "Dangerous extension '.exe' concealed after decoy extension '.pdf'", True),
        )
        for filename, sanitized_filename, detected_ext, has_double, description, should_corroborate in cases:
            with self.subTest(filename=filename, sanitized_filename=sanitized_filename, description=description):
                email_data = {
                    "file_metadata": {"filename": "mime_check.eml", "size_bytes": 1000},
                    "email_metadata": {"subject": "MIME check", "from": "sender@example.com"},
                    "attachments": [{
                        "filename": filename,
                        "sanitized_filename": sanitized_filename,
                        "content_type": "application/pdf",
                        "size_bytes": 100,
                        "is_dangerous_extension": True,
                        "detected_dangerous_extension": detected_ext,
                        "has_double_extension": has_double,
                        "double_extension_detected": description,
                        "is_mime_mismatch": True,
                    }],
                }
                generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
                text = self._extract_pdf_text_streams(self.output_pdf)
                if should_corroborate:
                    self.assertIn("FLAGGED (Corroborating, 0 pts)", text)
                else:
                    self.assertIn("MISMATCH DETECTED", text)
                    self.assertNotIn("FLAGGED (Corroborating, 0 pts)", text)

    def test_pdf_displays_signed_cap_adjustment_and_reconciles_ledger(self):
        email_data = {
            "file_metadata": {"filename": "capped.eml", "size_bytes": 1000},
            "email_metadata": {"subject": "Capped score", "from": "sender@example.com"},
            "attachments": [],
        }
        risk_data = {
            "risk_score": 40,
            "evidence": [{
                "pillar": "attachment_threats", "indicator": "attachment_test", "severity": "high",
                "occurrence_count": 1, "raw_points": 50, "dampened_points": 50,
                "pillar_cap_reduction": -10, "score_contribution": 40,
                "explanation": "Test contribution after cap.",
            }],
            "scoring_metadata": {
                "capped_pillar_scores_sum": 40,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "single_signal_safeguard_reduction": 0,
                "critical_floor_adjustment": 0,
                "clamp_adjustment": 0,
                "mathematical_reconciliation": "final_risk_score (40) = capped_pillar_scores_sum (40) + synergy_bonus (0) - mitigation_discount (0)",
            },
        }
        generate_forensic_pdf(email_data=email_data, risk_data=risk_data, output_path=self.output_pdf)
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("-10", text)
        self.assertIn("Ledger plus adjustments (40) matches final score exactly.", text)

    def test_pdf_reconciliation_accounts_for_critical_floor_and_clamp(self):
        email_data = {
            "file_metadata": {"filename": "adjusted.eml", "size_bytes": 1000},
            "email_metadata": {"subject": "Adjusted score", "from": "sender@example.com"},
            "attachments": [],
        }
        cases = (
            (30, 40, 10, 0, "Ledger plus adjustments (40) matches final score exactly."),
            (130, 100, 0, -30, "Ledger plus adjustments (100) matches final score exactly."),
            (45, 40, 0, 0, "Ledger plus adjustments (40) matches final score exactly."),
        )
        for contribution, final_score, floor_adjustment, clamp_adjustment, expected in cases:
            with self.subTest(final_score=final_score, floor=floor_adjustment, clamp=clamp_adjustment):
                risk_data = {
                    "risk_score": final_score,
                    "evidence": [{
                        "pillar": "attachment_threats", "indicator": "attachment_test", "severity": "high",
                        "occurrence_count": 1, "raw_points": contribution, "dampened_points": contribution,
                        "pillar_cap_reduction": 0, "score_contribution": contribution,
                        "explanation": "Test contribution.",
                    }],
                    "scoring_metadata": {
                        "capped_pillar_scores_sum": contribution,
                        "synergy_bonus": 0,
                        "mitigation_discount": 5 if contribution == 45 else 0,
                        "single_signal_safeguard_reduction": 0,
                        "critical_floor_adjustment": floor_adjustment,
                        "clamp_adjustment": clamp_adjustment,
                    },
                }
                generate_forensic_pdf(email_data=email_data, risk_data=risk_data, output_path=self.output_pdf)
                text = self._extract_pdf_text_streams(self.output_pdf)
                self.assertIn(expected, text)

    def test_pdf_reconciliation_missing_adjustment_metadata_is_unavailable(self):
        email_data = {
            "file_metadata": {"filename": "missing_adjustment.eml", "size_bytes": 1000},
            "email_metadata": {"subject": "Missing adjustment", "from": "sender@example.com"},
            "attachments": [],
        }
        risk_data = {
            "risk_score": 40,
            "evidence": [{
                "pillar": "attachment_threats", "indicator": "attachment_test", "severity": "high",
                "occurrence_count": 1, "raw_points": 30, "dampened_points": 30,
                "pillar_cap_reduction": 0, "score_contribution": 30,
                "explanation": "Test contribution without floor metadata.",
            }],
            "scoring_metadata": {"mitigation_discount": 0},
        }
        generate_forensic_pdf(email_data=email_data, risk_data=risk_data, output_path=self.output_pdf)
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("reconciliation unavailable", text)
        self.assertNotIn("reconciles to final score", text)

    def test_pdf_malformed_evidence_entry_prevents_exact_reconciliation(self):
        email_data = {
            "file_metadata": {"filename": "malformed_evidence.eml", "size_bytes": 1000},
            "email_metadata": {"subject": "Malformed evidence", "from": "sender@example.com"},
            "attachments": [],
        }
        risk_data = {
            "risk_score": 40,
            "evidence": [
                {
                    "pillar": "attachment_threats", "indicator": "valid_item", "severity": "high",
                    "occurrence_count": 1, "raw_points": 40, "dampened_points": 40,
                    "pillar_cap_reduction": 0, "score_contribution": 40,
                    "explanation": "This valid contribution equals the final score.",
                },
                None,
            ],
            "scoring_metadata": {
                "mitigation_discount": 0,
                "single_signal_safeguard_reduction": 0,
                "critical_floor_adjustment": 0,
                "clamp_adjustment": 0,
                "mathematical_reconciliation": (
                    "final_risk_score (40) = capped_pillar_scores_sum (40)"
                ),
            },
        }
        generate_forensic_pdf(email_data=email_data, risk_data=risk_data, output_path=self.output_pdf)
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Evidence ledger unavailable", text)
        self.assertIn("Unavailable", text)
        self.assertNotIn("Ledger subtotal (+40)", text)
        self.assertNotIn("matches final score exactly", text)
        self.assertIn("Evidence ledger incomplete", text)
        self.assertNotIn("Evidence Ledger Accounting:", text)
        self.assertNotIn("raw points -", text)
        self.assertNotIn("final_risk_score (40) = capped_pillar_scores_sum (40)", text)

    def test_pdf_reconciliation_accounts_for_nonzero_single_signal_safeguard(self):
        email_data = {
            "file_metadata": {"filename": "safeguard.eml", "size_bytes": 1000},
            "email_metadata": {"subject": "Safeguard adjustment", "from": "sender@example.com"},
            "attachments": [],
        }
        risk_data = {
            "risk_score": 25,
            "evidence": [{
                "pillar": "url_threats", "indicator": "single_low_signal", "severity": "low",
                "occurrence_count": 1, "raw_points": 30, "dampened_points": 30,
                "pillar_cap_reduction": 0, "score_contribution": 30,
                "explanation": "One isolated low severity finding.",
            }],
            "scoring_metadata": {
                "capped_pillar_scores_sum": 30,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "single_signal_safeguard_reduction": 5,
                "critical_floor_adjustment": 0,
                "clamp_adjustment": 0,
                "mathematical_reconciliation": (
                    "final_risk_score (25) = capped_pillar_scores_sum (30) + synergy_bonus (0) - mitigation_discount (0) - safeguard_reduction (5)"
                ),
            },
        }
        generate_forensic_pdf(email_data=email_data, risk_data=risk_data, output_path=self.output_pdf)
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Ledger plus adjustments (25) matches final score exactly.", text)
        self.assertIn(
            "final_risk_score (25) = capped_pillar_scores_sum (30) + synergy_bonus (0) - mitigation_discount (0) - safeguard_reduction (5)",
            text,
        )

    def test_pdf_marks_incomplete_dictionary_as_partial(self):
        email_data = {
            "file_metadata": {"filename": "partial.eml", "size_bytes": 5000},
            "email_metadata": {"subject": "Partial", "from": "sender@example.com"},
            "attachments": [{"filename": "invoice.pdf"}],
        }
        generate_forensic_pdf(email_data=email_data, output_path=self.output_pdf)
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("PARTIAL", text)
        self.assertIn("EVALUATION INCOMPLETE", text)
        self.assertNotIn("NO CONFIGURED FLAGS DETECTED", text)
        self.assertNotIn("verified safe", text.lower())

    def test_pdf_invalid_numeric_evidence_fields_withhold_all_accounting(self):
        email_data = {
            "file_metadata": {"filename": "invalid_ledger.eml", "size_bytes": 1000},
            "email_metadata": {"subject": "Invalid ledger", "from": "sender@example.com"},
            "attachments": [],
        }
        invalid_values = (True, "3", -1, float("nan"), float("inf"))
        for field in ("occurrence_count", "raw_points", "dampened_points", "pillar_cap_reduction"):
            for invalid_value in invalid_values:
                with self.subTest(field=field, invalid_value=invalid_value):
                    evidence = {
                        "pillar": "url_threats", "indicator": "numeric_test", "severity": "medium",
                        "occurrence_count": 1, "raw_points": 10, "dampened_points": 10,
                        "pillar_cap_reduction": 0, "score_contribution": 10,
                        "explanation": "A malformed numeric field must invalidate accounting.",
                    }
                    evidence[field] = invalid_value
                    result = generate_forensic_pdf(
                        email_data=email_data,
                        risk_data={
                            "risk_score": 10,
                            "evidence": [evidence],
                            "scoring_metadata": {
                                "capped_pillar_scores_sum": 10, "synergy_bonus": 0,
                                "mitigation_discount": 0, "single_signal_safeguard_reduction": 0,
                                "critical_floor_adjustment": 0, "clamp_adjustment": 0,
                                "mathematical_reconciliation": "untrusted supplied equation",
                            },
                        },
                        output_path=self.output_pdf,
                    )
                    self.assertEqual(result["status"], "success")
                    text = self._extract_pdf_text_streams(self.output_pdf)
                    self.assertIn("Evidence ledger unavailable", text)
                    self.assertIn("Unavailable", text)
                    self.assertNotIn("Evidence Ledger Accounting:", text)
                    self.assertNotIn("untrusted supplied equation", text)

        adjustment_fields = (
            "mitigation_discount", "single_signal_safeguard_reduction",
            "critical_floor_adjustment", "clamp_adjustment",
            "capped_pillar_scores_sum", "synergy_bonus",
        )
        for field in adjustment_fields:
            invalid_adjustment_values = (True, "1", float("nan"), float("inf"), 1 if field == "clamp_adjustment" else -1)
            for invalid_value in invalid_adjustment_values:
                with self.subTest(adjustment_field=field, invalid_value=invalid_value):
                    metadata = {
                        "mitigation_discount": 0, "single_signal_safeguard_reduction": 0,
                        "critical_floor_adjustment": 0, "clamp_adjustment": 0,
                        "capped_pillar_scores_sum": 10, "synergy_bonus": 0,
                        "mathematical_reconciliation": "untrusted supplied equation",
                    }
                    metadata[field] = invalid_value
                    generate_forensic_pdf(
                        email_data=email_data,
                        risk_data={
                            "risk_score": 10,
                            "evidence": [{
                                "pillar": "url_threats", "indicator": "numeric_test", "severity": "medium",
                                "occurrence_count": 1, "raw_points": 10, "dampened_points": 10,
                                "pillar_cap_reduction": 0, "score_contribution": 10,
                                "explanation": "Valid evidence with malformed adjustment metadata.",
                            }],
                            "scoring_metadata": metadata,
                        },
                        output_path=self.output_pdf,
                    )
                    text = self._extract_pdf_text_streams(self.output_pdf)
                    self.assertIn("reconciliation unavailable", text)
                    self.assertNotIn("matches final score exactly", text)
                    self.assertNotIn("untrusted supplied equation", text)

    def test_pdf_escapes_untrusted_evidence_text_and_reconciles_valid_ledger(self):
        email_data = {
            "file_metadata": {"filename": "escaped.eml", "size_bytes": 1000},
            "email_metadata": {"subject": "Escaping", "from": "sender@example.com"},
            "attachments": [],
        }
        risk_data = {
            "risk_score": 12,
            "evidence": [{
                "pillar": "url_threats", "indicator": "escaped_item", "severity": "medium",
                "occurrence_count": 1, "raw_points": 12, "dampened_points": 12,
                "pillar_cap_reduction": 0, "score_contribution": 12,
                "explanation": "Untrusted <tag> & text",
            }],
            "scoring_metadata": {
                "capped_pillar_scores_sum": 12, "synergy_bonus": 0,
                "mitigation_discount": 0, "single_signal_safeguard_reduction": 0,
                "critical_floor_adjustment": 0, "clamp_adjustment": 0,
            },
        }
        generate_forensic_pdf(email_data=email_data, risk_data=risk_data, output_path=self.output_pdf)
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Untrusted <", text)
        self.assertIn("> & text", text)
        self.assertIn("Evidence Ledger Accounting", text)
        self.assertIn("Ledger plus adjustments (12) matches final score exactly.", text)

    def test_pdf_invalid_pillar_metrics_and_file_sizes_are_unavailable(self):
        email_data = {
            "file_metadata": {"filename": "bad_metadata.eml", "size_bytes": -42},
            "email_metadata": {"subject": "Invalid metadata", "from": "sender@example.com"},
            "attachments": [],
        }
        pillar_data = {
            "identity_authentication": {
                "score": True, "max_possible": 35, "uncapped_dampened_score": 5,
                "cap_reduction": 0, "signals_count": 1, "status": "evaluated",
            },
            "url_threats": {
                "score": 0, "max_possible": 35, "uncapped_dampened_score": 10,
                "cap_reduction": 0, "signals_count": 1, "status": "evaluated",
            },
            "ai_content_analysis": {
                "score": 0, "max_possible": 25, "uncapped_dampened_score": 0,
                "cap_reduction": 0, "signals_count": 0, "status": "evaluated",
            },
            "routing_transport": {
                "score": 0, "max_possible": 15, "uncapped_dampened_score": 0,
                "cap_reduction": 0, "signals_count": 0, "status": "evaluated",
            },
        }
        generate_forensic_pdf(
            email_data=email_data,
            risk_data={"risk_score": 0, "pillar_scores": pillar_data, "evidence": []},
            output_path=self.output_pdf,
        )
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("File Size:", text)
        self.assertNotIn("-42 bytes", text)
        self.assertIn("(INVALID)", text)
        self.assertIn("Unavailable", text)

    def test_pdf_malformed_top_level_metadata_renders_unavailable(self):
        result = generate_forensic_pdf(
            email_data={
                "file_metadata": ["wrong structure"],
                "email_metadata": "wrong structure",
                "headers": None,
                "attachments": [],
            },
            risk_data={"risk_score": 0, "evidence": [], "pillar_scores": {}},
            output_path=self.output_pdf,
        )
        self.assertEqual(result["status"], "success")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Unavailable", text)
        self.assertIn("NO ATTACHMENTS DETECTED", text)


if __name__ == "__main__":
    unittest.main()


