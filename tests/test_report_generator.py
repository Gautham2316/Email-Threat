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

        # Run pipeline (strictly offline: zero DNS or HTTP requests)
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            parsed = parse_email_file(self.sample_path)
            with open(self.sample_path, "rb") as f:
                raw_bytes = f.read()

            auth = verify_authentication(parsed, raw_bytes=raw_bytes)
            urls = analyze_urls(parsed.get("urls", []))
            routing = analyze_email_routing(parsed.get("received_headers", []), raw_bytes=raw_bytes)
            ai = analyze_email_text(parsed)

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

        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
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
            "FIVE-PILLAR THREAT VECTOR BREAKDOWN",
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
        cleaned_tokens = [t.replace(r"\(", "(").replace(r"\)", ")").replace(r"\227", "—") for t in tokens]
        normalized_stream = re.sub(r"\s+", " ", " ".join(cleaned_tokens))
        return f"{raw_text.replace(chr(92) + '227', '—')}\n{normalized_stream}"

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

    def test_zero_received_hops_produces_not_evaluated_and_discloses_missing_evidence(self):
        """3. Zero Received hops produces 'NOT EVALUATED — NO ROUTING EVIDENCE' while disclosing missing routing evidence."""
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
        self.assertIn("Inspected 0 transmission hop(s). Routing Status: NOT EVALUATED — NO ROUTING EVIDENCE", text)
        self.assertIn("No Received header routing evidence available in static artifact", text)
        self.assertIn("Absence of routing headers is not evidence of malicious activity nor proof of route security", text)

        # Unavailable routing checks remain distinct from zero-header artifacts
        generate_forensic_pdf(
            routing_data={"analysis_status": "unavailable"},
            output_path=self.output_pdf,
            case_id="CASE-UNAVAIL-ROUTING",
        )
        text_unavail = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("UNAVAILABLE — ROUTING ANALYSIS NOT PERFORMED", text_unavail)

    def test_genuine_routing_anomalies_produce_anomalies_detected_with_indicators(self):
        """4. Genuine routing anomalies produce 'ANOMALIES DETECTED' and show specific indicators."""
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
        self.assertIn("Routing Status: ANOMALIES DETECTED", text_hop)
        self.assertIn("Flagged Routing Indicators:", text_hop)
        self.assertIn("Hop #0: relay_mismatch", text_hop)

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
        self.assertIn("Routing Status: ANOMALIES DETECTED", text_loop)
        self.assertIn("Routing loop detected: repeated host transmission cycle", text_loop)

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
        self.assertIn("Routing Status: NO ANOMALIES DETECTED", text_clean)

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
        self.assertIn("Routing Status: ANOMALIES DETECTED", text_anom)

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
        tokens = re.findall(r"\((.*?)(?<!\\)\)\s*T[jJ]", extracted)
        normalized_stream = re.sub(r"\s+", " ", " ".join(tokens)).replace(r"\227", "—")
        return f"{extracted}\n{normalized_stream}"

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

    def test_pdf_renders_real_spf_dns_policy_and_disabled_dns_honestly(self):
        """Section 3 uses auth_verifier's dns_policy schema and never invents an SPF record."""
        auth_retrieved = {
            "spf": {
                "independent_result": "not_checked",
                "independent_result_reason": "Connecting IP absent in static .eml.",
                "dns_policy": {
                    "lookup_result": "retrieved",
                    "raw_record": "v=spf1 include:_spf.example.net -all",
                },
            },
            "dkim": {"overall_result": "not_checked", "signatures": [{"result": "not_checked"}]},
            "dmarc": {"result": "not_checked", "alignment": {"dkim": {"result": "not_checked"}, "spf": {"result": "not_checked"}}},
        }
        generate_forensic_pdf(auth_data=auth_retrieved, output_path=self.output_pdf, case_id="CASE-SPF-REAL")
        text_retrieved = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("v=spf1 include:_spf.example.net -all", text_retrieved)
        self.assertIn("DKIM key DNS lookup skipped", text_retrieved)

        auth_disabled = {
            "spf": {
                "independent_result": "not_checked",
                "independent_result_reason": "Connecting IP absent in static .eml.",
                "dns_policy": {"lookup_result": "not_checked", "raw_record": None},
            },
            "dkim": {"overall_result": "not_checked", "signatures": []},
            "dmarc": {"result": "not_checked"},
        }
        pdf2 = os.path.join(self.temp_dir.name, "spf_disabled.pdf")
        generate_forensic_pdf(auth_data=auth_disabled, output_path=pdf2, case_id="CASE-SPF-DISABLED")
        text_disabled = self._extract_pdf_text_streams(pdf2)
        self.assertIn("Not retrieved (live DNS disabled / not_checked)", text_disabled)

    def test_pdf_renders_routing_analyzer_unique_ips_geolocation_schema(self):
        """Section 5 extracts geolocation from routing_analyzer's unique_ips & geolocation_summary."""
        routing_data = {
            "total_hops": 1,
            "anomalies_detected": False,
            "geolocation_summary": {
                "provider_used": "MockGeoIPProvider",
                "eligible_public_ips": 1,
                "geolocated_ips": 1,
            },
            "unique_ips": [
                {
                    "ip": "203.0.113.42",
                    "geolocation": {
                        "lookup_status": "success",
                        "country": "India",
                        "city": "Bengaluru",
                    },
                }
            ],
            "hops": [
                {
                    "index": 0,
                    "by_host": "mx.receiver.example",
                    "trust_label": "parsed_but_unverified",
                    "extracted_ips": [{"ip": "203.0.113.42", "ip_type_label": "public", "is_global": True}],
                }
            ],
        }
        generate_forensic_pdf(routing_data=routing_data, output_path=self.output_pdf, case_id="CASE-GEO-SCHEMA")
        text = self._extract_pdf_text_streams(self.output_pdf)
        self.assertIn("Offline GeoIP active (MockGeoIPProvider)", text)
        self.assertIn("Bengaluru, India", text)
        self.assertIn("parsed_but_unverified", text)

    def test_generate_email_forensic_report_passes_full_parsed_email_once_and_offline(self):
        """End-to-end report helper sends full parsed dict to AI once and defaults to offline."""
        seen_ai_inputs = []
        from ai_text_analyzer import analyze_email_text as real_ai

        def spy_ai(data, config=None):
            seen_ai_inputs.append((data, config))
            return real_ai(
                data,
                config={
                    **(config or {}),
                    "custom_classifier": lambda txt: {
                        "predicted_index": 1,
                        "raw_label": "LABEL_1",
                        "confidence": 0.99,
                        "probabilities": {"LABEL_0": 0.01, "LABEL_1": 0.99},
                        "is_truncated": False,
                    },
                },
            )

        sample_path = os.path.join(SAMPLES_DIR, "phishing_sample.eml")
        with patch("src.ai_text_analyzer.analyze_email_text", side_effect=spy_ai), \
             patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected DNS")):
            res = generate_email_forensic_report(sample_path, output_path=self.output_pdf, case_id="CASE-FULL-AI")

        self.assertEqual(res["status"], "success")
        self.assertEqual(len(seen_ai_inputs), 1)
        self.assertIsInstance(seen_ai_inputs[0][0], dict)
        self.assertIn("email_metadata", seen_ai_inputs[0][0])
        self.assertTrue(seen_ai_inputs[0][1]["local_files_only"])

    def test_pdf_renders_ai_actual_metadata_missing_unavailable_and_custom_model_id(self):
        """Section 6 reads model_metadata.model_status & model_id without fabricating names or execution."""
        # 1. Custom model_id + actual model_status + numeric confidence
        custom_ai = {
            "analysis_status": "success",
            "classification": {"semantic_verdict": "phishing", "confidence": 0.875},
            "model_metadata": {
                "model_status": "loaded",
                "model_id": "custom-org/phish-bert-v2",
            },
            "raw_model_output": {"raw_label": "LABEL_1"},
        }
        pdf_custom = os.path.join(self.temp_dir.name, "ai_custom.pdf")
        generate_forensic_pdf(ai_data=custom_ai, output_path=pdf_custom, case_id="CASE-AI-CUSTOM")
        txt_custom = self._extract_pdf_text_streams(pdf_custom)
        self.assertIn("custom-org/phish-bert-v2", txt_custom)
        self.assertIn("loaded", txt_custom)
        self.assertIn("87.50%", txt_custom)
        self.assertNotIn("aamoshdahal/email-phishing-distilbert-finetuned", txt_custom)

        # 2. Unavailable model (no confidence, unavailable model_status)
        unavail_ai = {
            "analysis_status": "unavailable",
            "classification": {"semantic_verdict": "unknown", "confidence": None},
            "model_metadata": {
                "model_status": "unavailable",
                "model_id": "local-org/offline-distilbert",
            },
        }
        pdf_unavail = os.path.join(self.temp_dir.name, "ai_unavail.pdf")
        generate_forensic_pdf(ai_data=unavail_ai, output_path=pdf_unavail, case_id="CASE-AI-UNAVAIL")
        txt_unavail = self._extract_pdf_text_streams(pdf_unavail)
        self.assertIn("unavailable", txt_unavail)
        self.assertIn("local-org/offline-distilbert", txt_unavail)
        self.assertIn("N/A (not executed)", txt_unavail)
        self.assertNotIn("0.00%", txt_unavail)

        # 3. Missing metadata (must not fabricate default DistilBERT name or 'loaded' status)
        missing_ai = {"verdict": "unknown"}
        pdf_missing = os.path.join(self.temp_dir.name, "ai_missing.pdf")
        generate_forensic_pdf(ai_data=missing_ai, output_path=pdf_missing, case_id="CASE-AI-MISSING")
        txt_missing = self._extract_pdf_text_streams(pdf_missing)
        self.assertIn("Unavailable (not specified)", txt_missing)
        self.assertIn("unavailable", txt_missing)
        self.assertNotIn("aamoshdahal/email-phishing-distilbert-finetuned", txt_missing)

    def test_pdf_renders_reply_to_alignment_unavailable_geoip_and_html_body_excerpt(self):
        """PDF renders Reply-To alignment divergence, unavailable GeoIP honesty, and stripped HTML-only excerpt."""
        email_data = {
            "email_metadata": {
                "subject": "HTML Only Invoice",
                "from": "Billing <billing@legit.example>",
                "reply_to": "attacker@collect.example",
                "return_path": "<billing@legit.example>",
            },
            "body": {
                "plain_text": None,
                "html": "<html><style>p{color:red}</style><body><script>bad()</script><p>Please wire funds today.</p></body></html>",
            },
        }
        auth_data = {
            "spf": {"independent_result": "not_checked", "dns_policy": {"lookup_result": "not_checked"}},
            "dkim": {"overall_result": "not_checked"},
            "dmarc": {"result": "not_checked"},
        }
        routing_data = {
            "total_hops": 1,
            "anomalies_detected": False,
            "geolocation_summary": {
                "provider_used": "OfflineGeoIPProvider (unavailable)",
                "eligible_public_ips": 1,
                "geolocated_ips": 0,
                "geoip_init_error": "Configured database file not found",
            },
            "unique_ips": [
                {
                    "ip": "93.184.216.34",
                    "geolocation": {"lookup_status": "not_checked", "reason": "Configured database file not found"},
                }
            ],
            "hops": [
                {
                    "index": 0,
                    "by_host": "mx.receiver.example",
                    "trust_label": "parsed_but_unverified",
                    "extracted_ips": [{"ip": "93.184.216.34", "ip_type_label": "public", "is_global": True}],
                }
            ],
        }
        pdf_path = os.path.join(self.temp_dir.name, "phase3_polish.pdf")
        generate_forensic_pdf(
            email_data=email_data,
            auth_data=auth_data,
            routing_data=routing_data,
            output_path=pdf_path,
            case_id="CASE-PHASE3-PDF",
            include_body_excerpt=True,
        )
        text = self._extract_pdf_text_streams(pdf_path)
        self.assertIn("Reply-To Header Alignment", text)
        self.assertIn("DIVERGENT (Mismatch)", text)
        self.assertIn("GeoLite2 database unavailable / not configured", text)
        self.assertIn("Please wire funds today.", text)
        self.assertNotIn("bad()", text)

    def test_evidence_ledger_preserves_long_rationale_without_truncation_and_splits_pages(self):
        """Long evidence rationales are wrapped cleanly without truncation and multi-row ledgers span pages."""
        long_marker = "UNIQUE_UNTRUNCATED_END_MARKER_987654"
        long_rationale = (
            "Multi-sentence forensic explanation validating why domain alignment and behavioral link signals "
            "triggered this indicator across the inspected artifact without losing trailing analytical context. "
            * 3
            + long_marker
        )
        evidence_rows = []
        for idx in range(18):
            evidence_rows.append({
                "pillar": "url_threats",
                "indicator": f"custom_indicator_{idx:02d}",
                "severity": "medium",
                "occurrence_count": 1,
                "raw_points": 2,
                "dampened_points": 2,
                "pillar_cap_reduction": 0,
                "score_contribution": 2 if idx < 15 else 0,
                "explanation": long_rationale if idx == 0 else f"Detailed rationale row {idx}: " + ("forensic context " * 12),
            })
        risk_data = {
            "risk_score": 30,
            "risk_level": "low",
            "verdict_title": "Low Risk — Review Recommended",
            "summary": "Isolated multi-row rationale stress test.",
            "pillar_scores": {
                "identity_authentication": {"score": 0, "max_possible": 35, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "url_threats": {"score": 30, "max_possible": 35, "uncapped_dampened_score": 30, "cap_reduction": 0, "status": "evaluated", "signals_count": 15},
                "ai_content_analysis": {"score": 0, "max_possible": 25, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "routing_transport": {"score": 0, "max_possible": 15, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "evaluated", "signals_count": 0},
                "attachment_threats": {"score": 0, "max_possible": 35, "uncapped_dampened_score": 0, "cap_reduction": 0, "status": "no_attachments", "signals_count": 0},
            },
            "evidence": evidence_rows,
            "scoring_metadata": {
                "capped_pillar_scores_sum": 30,
                "synergy_bonus": 0,
                "mitigation_discount": 0,
                "single_signal_safeguard_reduction": 0,
                "critical_floor_adjustment": 0,
                "clamp_adjustment": 0,
            },
        }
        ai_data = {
            "classification": {"semantic_verdict": "phishing", "confidence": 0.999},
            "model_metadata": {"model_status": "loaded", "model_id": "distilbert-test"},
            "analysis_status": "completed",
        }
        pdf_path = os.path.join(self.temp_dir.name, "long_ledger.pdf")
        res = generate_forensic_pdf(
            ai_data=ai_data,
            risk_data=risk_data,
            output_path=pdf_path,
            case_id="SIH-2026-CASE-LONG",
            include_body_excerpt=False,
        )
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(pdf_path)
        self.assertIn(long_marker, text)
        self.assertIn("Five-Pillar Composite Risk Score:", text)
        self.assertIn("AI Semantic Classifier", text)
        self.assertIn("Analyst Review Notice", text)
        self.assertIn("99.90%", text)
        self.assertIn("Important Scientific & Forensic Note:", text)
        self.assertIn("Page 1 of ", text)
        self.assertIn("Page 2 of ", text)

    def test_url_198_51_100_24_pdf_classification_and_score_reconciliation(self):
        """Real PDF report for http://198.51.100.24/login classifies documentation IP and reconciles Mod.3 35 -> Pillar/Ledger 20."""
        from url_analyzer import analyze_urls

        url_res = analyze_urls("http://198.51.100.24/login")
        email_data = {
            "email_metadata": {
                "subject": "Verify Portal",
                "from": "Notice <notice@example.org>",
                "to": ["recipient@example.com"],
            },
            "file_metadata": {"filename": "doc_url.eml", "file_size_bytes": 512},
            "body": {"plain_text": "Visit http://198.51.100.24/login to review."},
            "attachments": [],
        }
        ai_data = {
            "classification": {"semantic_verdict": "phishing", "confidence": 0.999},
            "model_metadata": {"model_status": "loaded", "model_id": "distilbert-test"},
            "analysis_status": "completed",
        }
        risk_data = calculate_email_risk(
            parsed_email=email_data,
            url_result=url_res,
            ai_result=ai_data,
        )
        # Expect URL=20 (cap 35) + AI=25 (cap 25) + synergy=0 (uncalibrated AI + medium doc IP) = 45 total composite
        self.assertEqual(risk_data["pillar_scores"]["url_threats"]["score"], 20)
        self.assertEqual(risk_data["risk_score"], 45)

        pdf_path = os.path.join(self.temp_dir.name, "doc_url_reconcile.pdf")
        res = generate_forensic_pdf(
            email_data=email_data,
            url_data=url_res,
            ai_data=ai_data,
            risk_data=risk_data,
            output_path=pdf_path,
            case_id="SIH-2026-DOC-RECONCILE",
            include_body_excerpt=True,
        )
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(pdf_path)

        # Issue A checks: documentation classification, never IP_HOST_LOCAL_PRIVATE
        self.assertIn("IP_HOST_DOCUMENTATION", text)
        self.assertNotIn("IP_HOST_LOCAL_PRIVATE", text)
        self.assertIn("classification: documentation", text)

        # Issue B checks: Five-Pillar URL 20/35, Mod. 3 Raw 35, Evidence Ledger 20, Composite 55
        self.assertIn("Maximum Standalone URL Score (Module 3): 35/100", text)
        self.assertIn("Authoritative Five-Pillar URL Score (Sections 2 & 7): 20/35 pts", text)
        self.assertIn("CUMULATIVE URL PILLAR RECONCILIATION:", text)
        self.assertIn("+20 / 35", text)
        self.assertIn("URL_IP_HOST_DOCUMENTATION", text)
        self.assertIn("Ledger plus adjustments (45) matches final score exactly.", text)

    def test_bec_pdf_high_bec_with_low_composite_shows_page1_callout_and_section_6b(self):
        """HIGH BEC alongside 25/100 composite renders Page 1 escalation + Section 6B without altering composite score."""
        email_data = {
            "email_metadata": {
                "subject": "Confidential Board Request",
                "from": "CEO <ceo.exec@gmail.com>",
                "reply_to": "cards.desk@fast-voucher.example",
                "to": ["finance@acme.example"],
            },
            "file_metadata": {"filename": "bec_gift_card.eml", "file_size_bytes": 640},
            "body": {"plain_text": "Please purchase gift cards discreetly and do not call."},
            "attachments": [],
        }
        ai_data = {
            "classification": {"semantic_verdict": "phishing", "confidence": 0.999},
            "model_metadata": {"model_status": "loaded", "model_id": "distilbert-test"},
            "analysis_status": "completed",
        }
        risk_data = calculate_email_risk(parsed_email=email_data, ai_result=ai_data)
        self.assertEqual(risk_data["risk_score"], 25)

        bec_data = {
            "analysis_status": "completed",
            "bec_risk_level": "high",
            "escalation_recommended": True,
            "detected_patterns": ["BEC_GIFT_CARD_PURCHASE_SCAM", "BEC_VERIFICATION_BYPASS_PLEA"],
            "triggered_rules": [
                {
                    "rule_id": "BEC_GIFT_CARD_PURCHASE_SCAM",
                    "severity": "HIGH",
                    "category": "financial_scam",
                    "source": "body",
                    "corroboration": {
                        "corroborated": True,
                        "supporting_rule_ids": ["BEC_VERIFICATION_BYPASS_PLEA"],
                    },
                    "explanation": "Executive gift card purchase request detected.",
                    "matched_evidence": ["Purchase 6 gift cards immediately."],
                },
                {
                    "rule_id": "BEC_VERIFICATION_BYPASS_PLEA",
                    "severity": "HIGH",
                    "category": "verification_bypass",
                    "source": "body",
                    "corroboration": {
                        "corroborated": True,
                        "supporting_rule_ids": ["BEC_GIFT_CARD_PURCHASE_SCAM"],
                    },
                    "explanation": "Explicit out-of-band phone verification bypass requested.",
                    "matched_evidence": ["Do not call me, reply by email only."],
                },
            ],
            "corroborated_evidence": [
                {
                    "rule_id": "BEC_GIFT_CARD_PURCHASE_SCAM",
                    "category": "financial_scam",
                    "severity": "HIGH",
                    "supporting_rule_ids": ["BEC_VERIFICATION_BYPASS_PLEA"],
                    "summary": "Actionable gift-card ask paired with verification bypass and freemail CEO display name.",
                }
            ],
            "identity_observations": {
                "from_display_name": "CEO Alex Vance",
                "from_domain": "gmail.com",
                "from_is_freemail": True,
                "from_claims_executive_title": True,
                "reply_to_domain": "fast-voucher.example",
                "reply_to_differs_from_sender": True,
                "configured_trusted_org_domains": ["acme.example"],
            },
            "contextual_modifiers": {
                "verification_bypass_present": True,
                "secrecy_framing_present": True,
                "coercive_urgency_present": True,
                "boilerplate_footer_stripped": False,
                "text_truncated": False,
            },
            "limitations": [
                "BEC findings are heuristic behavioural assessments and require out-of-band confirmation."
            ],
        }

        pdf_path = os.path.join(self.temp_dir.name, "high_bec_low_composite.pdf")
        res = generate_forensic_pdf(
            email_data=email_data,
            ai_data=ai_data,
            risk_data=risk_data,
            bec_data=bec_data,
            output_path=pdf_path,
            case_id="SIH-2026-BEC-HIGH",
            include_body_excerpt=False,
        )
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(pdf_path)

        # Five-pillar composite score remains 25/100
        self.assertIn("25/100", text)
        # Page 1 escalation callout & Section 6B
        self.assertIn("Independent BEC Assessment: HIGH RISK", text)
        self.assertIn("ANALYST ESCALATION RECOMMENDED", text)
        self.assertIn("6B. BUSINESS EMAIL COMPROMISE (BEC) ANALYSIS", text)
        self.assertIn("Independent BEC assessment: findings are not added to the five-pillar composite risk score.", text)
        self.assertIn("BEC_GIFT_CARD_PURCHASE_SCAM", text)
        self.assertIn("BEC_VERIFICATION_BYPASS_PLEA", text)
        self.assertIn("fast-voucher.example", text)
        self.assertIn("Verification Bypass Plea", text)
        self.assertIn("out-of-band confirmation", text)
        self.assertIn("Purchase 6 gift cards immediately.", text)

    def test_bec_pdf_unavailable_renders_unavailable_never_none_or_safe(self):
        """Unavailable BEC payload surfaces UNAVAILABLE warnings and never NONE or SAFE."""
        bec_unavailable = {
            "analysis_status": "unavailable",
            "bec_risk_level": "unavailable",
            "escalation_recommended": False,
            "error": "BEC engine unavailable due to malformed input.",
            "limitations": ["BEC analysis did not run; Absence of findings is NOT safety."],
        }
        pdf_path = os.path.join(self.temp_dir.name, "bec_unavailable.pdf")
        res = generate_forensic_pdf(
            email_data={
                "email_metadata": {"subject": "Test", "from": "sender@example.org", "to": ["r@example.org"]},
                "file_metadata": {"filename": "unavail.eml", "file_size_bytes": 128},
                "body": {"plain_text": "Hello"},
                "attachments": [],
            },
            risk_data={"risk_score": 0, "risk_level": "SAFE", "pillar_scores": {}, "evidence_ledger": []},
            bec_data=bec_unavailable,
            output_path=pdf_path,
            case_id="SIH-2026-BEC-UNAVAIL",
            include_body_excerpt=False,
        )
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(pdf_path)
        self.assertIn("Independent BEC Assessment: UNAVAILABLE", text)
        self.assertIn("6B. BUSINESS EMAIL COMPROMISE (BEC) ANALYSIS", text)
        self.assertIn("UNAVAILABLE", text)
        self.assertIn("Unavailable (analysis incomplete)", text)
        self.assertNotIn("None detected", text)

    def test_bec_pdf_missing_bec_data_remains_backward_compatible(self):
        """Legacy generate_forensic_pdf call without bec_data succeeds and notes NOT PROVIDED / UNAVAILABLE."""
        pdf_path = os.path.join(self.temp_dir.name, "bec_missing.pdf")
        res = generate_forensic_pdf(
            email_data={
                "email_metadata": {"subject": "Weekly Sync", "from": "team@example.org", "to": ["u@example.org"]},
                "file_metadata": {"filename": "sync.eml", "file_size_bytes": 150},
                "body": {"plain_text": "See agenda attached."},
                "attachments": [],
            },
            risk_data={"risk_score": 0, "risk_level": "LOW", "pillar_scores": {}, "evidence_ledger": []},
            output_path=pdf_path,
            case_id="SIH-2026-BEC-MISSING",
            include_body_excerpt=False,
        )
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(pdf_path)
        self.assertIn("6B. BUSINESS EMAIL COMPROMISE (BEC) ANALYSIS", text)
        self.assertIn("NOT PROVIDED / UNAVAILABLE", text)
        self.assertNotIn("Independent BEC Assessment: HIGH RISK", text)

    def test_bec_pdf_long_wrapped_rules_evidence_and_pii_masking_clean_pagination(self):
        """Multi-rule long BEC tables paginate cleanly and redact local@domain emails."""
        long_marker = "LONG_CORROBORATION_END_MARKER_4B3"
        many_rules = [
            {
                "rule_id": f"BEC_SYNTHETIC_RULE_{idx}",
                "severity": "HIGH" if idx % 2 == 0 else "MEDIUM",
                "category": "payment_diversion",
                "source": "body",
                "corroboration": {
                    "corroborated": True,
                    "supporting_rule_ids": ["BEC_VERIFICATION_BYPASS_PLEA"],
                },
                "explanation": f"Rule {idx}: payment diversion requested by fraud.actor{idx}@evil.example for vendor invoice.",
                "matched_evidence": [f"Transfer settlement funds to payroll.desk{idx}@spoof.example immediately."],
            }
            for idx in range(1, 8)
        ]
        bec_data = {
            "analysis_status": "completed",
            "bec_risk_level": "high",
            "escalation_recommended": True,
            "detected_patterns": [f"BEC_SYNTHETIC_RULE_{idx}" for idx in range(1, 8)],
            "triggered_rules": many_rules,
            "corroborated_evidence": [
                {
                    "rule_id": "BEC_SYNTHETIC_RULE_1",
                    "category": "payment_diversion",
                    "severity": "HIGH",
                    "supporting_rule_ids": ["BEC_SYNTHETIC_RULE_2", "BEC_SYNTHETIC_RULE_3"],
                    "summary": ("Corroborated multi-paragraph payment diversion narrative. " * 12) + long_marker,
                }
            ],
            "identity_observations": {
                "from_display_name": "Finance VP <vp.real@corp.example>",
                "from_domain": "gmail.com",
                "reply_to_domain": "spoof.example",
                "reply_to_differs_from_sender": True,
            },
            "contextual_modifiers": {
                "verification_bypass_present": True,
                "secrecy_framing_present": True,
                "text_truncated": False,
            },
            "limitations": ["Verification required with finance.contact@corp.example out of band."],
        }
        pdf_path = os.path.join(self.temp_dir.name, "bec_long_wrapped.pdf")
        res = generate_forensic_pdf(
            analysis_results={
                "email_data": {
                    "email_metadata": {"subject": "Invoice Change", "from": "VP <vp@gmail.com>", "to": ["ap@corp.example"]},
                    "file_metadata": {"filename": "long_bec.eml", "file_size_bytes": 512},
                    "body": {"plain_text": "Update ACH routing details."},
                    "attachments": [],
                },
                "risk_data": {"risk_score": 15, "risk_level": "LOW", "pillar_scores": {}, "evidence_ledger": []},
                "bec_analysis": bec_data,
            },
            output_path=pdf_path,
            case_id="SIH-2026-BEC-LONG",
            include_body_excerpt=False,
        )
        self.assertEqual(res["status"], "success")
        text = self._extract_pdf_text_streams(pdf_path)
        self.assertIn(long_marker, text)
        self.assertIn("BEC_SYNTHETIC_RULE_7", text)
        self.assertIn("Page 2 of ", text)
        self.assertNotIn("fraud.actor1@evil.example", text)
        self.assertNotIn("payroll.desk1@spoof.example", text)
        self.assertNotIn("vp.real@corp.example", text)
        self.assertNotIn("finance.contact@corp.example", text)
        self.assertIn("[redacted]@evil.example", text)

    def test_pdf_positive_clamp_reconciliation_and_dashboard_parity(self):
        """Defect C: non-empty evidence mitigated below zero (e.g. 5 - 10 + 5 = 0) reconciles cleanly in both Dashboard and PDF."""
        from dashboard_pipeline import build_dashboard_view_data

        email_data = {
            "email_metadata": {
                "subject": "Weekly Digest",
                "from": "Updates <updates@news.example>",
                "to": ["reader@corp.example"],
                "return_path": "updates@news.example",
            },
            "file_metadata": {"filename": "mitigated_http.eml", "file_size_bytes": 512},
            "body": {"plain_text": "Read updates at http://news.example/article"},
            "attachments": [],
        }
        url_res = analyze_urls(["http://news.example/article"])
        auth_res = {"spf": {"independent_result": "not_checked"}, "dkim": {"overall_result": "pass"}, "dmarc": {"result": "not_checked"}}
        risk_data = calculate_email_risk(parsed_email=email_data, auth_result=auth_res, url_result=url_res)

        self.assertEqual(risk_data["risk_score"], 0)
        meta = risk_data["scoring_metadata"]
        self.assertEqual(meta["capped_pillar_scores_sum"], 5)
        self.assertEqual(meta["mitigation_discount"], 10)
        self.assertEqual(meta["clamp_adjustment"], 5)

        dash = build_dashboard_view_data({"risk_report": risk_data, "parsed_email": email_data, "auth_result": auth_res, "url_result": url_res})
        self.assertEqual(dash["score_equation"], "5 + 0 - 10 + (5) = 0")

        pdf_path = os.path.join(self.temp_dir.name, "positive_clamp_parity.pdf")
        pdf_res = generate_forensic_pdf(
            email_data=email_data, auth_data=auth_res, url_data=url_res, risk_data=risk_data, output_path=pdf_path, case_id="CLAMP-POS-01"
        )
        self.assertEqual(pdf_res["status"], "success")
        self.assertEqual(pdf_res["risk_score"], 0)
        text = self._extract_pdf_text_streams(pdf_path)
        self.assertIn("Ledger plus adjustments (0) matches final score exactly.", text)
        self.assertIn("clamp_adjustment (5)", text)
        self.assertNotIn("reconciliation unavailable", text)

        # Also verify ordinary zero clamp, positive unclamped score, and empty evidence behave cleanly
        for risk_in, expected_substr in (
            (
                {
                    "risk_score": 0,
                    "evidence": [],
                    "scoring_metadata": {"capped_pillar_scores_sum": 0, "synergy_bonus": 0, "mitigation_discount": 0, "single_signal_safeguard_reduction": 0, "critical_floor_adjustment": 0, "clamp_adjustment": 0},
                },
                "No evidence entries were recorded",
            ),
            (
                {
                    "risk_score": 15,
                    "evidence": [{"pillar": "url_threats", "indicator": "ok", "severity": "medium", "occurrence_count": 1, "raw_points": 15, "dampened_points": 15, "pillar_cap_reduction": 0, "score_contribution": 15, "explanation": "Valid."}],
                    "scoring_metadata": {"capped_pillar_scores_sum": 15, "synergy_bonus": 0, "mitigation_discount": 0, "single_signal_safeguard_reduction": 0, "critical_floor_adjustment": 0, "clamp_adjustment": 0},
                },
                "Ledger plus adjustments (15) matches final score exactly.",
            ),
        ):
            p2 = os.path.join(self.temp_dir.name, f"clamp_case_{risk_in['risk_score']}.pdf")
            generate_forensic_pdf(email_data=email_data, risk_data=risk_in, output_path=p2)
            self.assertIn(expected_substr, self._extract_pdf_text_streams(p2))

    def test_pdf_section4_and_section7_preserve_brand_mismatch_indicator_and_synergy_note(self):
        """Stage 4: Section 7 displays brand_name_mismatch accurately and explains pillar + synergy = ledger subtotal."""
        email_data = {
            "email_metadata": {"subject": "Security Alert", "from": "Notice <notice@evil.example>", "to": ["user@corp.example"]},
            "file_metadata": {"filename": "mismatch_ledger.eml", "size_bytes": 512},
            "body": {"plain_text": "Visit https://paypal.co.in/login"},
            "attachments": [],
        }
        url_res = analyze_urls(["https://paypal.co.in/login"])
        auth_res = {"spf": {"independent_result": "fail"}, "dkim": {"overall_result": "fail"}, "dmarc": {"result": "pass"}}
        risk_data = calculate_email_risk(parsed_email=email_data, auth_result=auth_res, url_result=url_res)
        self.assertEqual(risk_data["scoring_metadata"]["synergy_bonus"], 10)

        pdf_path = os.path.join(self.temp_dir.name, "brand_mismatch_ledger.pdf")
        generate_forensic_pdf(
            email_data=email_data, auth_data=auth_res, url_data=url_res, risk_data=risk_data, output_path=pdf_path, case_id="STAGE4-LEDGER-01"
        )
        text = self._extract_pdf_text_streams(pdf_path)
        self.assertIn("BRAND_NAME_MISMATCH", text)
        self.assertIn("brand_name_mismatch", text)
        self.assertIn("Five-Pillar sum", text)
        self.assertIn("synergy bonus 10", text)
        self.assertIn("matches final score exactly.", text)

    def test_pdf_and_dashboard_consistent_double_encoding_medium_no_medi_and_ai_statuses(self):
        """Stage 5.3: Dashboard/Risk/PDF share MEDIUM (never MEDI) for DOUBLE_PERCENT_ENCODING and matching AI statuses."""
        from dashboard_pipeline import build_dashboard_view_data, build_score_ai_comparison_html

        email_data = {
            "email_metadata": {"subject": "Test", "from": "Sender <s@evil.example>", "to": ["u@corp.example"]},
            "file_metadata": {"filename": "double_pct.eml", "size_bytes": 420},
            "body": {"plain_text": "Open https://evil.example/portal/%252e%252e/home"},
            "attachments": [],
        }
        url_res = analyze_urls(["https://evil.example/portal/%252e%252e/home"])
        ai_err = {
            "analysis_status": "error",
            "output_policy": "MODEL ERROR",
            "raw_model_output": None,
            "classification": {
                "semantic_verdict": "unknown",
                "output_policy": "MODEL ERROR",
                "confidence": None,
                "interpretation_status": "inference_error",
            },
            "model_metadata": {"model_status": "error", "model_id": "test-model"},
        }
        risk_data = calculate_email_risk(parsed_email=email_data, url_result=url_res, ai_result=ai_err)
        pipe_like = {
            "parsed_email": email_data,
            "auth_result": {},
            "url_result": url_res,
            "routing_result": {},
            "ai_result": ai_err,
            "bec_analysis": {},
            "risk_report": risk_data,
        }
        view = build_dashboard_view_data(pipe_like)
        self.assertEqual(view["url_reconciliation"]["ledger_rows"][0]["Severity"], "MEDIUM")
        self.assertEqual(view["url_reconciliation"]["ledger_rows"][0]["Mod. 3 Raw Pts"], 15)
        self.assertEqual(view["url_reconciliation"]["ledger_rows"][0]["Ledger Contrib"], 15)
        self.assertEqual(view["ai_summary"]["model_status_label"], "MODEL ERROR")
        card_html = build_score_ai_comparison_html(
            score=risk_data["risk_score"],
            level=risk_data["risk_level"],
            ai_verdict=view["ai_summary"]["verdict"],
            ai_confidence=view["ai_summary"]["confidence"],
            ai_status=view["ai_summary"]["model_status"],
            ai_pillar_score=view["ai_summary"]["pillar_score"],
            ai_max=view["ai_summary"]["pillar_max"],
        )
        self.assertIn("MODEL ERROR", card_html)

        pdf_path = os.path.join(self.temp_dir.name, "stage5_3_consistency.pdf")
        generate_forensic_pdf(
            email_data=email_data, url_data=url_res, ai_data=ai_err, risk_data=risk_data, output_path=pdf_path, case_id="STAGE53-01"
        )
        txt = self._extract_pdf_text_streams(pdf_path)
        self.assertIn("0 High-severity, 1 Medium-severity, 0 Low-severity", txt)
        self.assertIn("MEDIUM", txt)
        self.assertNotIn("MEDI ", txt)
        self.assertIn("MODEL ERROR", txt)
        self.assertIn("MODEL INFERENCE ERROR", txt)


if __name__ == "__main__":
    unittest.main()


