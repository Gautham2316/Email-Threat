"""
tests/test_dashboard_ui.py
==========================
Automated integration tests for Module 8 Streamlit dashboard helpers and PDF export.
SIH 2026 — AI-Powered Email Threat Detection Platform

TEST SUITE INVARIANTS:
1. Zero Network Access: Tests never open outbound internet connections.
2. Direct Payload to PDF Export: Confirms that the pipeline payload stored in UI session state
   can be directly fed into Module 7's generate_forensic_pdf to yield a valid %PDF- document.
3. Safe Rendering & Defanging: Confirms hostile HTML, javascript:, and active URLs are defanged.
4. Mathematical Integrity: Confirms dual-pathway audit trail balance across all sample artifacts.
"""

import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

# Ensure src/ is in sys.path
SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from dashboard_pipeline import (
    run_forensic_pipeline,
    extract_safe_email_preview,
    defang_content_text,
    build_dashboard_view_data,
    build_threat_banner_html,
    assess_score_ai_discrepancy,
    build_discrepancy_notice_html,
    build_soc_header_html,
    build_score_ai_comparison_html,
    summarize_routing_status,
    build_routing_status_banner_html,
    generate_artifact_case_id,
    build_pdf_report_filename,
    initialize_case_id_state,
    sync_case_id_for_artifact,
    apply_manual_case_id_input,
    reset_case_id_to_auto,
)
from report_generator import generate_forensic_pdf

SAMPLES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "samples"))
PHISHING_SAMPLE = os.path.join(SAMPLES_DIR, "phishing_sample.eml")
MULTIPART_SAMPLE = os.path.join(SAMPLES_DIR, "multipart.eml")
PLAIN_TEXT_SAMPLE = os.path.join(SAMPLES_DIR, "plain_text.eml")
DKIM_SAMPLE = os.path.join(SAMPLES_DIR, "dkim_signed.eml")
APP_PY_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app.py"))


class TestDashboardUIIntegration(unittest.TestCase):
    """Test dashboard helpers and end-to-end PDF report generation from pipeline payloads."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_pipeline_payload_drives_pdf_export_with_valid_pdf_signature(self):
        """Pipeline output payload can be directly compiled into a valid %PDF- document."""
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            pipeline_res = run_forensic_pipeline(PHISHING_SAMPLE, case_id="CASE-DASH-PDF-001")
        self.assertEqual(pipeline_res["status"], "success")

        output_pdf_path = os.path.join(self.temp_dir.name, "exported_investigation.pdf")

        gen_res = generate_forensic_pdf(
            email_data=pipeline_res["parsed_email"],
            auth_data=pipeline_res["auth_result"],
            url_data=pipeline_res["url_result"],
            routing_data=pipeline_res["routing_result"],
            ai_data=pipeline_res["ai_result"],
            risk_data=pipeline_res["risk_report"],
            output_path=output_pdf_path,
            case_id="CASE-DASH-PDF-001",
            include_body_excerpt=True,
        )

        self.assertTrue(os.path.exists(output_pdf_path))
        self.assertGreater(gen_res["file_size_bytes"], 5000)

        with open(output_pdf_path, "rb") as fh:
            pdf_bytes = fh.read()

        # Strict PDF magic header and trailer check (Requirement: %PDF-)
        self.assertEqual(pdf_bytes[:5], b"%PDF-", "Generated report must begin with '%PDF-' magic header")
        self.assertTrue(pdf_bytes.strip().endswith(b"%%EOF"), "Generated report must end with %%EOF marker")
        self.assertEqual(len(pdf_bytes), gen_res["file_size_bytes"])
        self.assertEqual(gen_res["status"], "success")

    def test_safe_preview_truncates_and_neutralizes_hostile_content(self):
        """Previews safely truncate excessively long strings and defang URL protocols."""
        fake_email = {
            "email_metadata": {
                "subject": "Click https://phishing.example.com to avoid suspension!",
                "from": "Attacker <admin@phishing.example.com>",
                "to": ["victim@college.edu"],
                "date": "Tue, 20 Oct 2026 10:00:00 +0000",
                "message_id": "<123@phishing.example.com>",
            },
            "body": {
                "plain_text": "A" * 800 + " https://evil.com/payload.exe",
                "html": "<script>alert('xss')</script>",
            },
            "urls": [{"url": "https://evil.com/payload.exe"}],
        }

        preview = extract_safe_email_preview(fake_email, max_body_chars=200)

        # Subject must be defanged
        self.assertNotIn("https://", preview["subject"])
        self.assertIn("hxxps://", preview["subject"])

        # Body snippet must be truncated to <= max_body_chars + truncation label
        self.assertIn("[TRUNCATED FOR FORENSIC PREVIEW]", preview["body_preview"])
        self.assertEqual(preview["url_count"], 1)

    def test_all_sample_artifacts_execute_in_pipeline(self):
        """All existing sample emails in samples/ run cleanly through the pipeline without network access."""
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            for sample_file in [PLAIN_TEXT_SAMPLE, MULTIPART_SAMPLE, DKIM_SAMPLE]:
                with self.subTest(sample=os.path.basename(sample_file)):
                    res = run_forensic_pipeline(sample_file)
                    self.assertEqual(res["status"], "success")
                    self.assertIsNotNone(res["risk_report"])
                    self.assertIn("risk_score", res["risk_report"])
                    self.assertIn("risk_level", res["risk_report"])

    def test_missing_ai_model_graceful_handling(self):
        """When AI model is unavailable, the pipeline records the state without fabricating predictions."""
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("dashboard_pipeline.analyze_email_text") as mock_ai:
            mock_ai.return_value = {
                "classification": {"semantic_verdict": "unknown", "confidence": 0.0},
                "model_metadata": {"model_status": "unavailable", "model_id": "aamoshdahal/email-phishing-distilbert-finetuned"},
                "warnings": ["PyTorch weights unavailable locally."],
            }
            res = run_forensic_pipeline(PLAIN_TEXT_SAMPLE)
            self.assertEqual(res["status"], "success")
            ai_data = res["ai_result"]
            self.assertEqual(ai_data["model_metadata"]["model_status"], "unavailable")
            self.assertIn("PyTorch weights unavailable locally.", res["warnings"])
            # Risk scorer still evaluated other pillars without fabricating AI points
            self.assertIsNotNone(res["risk_report"])

    def test_mandatory_epistemic_disclaimers_consistency(self):
        """Verify that pipeline outputs maintain mandatory disclosures for SPF, threat intel, and AI calibration."""
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")):
            res = run_forensic_pipeline(PHISHING_SAMPLE)
        self.assertEqual(res["status"], "success")

        # 1. SPF independent evaluation must be not_checked on static .eml
        self.assertEqual(res["auth_result"]["spf"]["independent_result"], "not_checked")

        # 2. URL threat intelligence must be not_checked (offline heuristics only)
        self.assertEqual(res["url_result"]["threat_intel_status"], "not_checked")

        # 3. Limitations must disclose AI calibration and zero active network access
        limitations = res["risk_report"]["limitations"]
        self.assertTrue(any("calibrated" in lim.lower() for lim in limitations))
        self.assertTrue(any("zero active network" in lim.lower() for lim in limitations))

    def test_dashboard_view_data_and_app_contracts_five_pillars_attachments_and_schemas(self):
        """Dashboard view adapters & app.py enforce default-OFF opt-ins, 5 pillars, attachments, and exact schemas."""
        import ast
        import py_compile

        # 1. Verify app.py compiles cleanly and uses default-OFF session state & honest disclosures
        py_compile.compile(APP_PY_PATH, doraise=True)
        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()
        ast.parse(app_src)

        self.assertIn('st.session_state["allow_live_dns"] = False', app_src)
        self.assertIn('st.session_state["allow_model_download"] = False', app_src)
        self.assertIn('allow_live_dns=bool(st.session_state["allow_live_dns"])', app_src)
        self.assertIn('allow_model_download=bool(st.session_state["allow_model_download"])', app_src)
        self.assertIn("Five-Pillar Scoring Breakdown", app_src)
        self.assertIn("Attachment Forensics", app_src)
        self.assertNotIn("Zero Network Requests", app_src)
        self.assertNotIn("Four-Pillar", app_src)
        self.assertNotIn("raw_url", app_src)
        self.assertNotIn("device_used", app_src)
        self.assertNotIn("delay_seconds", app_src)

        # 2. Run real pipeline on attachment + routing + URL sample offline and inspect view models
        eml_bytes = (
            b"From: \"PayPal Security\" <alert@evil-paypa1.example>\r\n"
            b"Return-Path: <bounce@other-domain.example>\r\n"
            b"To: victim@example.org\r\n"
            b"Subject: URGENT invoice confirmation\r\n"
            b"Received: from mail.relay.example ([93.184.216.34]) by mx.victim.example; Mon, 20 Oct 2026 10:00:00 +0000\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=\"MIX1\"\r\n\r\n"
            b"--MIX1\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Please review https://paypal.evil.example/login immediately.\r\n"
            b"--MIX1\r\n"
            b"Content-Type: application/pdf; name=\"invoice.pdf.exe\"\r\n"
            b"Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\n"
            b"MZ_TEST_BYTES\r\n"
            b"--MIX1--\r\n"
        )
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            pipe_res = run_forensic_pipeline(eml_bytes, original_filename="test_combo.eml")

        view = build_dashboard_view_data(pipe_res)

        # Five-pillar breakdown includes Attachment Threats with accurate score
        self.assertEqual(len(view["pillar_rows"]), 5)
        att_row = view["pillar_rows"][4]
        self.assertIn("Attachment Threat Heuristics", att_row["Pillar Vector"])
        self.assertEqual(att_row["Budget Cap (Pts)"], 35)
        self.assertGreater(att_row["Capped Score"], 0)

        # Score equation matches final risk score
        final_score = pipe_res["risk_report"]["risk_score"]
        self.assertTrue(view["score_equation"].endswith(f"= {final_score}"))

        # URL rows use original_url -> defanged hxxps://
        self.assertEqual(len(view["url_rows"]), 1)
        self.assertIn("hxxps://", view["url_rows"][0]["Defanged URL"])
        self.assertEqual(view["url_rows"][0]["Threat Intel"], "not_checked")

        # Attachment rows expose sanitized name, SHA-256, double extension, MIME mismatch
        self.assertEqual(len(view["attachment_rows"]), 1)
        self.assertEqual(view["attachment_rows"][0]["Sanitized Name"], "invoice.pdf.exe")
        self.assertEqual(view["attachment_rows"][0]["Dangerous Ext"], "YES")
        self.assertIn("SHA-256", view["attachment_rows"][0])
        self.assertEqual(len(view["attachment_rows"][0]["SHA-256"]), 64)

        # Routing rows use real index, extracted_ips, trust_label & unique_ip_rows
        self.assertEqual(len(view["hop_rows"]), 1)
        self.assertEqual(view["hop_rows"][0]["Extracted IPs"], "93.184.216.34")
        self.assertEqual(view["hop_rows"][0]["IP Classification"], "public")
        self.assertEqual(len(view["unique_ip_rows"]), 1)
        self.assertEqual(view["unique_ip_rows"][0]["GeoIP Status"], "not_checked")

        # AI telemetry includes device, local_files_only, and subject inclusion
        ai_map = {r["Attribute"]: r["Value"] for r in view["ai_rows"]}
        self.assertEqual(ai_map["Local Files Only"], "True")
        self.assertEqual(ai_map["Subject Included"], "Yes")
        self.assertIn("Inference Device", ai_map)

        # Missing evidence uses field & reason keys (e.g. spf, ip_geolocation)
        fields = {m["field"] for m in view["missing_items"]}
        self.assertIn("spf", fields)
        self.assertIn("ip_geolocation", fields)

    def test_threat_banner_html_escapes_script_and_markup(self):
        """Dashboard threat banner escapes HTML/script payloads as inert text and app.py uses it cleanly."""
        banner_html = build_threat_banner_html(
            title='<script>alert("xss")</script> Urgent',
            score='85<img src=x onerror=alert(1)>',
            level="high",
            summary_text='PayPal claim <script>steal()</script> & <b>bold</b>',
        )
        self.assertNotIn("<script>", banner_html)
        self.assertNotIn("<img", banner_html)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", banner_html)
        self.assertIn("&lt;script&gt;steal()&lt;/script&gt;", banner_html)
        self.assertIn('<div class="threat-banner-high">', banner_html)

        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()
        self.assertIn("build_threat_banner_html(", app_src)
        self.assertIn("html.escape(", app_src)
        self.assertNotIn(">{title}", app_src)
        self.assertNotIn(">{summary_text}", app_src)

    def test_score_ai_discrepancy_detection_and_pdf_alignment(self):
        """High-confidence AI phishing with <=39 composite score triggers discrepancy alert in UI and PDF."""
        low_score_ai_res = {
            "risk_report": {
                "risk_score": 25,
                "risk_level": "low",
                "verdict_title": "Low Risk Assessment",
                "summary": "Isolated AI NLP indicator without corroborating technical signals.",
                "pillar_scores": {
                    "identity_authentication": {"score": 0, "max_possible": 35},
                    "url_threats": {"score": 0, "max_possible": 35},
                    "ai_content_analysis": {"score": 25, "max_possible": 25},
                    "routing_transport": {"score": 0, "max_possible": 15},
                    "attachment_threats": {"score": 0, "max_possible": 35},
                },
                "scoring_metadata": {"capped_pillar_scores_sum": 25},
                "evidence": [],
                "limitations": ["DistilBERT softmax confidence is not calibrated real-world probability."],
                "recommended_actions": ["Review manually."],
            },
            "ai_result": {
                "classification": {"semantic_verdict": "phishing", "confidence": 0.999},
                "model_metadata": {"model_status": "loaded", "model_id": "distilbert-test"},
                "analysis_status": "completed",
            },
        }
        disc = assess_score_ai_discrepancy(low_score_ai_res)
        self.assertTrue(disc["has_discrepancy"])
        self.assertEqual(disc["composite_score"], 25)
        self.assertEqual(disc["ai_pillar_score"], 25)
        self.assertEqual(disc["other_pillars_total"], 0)
        self.assertIn("does NOT confirm", disc["explanation"])
        self.assertIn("uncalibrated", disc["explanation"].lower())

        notice_html = build_discrepancy_notice_html(disc)
        self.assertIn('class="discrepancy-banner"', notice_html)
        self.assertIn("99.90%", notice_html)

        # Benign AI verdict or >=40 composite score should not trigger the low-score discrepancy notice
        self.assertFalse(
            assess_score_ai_discrepancy({
                "risk_report": {"risk_score": 55, "risk_level": "medium", "pillar_scores": {}},
                "ai_result": {"classification": {"semantic_verdict": "phishing", "confidence": 0.99}},
            })["has_discrepancy"]
        )
        self.assertFalse(
            assess_score_ai_discrepancy({
                "risk_report": {"risk_score": 10, "risk_level": "none", "pillar_scores": {}},
                "ai_result": {"classification": {"semantic_verdict": "benign", "confidence": 0.95}},
            })["has_discrepancy"]
        )

        # Verify PDF export succeeds cleanly with the discrepancy payload
        out_pdf = os.path.join(self.temp_dir.name, "discrepancy_report.pdf")
        gen_res = generate_forensic_pdf(
            email_data={"email_metadata": {"subject": "Urgent HR Policy", "from": "hr@example.org"}},
            auth_data=None,
            url_data=None,
            routing_data=None,
            ai_data=low_score_ai_res["ai_result"],
            risk_data=low_score_ai_res["risk_report"],
            output_path=out_pdf,
            case_id="CASE-DISC-001",
            include_body_excerpt=False,
        )
        self.assertEqual(gen_res["status"], "success")
        with open(out_pdf, "rb") as fh:
            pdf_bytes = fh.read()
        self.assertEqual(pdf_bytes[:5], b"%PDF-")
        self.assertTrue(pdf_bytes.strip().endswith(b"%%EOF"))

    def test_soc_header_and_comparison_html_escape_markup(self):
        """SOC header, comparison cards, and discrepancy banner escape raw HTML/script payloads."""
        header_html = build_soc_header_html(
            case_id='<script>alert(1)</script>',
            active_filename='evil"<img src=x>.eml',
            live_dns=False,
            model_download=False,
        )
        self.assertNotIn("<script>", header_html)
        self.assertNotIn("<img", header_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", header_html)

        comp_html = build_score_ai_comparison_html(
            score=25,
            level="low",
            ai_verdict='phishing<script>',
            ai_confidence=0.999,
            ai_status="loaded",
            ai_pillar_score=25,
            ai_max=25,
        )
        self.assertNotIn("<script>", comp_html)
        self.assertIn("99.90%", comp_html)
        self.assertIn("uncalibrated", comp_html.lower())

        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()
        for expected in (
            "assess_score_ai_discrepancy(",
            "build_discrepancy_notice_html(",
            "build_score_ai_comparison_html(",
            "build_soc_header_html(",
            "Authentication & Identity",
            "URL Threat Analysis",
            "Attachment Forensics",
            "Email Routing & IP Trace",
            "AI Phishing Classification",
            "Evidence Ledger & Audit Trail",
            "Recommendations & Limitations",
        ):
            self.assertIn(expected, app_src)

    def test_scoreboard_ai_panel_matches_five_pillar_breakdown(self):
        """AI Semantic Output comparison panel strictly matches Five-Pillar AI NLP score without hardcoding."""
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            phish_res = run_forensic_pipeline(PHISHING_SAMPLE, case_id="CASE-AGREE-001")
            plain_res = run_forensic_pipeline(PLAIN_TEXT_SAMPLE, case_id="CASE-AGREE-002")

        for pipe_res in (phish_res, plain_res):
            view = build_dashboard_view_data(pipe_res)
            ai_pillar_authoritative = pipe_res["risk_report"]["pillar_scores"]["ai_content_analysis"]
            ai_table_row = next(
                r for r in view["pillar_rows"]
                if "AI NLP Intent Classification" in r["Pillar Vector"]
            )
            ai_summary = view["ai_summary"]

            # 1. Both UI representations agree with authoritative backend risk_scorer output
            self.assertEqual(ai_summary["pillar_score"], ai_table_row["Capped Score"])
            self.assertEqual(ai_summary["pillar_max"], ai_table_row["Budget Cap (Pts)"])
            self.assertEqual(ai_summary["pillar_score"], ai_pillar_authoritative["score"])
            self.assertEqual(ai_summary["pillar_max"], ai_pillar_authoritative["max_possible"])

            # 2. Rendered comparison panel HTML reflects exact pillar score / max
            panel_html = build_score_ai_comparison_html(
                score=pipe_res["risk_report"]["risk_score"],
                level=pipe_res["risk_report"]["risk_level"],
                ai_verdict=ai_summary["verdict"],
                ai_confidence=ai_summary["confidence"],
                ai_status=ai_summary["model_status"],
                ai_pillar_score=ai_summary["pillar_score"],
                ai_max=ai_summary["pillar_max"],
            )
            expected_pts_fragment = f"({ai_table_row['Capped Score']}/{ai_table_row['Budget Cap (Pts)']} pts)"
            self.assertIn(expected_pts_fragment, panel_html)

        # Ensure phishing_sample's AI pillar contributes 25/25 in both representations
        self.assertEqual(build_dashboard_view_data(phish_res)["ai_summary"]["pillar_score"], 25)
        self.assertIn("(25/25 pts)", build_score_ai_comparison_html(
            score=phish_res["risk_report"]["risk_score"],
            level=phish_res["risk_report"]["risk_level"],
            ai_verdict=build_dashboard_view_data(phish_res)["ai_summary"]["verdict"],
            ai_confidence=build_dashboard_view_data(phish_res)["ai_summary"]["confidence"],
            ai_status=build_dashboard_view_data(phish_res)["ai_summary"]["model_status"],
            ai_pillar_score=build_dashboard_view_data(phish_res)["ai_summary"]["pillar_score"],
            ai_max=build_dashboard_view_data(phish_res)["ai_summary"]["pillar_max"],
        ))

        # Verify discrepancy helper also reads authoritative non-AI & AI pillar scores when composite <= 39
        isolated_ai_phish = {
            "risk_report": {
                "risk_score": 25,
                "risk_level": "low",
                "pillar_scores": {
                    "identity_authentication": {"score": 0, "max_possible": 35},
                    "url_threats": {"score": 0, "max_possible": 35},
                    "ai_content_analysis": {"score": 25, "max_possible": 25},
                    "routing_transport": {"score": 0, "max_possible": 15},
                    "attachment_threats": {"score": 0, "max_possible": 35},
                },
            },
            "ai_result": {
                "classification": {"semantic_verdict": "phishing", "confidence": 0.9972},
                "model_metadata": {"model_status": "loaded"},
                "analysis_status": "completed",
            },
        }
        disc = assess_score_ai_discrepancy(isolated_ai_phish)
        self.assertTrue(disc["has_discrepancy"])
        self.assertEqual(disc["ai_pillar_score"], 25)
        self.assertEqual(disc["other_pillars_total"], 0)

        # App source must use authoritative view_data["ai_summary"] and never stale ai_nlp_intent key
        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()
        self.assertIn('view_data["ai_summary"]', app_src)
        self.assertNotIn("ai_nlp_intent", app_src)

    def test_routing_status_semantics_across_no_evidence_clean_anomalous_and_unavailable(self):
        """Dashboard & PDF routing status strictly separate absent evidence, clean checks, anomalies, and unavailable state."""
        # 1. Zero Received headers -> NOT EVALUATED — NO ROUTING EVIDENCE
        no_hdr_eml = (
            b"From: sender@example.org\r\n"
            b"To: victim@example.com\r\n"
            b"Subject: No Routing Headers Present\r\n\r\n"
            b"Plain message body with zero Received headers.\r\n"
        )
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")):
            no_header_pipe = run_forensic_pipeline(no_hdr_eml, original_filename="no_headers.eml", case_id="CASE-NO-HDR-001")
        no_hdr_view = build_dashboard_view_data(no_header_pipe)
        no_hdr_sum = no_hdr_view["routing_summary"]
        self.assertEqual(no_hdr_sum["status_code"], "no_evidence")
        self.assertEqual(no_hdr_sum["status_label"], "NOT EVALUATED — NO ROUTING EVIDENCE")
        self.assertEqual(no_hdr_sum["usable_hops"], 0)
        no_hdr_html = build_routing_status_banner_html(no_hdr_sum)
        self.assertIn("NOT EVALUATED — NO ROUTING EVIDENCE", no_hdr_html)

        # Also all-failed hops (zero usable hops) -> NOT EVALUATED — NO ROUTING EVIDENCE
        all_failed_sum = summarize_routing_status({
            "total_hops": 1,
            "hops": [{"index": 0, "parsing_status": "failed", "anomalies": []}],
            "anomalies_detected": False,
            "analysis_status": "partial_parse",
        })
        self.assertEqual(all_failed_sum["status_code"], "no_evidence")
        self.assertEqual(all_failed_sum["status_label"], "NOT EVALUATED — NO ROUTING EVIDENCE")

        # 2. Usable hops & zero anomalies with all hops unverified ->
        #    NO ANOMALIES DETECTED IN PARSED DATA — ROUTING UNVERIFIED
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")):
            clean_pipe = run_forensic_pipeline(PHISHING_SAMPLE, case_id="CASE-CLEAN-ROUTING")
            verified_pipe = run_forensic_pipeline(
                PHISHING_SAMPLE,
                case_id="CASE-VERIFIED-ROUTING",
                trusted_hosts=["mx.example-victim.com"],
            )
        clean_view = build_dashboard_view_data(clean_pipe)
        clean_sum = clean_view["routing_summary"]
        self.assertEqual(clean_sum["status_code"], "clean_unverified")
        self.assertEqual(clean_sum["status_label"], "NO ANOMALIES DETECTED IN PARSED DATA — ROUTING UNVERIFIED")
        self.assertFalse(clean_sum["trust_verified"])
        self.assertGreater(clean_sum["usable_hops"], 0)
        clean_html = build_routing_status_banner_html(clean_sum)
        self.assertIn("NO ANOMALIES DETECTED IN PARSED DATA — ROUTING UNVERIFIED", clean_html)

        verified_sum = build_dashboard_view_data(verified_pipe)["routing_summary"]
        self.assertEqual(verified_sum["status_code"], "clean_verified")
        self.assertEqual(verified_sum["status_label"], "NO ANOMALIES DETECTED")
        self.assertTrue(verified_sum["trust_verified"])

        # 3. Usable hops & anomalies found -> ANOMALIES DETECTED with explicit indicators
        anom_eml = (
            b"From: sender@example.org\r\n"
            b"To: victim@example.com\r\n"
            b"Subject: Anomaly Routing Check\r\n"
            b"Received: from relay.internal ([10.0.0.5]) by mx.victim.example; Mon, 20 Oct 2026 10:05:00 +0000\r\n"
            b"Received: from origin.example ([93.184.216.34]) by relay.internal; Mon, 20 Oct 2026 10:00:00 +0000\r\n"
            b"\r\nBody text.\r\n"
        )
        anom_pipe = run_forensic_pipeline(anom_eml, original_filename="anom_route.eml", case_id="CASE-ANOM-ROUTING")
        anom_view = build_dashboard_view_data(anom_pipe)
        anom_sum = anom_view["routing_summary"]
        self.assertEqual(anom_sum["status_code"], "anomalies_detected")
        self.assertEqual(anom_sum["status_label"], "ANOMALIES DETECTED")
        self.assertTrue(anom_sum["anomaly_indicators"])
        anom_html = build_routing_status_banner_html(anom_sum)
        self.assertIn("ANOMALIES DETECTED", anom_html)
        self.assertIn("<li", anom_html)

        # 4. Unavailable routing check remains distinct
        unavail_sum = summarize_routing_status(None)
        self.assertEqual(unavail_sum["status_code"], "unavailable")
        self.assertEqual(unavail_sum["status_label"], "UNAVAILABLE — ROUTING ANALYSIS NOT PERFORMED")

        # App uses shared routing status banner rather than YES/NO simplification
        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()
        self.assertIn("build_routing_status_banner_html(", app_src)
        self.assertIn('view_data["routing_summary"]', app_src)

    def test_url_documentation_ip_and_ledger_reconciliation_fixture_consistency(self):
        """End-to-end 198.51.100.24 URL fixture reconciles dashboard URL rows, pillar score, ledger, and PDF."""
        fixture_eml = (
            b"From: Billing Notice <notice@service-alert.example>\r\n"
            b"To: user@example.org\r\n"
            b"Subject: Account Review Required\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Please sign in at http://198.51.100.24/login to update billing.\r\n"
        )
        with patch("auth_verifier.dns.resolver.resolve", side_effect=AssertionError("Unexpected live DNS")), \
             patch("auth_verifier.dkim.get_txt", side_effect=AssertionError("Unexpected live DKIM DNS")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            pipe_res = run_forensic_pipeline(
                fixture_eml,
                original_filename="doc_ip_reconcile.eml",
                case_id="CASE-DOC-IP-RECONCILE",
            )

        view = build_dashboard_view_data(pipe_res)
        self.assertEqual(len(view["url_rows"]), 1)
        self.assertEqual(view["url_rows"][0]["Host Scope"], "documentation")
        self.assertEqual(view["url_rows"][0]["Risk Score"], 35)
        self.assertIn("IP_HOST_DOCUMENTATION", view["url_rows"][0]["Triggered Heuristic Indicators"])
        self.assertNotIn("IP_HOST_LOCAL_PRIVATE", view["url_rows"][0]["Triggered Heuristic Indicators"])

        url_recon = view["url_reconciliation"]
        url_pillar_row = next(r for r in view["pillar_rows"] if "URL Threat" in r["Pillar Vector"])
        self.assertEqual(url_recon["module3_raw_points_sum"], 35)
        self.assertEqual(url_recon["capped_pillar_score"], 20)
        self.assertEqual(url_recon["ledger_contribution_sum"], 20)
        self.assertEqual(url_pillar_row["Capped Score"], 20)

        out_pdf = os.path.join(self.temp_dir.name, "doc_ip_reconcile.pdf")
        gen_res = generate_forensic_pdf(
            email_data=pipe_res["parsed_email"],
            auth_data=pipe_res["auth_result"],
            url_data=pipe_res["url_result"],
            routing_data=pipe_res["routing_result"],
            ai_data=pipe_res["ai_result"],
            risk_data=pipe_res["risk_report"],
            output_path=out_pdf,
            case_id="CASE-DOC-IP-RECONCILE",
            include_body_excerpt=True,
        )
        self.assertEqual(gen_res["status"], "success")
        with open(out_pdf, "rb") as fh:
            self.assertEqual(fh.read(5), b"%PDF-")

    def test_app_uses_current_streamlit_width_api_without_deprecation(self):
        """app.py replaces deprecated use_container_width with width='stretch' across Streamlit widgets."""
        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()
        self.assertNotIn("use_container_width", app_src)
        self.assertIn('width="stretch"', app_src)

    def test_unique_per_artifact_case_id_stability_and_manual_preservation(self):
        """Per-artifact Case IDs are unique across emails, stable on reruns, and preserve manual locks."""
        session: dict = {}
        initialize_case_id_state(session)
        self.assertEqual(session["case_id"], "")
        self.assertNotEqual(session["case_id"], "SIH-2026-CASE-001")

        eml_a = b"From: alice@example.com\r\nSubject: Meeting\r\n\r\nHello team."
        eml_b = b"From: ceo@corp.example\r\nReply-To: evil@ext.example\r\nSubject: Urgent\r\n\r\nGift cards."
        fixed_ts = datetime(2026, 12, 6, 13, 15, 0, tzinfo=timezone.utc)

        # 1. New artifact generates CASE-YYYYMMDD-HHMMSS-<SHA8>
        id_a = sync_case_id_for_artifact(session, eml_a, timestamp=fixed_ts)
        self.assertRegex(id_a, r"^CASE-20261206-131500-[0-9A-F]{8}$")
        self.assertEqual(build_pdf_report_filename(id_a), f"{id_a}_forensic_report.pdf")

        # 2. Repeated Streamlit reruns keep the exact same Case ID
        later_ts = datetime(2026, 12, 6, 13, 19, 45, tzinfo=timezone.utc)
        for _ in range(3):
            self.assertEqual(sync_case_id_for_artifact(session, eml_a, timestamp=later_ts), id_a)

        # 3. Distinct .eml artifact produces a distinct Case ID (even within same timestamp second)
        id_b = sync_case_id_for_artifact(session, eml_b, timestamp=fixed_ts)
        self.assertRegex(id_b, r"^CASE-20261206-131500-[0-9A-F]{8}$")
        self.assertNotEqual(id_a, id_b)

        # 4. Repeated upload of previous identical bytes (after clear or re-selection) stays deterministic
        sync_case_id_for_artifact(session, None)
        self.assertEqual(session["case_id"], "")
        self.assertEqual(sync_case_id_for_artifact(session, eml_a, timestamp=later_ts), id_a)

        # 5. Analyst-assigned manual Case ID is locked and NOT overwritten by new artifacts or reruns
        manual_id = apply_manual_case_id_input(session, "INC-2026-EXEC-042", artifact_bytes=eml_a)
        self.assertEqual(manual_id, "INC-2026-EXEC-042")
        self.assertEqual(sync_case_id_for_artifact(session, eml_a, timestamp=later_ts), "INC-2026-EXEC-042")
        self.assertEqual(sync_case_id_for_artifact(session, eml_b, timestamp=later_ts), "INC-2026-EXEC-042")
        self.assertEqual(build_pdf_report_filename(session["case_id"]), "INC-2026-EXEC-042_forensic_report.pdf")

        # 6. Unlocking / resetting restores automatic per-artifact Case ID
        restored_b = reset_case_id_to_auto(session, eml_b, timestamp=later_ts)
        self.assertEqual(restored_b, id_b)
        self.assertFalse(session["case_id_locked"])

        # 7. app.py does not hardcode SIH-2026-CASE-001 and uses the dynamic helpers
        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()
        self.assertNotIn("SIH-2026-CASE-001", app_src)
        self.assertIn("sync_case_id_for_artifact(", app_src)
        self.assertIn("build_pdf_report_filename(", app_src)
        self.assertNotIn("SIH-2026-CASE-001", build_soc_header_html(None))


def _load_app_bec_helpers():
    """Compile and return the delimited BEC dashboard helper functions directly from app.py."""
    import html as _html
    from typing import Any as _Any

    with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
        src = fh.read()
    start_marker = "# --- BEC DASHBOARD HELPERS START ---"
    end_marker = "# --- BEC DASHBOARD HELPERS END ---"
    start_idx = src.index(start_marker)
    end_idx = src.index(end_marker) + len(end_marker)
    block = src[start_idx:end_idx]
    ns = {"Any": _Any, "html": _html, "re": re}
    exec(compile(block, APP_PY_PATH, "exec"), ns)
    return ns


class TestDashboardBecIntegration(unittest.TestCase):
    """Phase 4B-3 regression suite for Dashboard UI BEC presentation, escaping, and PII safety."""

    @classmethod
    def setUpClass(cls):
        cls.helpers = _load_app_bec_helpers()
        cls.extract_bec_view_data = staticmethod(cls.helpers["extract_bec_view_data"])
        cls.build_bec_status_banner_html = staticmethod(cls.helpers["build_bec_status_banner_html"])
        cls.disclosure = cls.helpers["BEC_INDEPENDENT_DISCLOSURE"]

    def test_high_bec_with_low_composite_displays_escalation_and_independent_disclosure(self):
        """HIGH BEC risk alongside low 25/100 composite score remains clearly highlighted & non-additive."""
        sample_bec = {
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
                    "explanation": "Gift card purchase pretext detected.",
                    "matched_evidence": ["Please buy 5 Apple gift cards urgently."],
                }
            ],
            "corroborated_evidence": [
                {
                    "rule_id": "BEC_GIFT_CARD_PURCHASE_SCAM",
                    "category": "financial_scam",
                    "severity": "HIGH",
                    "supporting_rule_ids": ["BEC_VERIFICATION_BYPASS_PLEA"],
                    "summary": "Actionable gift-card lure paired with do-not-call verification bypass.",
                }
            ],
            "identity_observations": {
                "from_display_name": "CEO Alex Mercer",
                "from_domain": "gmail.com",
                "reply_to_domain": "fastcards.example",
                "reply_to_differs_from_sender": True,
                "from_claims_executive_title": True,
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
                "BEC findings are heuristic behavioural assessments independent of cryptographic auth."
            ],
        }

        view = self.extract_bec_view_data(sample_bec)
        self.assertTrue(view["is_available"])
        self.assertEqual(view["bec_risk_level"], "high")
        self.assertTrue(view["escalation_recommended"])
        self.assertEqual(view["disclosure_note"], self.disclosure)
        self.assertEqual(len(view["rule_rows"]), 1)
        self.assertEqual(len(view["corroborated_rows"]), 1)
        self.assertTrue(any(r["Identity Signal"] == "Sender Domain" and r["Observed Value"] == "gmail.com" for r in view["identity_rows"]))
        self.assertTrue(any(r["Contextual Modifier"] == "Verification Bypass Plea" and r["State"] == "Yes" for r in view["modifier_rows"]))

        banner_html = self.build_bec_status_banner_html(view)
        self.assertIn("bec-banner-high", banner_html)
        self.assertIn("HIGH", banner_html)
        self.assertIn("ESCALATION: RECOMMENDED", banner_html)
        self.assertIn("BEC_GIFT_CARD_PURCHASE_SCAM", banner_html)
        self.assertIn("does not contribute points to the five-pillar composite risk score", banner_html)

    def test_none_bec_status_renders_no_escalation(self):
        """NONE BEC status displays benign state and explicitly does not trigger escalation."""
        none_bec = {
            "analysis_status": "completed",
            "bec_risk_level": "none",
            "escalation_recommended": False,
            "detected_patterns": [],
            "triggered_rules": [],
            "corroborated_evidence": [],
            "identity_observations": {"from_domain": "acme.example", "from_is_freemail": False},
            "contextual_modifiers": {"verification_bypass_present": False},
            "limitations": ["No corroborated BEC indicators observed."],
        }
        view = self.extract_bec_view_data(none_bec)
        self.assertTrue(view["is_available"])
        self.assertEqual(view["bec_risk_level"], "none")
        self.assertFalse(view["escalation_recommended"])
        banner_html = self.build_bec_status_banner_html(view)
        self.assertIn("bec-banner-none", banner_html)
        self.assertIn("ESCALATION: NOT REQUIRED", banner_html)
        self.assertNotIn("UNAVAILABLE", banner_html)

    def test_unavailable_and_missing_bec_never_show_none_or_safe(self):
        """Unavailable or missing BEC payloads render honest unavailable state and never NONE/SAFE."""
        for payload in (
            None,
            {},
            {
                "analysis_status": "unavailable",
                "bec_risk_level": "unavailable",
                "escalation_recommended": False,
                "error": "BEC analyzer timed out.",
                "limitations": ["BEC check did not complete."],
            },
        ):
            view = self.extract_bec_view_data(payload)
            self.assertFalse(view["is_available"])
            self.assertEqual(view["bec_risk_level"], "unavailable")
            banner_html = self.build_bec_status_banner_html(view)
            self.assertIn("bec-banner-unavailable", banner_html)
            self.assertIn("UNAVAILABLE (DOES NOT INDICATE SAFETY)", banner_html)
            self.assertIn("MANUAL CHECK ADVISED", banner_html)
            self.assertNotIn("BEHAVIORAL RISK: NONE", banner_html)
            self.assertNotIn("SAFE", banner_html.upper().replace("SAFETY", ""))

    def test_xss_escaping_and_email_pii_masking_in_bec_view_and_banner(self):
        """Untrusted display names, patterns, snippets, and errors are HTML-escaped and emails masked."""
        hostile_bec = {
            "analysis_status": "completed",
            "bec_risk_level": "medium",
            "escalation_recommended": True,
            "detected_patterns": ['<script>alert("xss")</script>', "BEC_PAYMENT_DIVERSION_REQUEST"],
            "triggered_rules": [
                {
                    "rule_id": "<img src=x onerror=alert(1)>",
                    "severity": "MEDIUM",
                    "category": "payment",
                    "source": "body",
                    "corroboration": {"corroborated": False, "supporting_rule_ids": []},
                    "explanation": "Wire transfer requested by finance.lead@victim.example.",
                    "matched_evidence": ["Send funds to attacker@evil.example <script>steal()</script>"],
                }
            ],
            "corroborated_evidence": [],
            "identity_observations": {
                "from_display_name": '<b>CFO</b> <script>bad()</script> ceo@victim.example',
                "from_domain": "victim.example",
            },
            "contextual_modifiers": {},
            "limitations": ["Contact analyst@soc.example for verification."],
        }
        view = self.extract_bec_view_data(hostile_bec)
        banner_html = self.build_bec_status_banner_html(view)

        self.assertNotIn("<script>", banner_html)
        self.assertIn("&lt;script&gt;", banner_html)

        joined_rows = " ".join(str(v) for row in view["rule_rows"] for v in row.values())
        joined_id = " ".join(str(v) for row in view["identity_rows"] for v in row.values())
        joined_lims = " ".join(view["limitations"])

        self.assertNotIn("finance.lead@victim.example", joined_rows)
        self.assertNotIn("attacker@evil.example", joined_rows)
        self.assertNotIn("ceo@victim.example", joined_id)
        self.assertNotIn("analyst@soc.example", joined_lims)
        self.assertIn("[redacted]@victim.example", joined_rows)
        self.assertIn("[redacted]@evil.example", joined_rows)

    def test_app_py_wires_bec_tab_scoreboard_callout_trusted_domains_and_pdf_arg(self):
        """Verify app.py integrates BEC tab, scoreboard callout, trusted domains input, and PDF export."""
        with open(APP_PY_PATH, "r", encoding="utf-8") as fh:
            app_src = fh.read()

        self.assertIn("Business Email Compromise (BEC)", app_src)
        self.assertIn("BEC Trusted Organization Domains", app_src)
        self.assertIn("extract_bec_view_data(", app_src)
        self.assertIn("build_bec_status_banner_html(", app_src)
        self.assertIn('bec_data=pipeline_res.get("bec_analysis")', app_src)
        self.assertIn("does not contribute points to the five-pillar composite risk score", app_src)

    def test_live_pipeline_high_bec_low_composite_feeds_bec_dashboard_helpers(self):
        """End-to-end pipeline + BEC dashboard helper verification on a gift-card BEC .eml."""
        bec_eml = (
            b"From: \"Alice Vance, CEO\" <alice.vance@gmail.com>\r\n"
            b"Reply-To: giftcards.desk@fast-voucher.example\r\n"
            b"To: finance@acme.example\r\n"
            b"Subject: Urgent request - stay discreet\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Hi, I am in a confidential board meeting. Please keep this strictly between us and\r\n"
            b"do not call me. Purchase 6 Apple gift cards of $500 each immediately and email the codes.\r\n"
        )
        with patch("dashboard_pipeline.analyze_email_text") as mock_ai:
            mock_ai.return_value = {
                "analysis_status": "completed",
                "classification": {"semantic_verdict": "legitimate", "confidence": 0.90},
                "model_metadata": {"model_status": "loaded", "model_id": "mock-distilbert"},
                "text_extracted": {"text_truncated": False},
            }
            pipeline_res = run_forensic_pipeline(
                bec_eml,
                trusted_org_domains=["acme.example"],
            )

        composite_score = pipeline_res["risk_report"]["risk_score"]
        bec_raw = pipeline_res["bec_analysis"]
        self.assertLessEqual(composite_score, 35)
        self.assertEqual(bec_raw["bec_risk_level"], "high")
        self.assertTrue(bec_raw["escalation_recommended"])

        dash = build_dashboard_view_data(pipeline_res)
        self.assertTrue(dash["score_equation"].endswith(f"= {composite_score}"))

        bec_view = self.extract_bec_view_data(bec_raw)
        banner_html = self.build_bec_status_banner_html(bec_view)
        self.assertEqual(bec_view["bec_risk_level"], "high")
        self.assertTrue(bec_view["escalation_recommended"])
        self.assertIn("BEC BEHAVIORAL RISK: HIGH", banner_html)
        self.assertIn("ESCALATION: RECOMMENDED", banner_html)
        self.assertIn("gift_card_scam", banner_html)
        self.assertTrue(any(r["Rule ID"] == "BEC_GIFT_CARD_PURCHASE_SCAM" for r in bec_view["rule_rows"]))


if __name__ == "__main__":
    unittest.main()
