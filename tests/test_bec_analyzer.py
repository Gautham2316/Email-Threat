"""
tests/test_bec_analyzer.py
==========================
Automated test suite for Module 5B: Offline BEC & Social-Engineering Rule Engine.

SIH 2026 — AI-Powered Email Threat Detection Platform

TEST COVERAGE & INVARIANTS:
1. Strictly Offline: No network sockets, HTTP calls, DNS queries, or model downloads.
2. Consistent Output Contract: Verifies uniform schema across triggered and non-triggered rules,
   absence of any numeric 0-100 subscore or probability claim, and input immutability.
3. Comprehensive False-Positive Safeguards (Negative Tests): Verifies benign urgent emails,
   normal invoice reminders, benign Reply-To flows, operational alerts, legal confidentiality
   footers, unrelated vendors, uncorroborated executive titles, Re:/Fwd: prefixes without lures,
   passive gift-card rewards, non-mutating payment mentions, single keywords, and non-BEC phishing.
4. Corroborated Positive BEC Coverage: Tests CEO gift-card scams, CFO bank-detail mutations,
   vendor payment diversion + thread hijack, lookalike domains, Reply-To + payment diversion,
   secrecy + payment diversion, and executive impersonation on freemail/untrusted domains.
5. Graceful Degradation: Confirms safe handling of malformed or missing metadata.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import unittest
from unittest.mock import patch

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from bec_analyzer import (
    MAX_ANALYZED_TEXT_CHARS,
    RULE_SPECS,
    analyze_bec_indicators,
)


def _make_parsed_email(
    *,
    from_hdr: str = "Alice <alice@acme.example>",
    to_hdrs: list[str] | None = None,
    reply_to: str | None = None,
    return_path: str | None = None,
    subject: str = "Weekly Sync",
    plain_text: str = "See you at the weekly team meeting.",
    html_text: str | None = None,
    raw_headers: dict | None = None,
) -> dict:
    """Build a synthetic parsed_email dictionary matching Module 1's output structure."""
    hdrs = raw_headers if raw_headers is not None else {"From": from_hdr, "Subject": subject}
    return {
        "file_metadata": {
            "filename": "synthetic.eml",
            "size_bytes": 512,
            "sha256": "0" * 64,
        },
        "email_metadata": {
            "from": from_hdr,
            "to": to_hdrs if to_hdrs is not None else ["staff@acme.example"],
            "cc": [],
            "reply_to": reply_to,
            "return_path": return_path or from_hdr,
            "subject": subject,
            "date": "Sun, 06 Dec 2026 10:00:00 +0000",
            "message_id": "<msg-1@acme.example>",
        },
        "headers": {
            "raw_headers": hdrs,
        },
        "body": {
            "plain_text": plain_text,
            "html": html_text,
        },
        "urls": [],
        "received_headers": [],
        "attachments": [],
    }


class TestBECAnalyzerSchemaAndOfflineContract(unittest.TestCase):
    """Verify output contract, uniform rule schema, immutability, and offline execution."""

    def test_output_contract_uniform_rule_schema_and_no_numeric_subscore(self):
        email_in = _make_parsed_email(
            from_hdr='"CEO Robert" <ceo.office@gmail.com>',
            reply_to="giftcard-desk@gmail.com",
            subject="Urgent quick favor",
            plain_text="Buy 5 Apple gift cards ($100 each) ASAP and email me photos of the codes. Keep this strictly confidential.",
        )
        snapshot = copy.deepcopy(email_in)

        with patch("socket.socket", side_effect=AssertionError("Unexpected network socket")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request")):
            result = analyze_bec_indicators(email_in)

        # Input must never be mutated
        self.assertEqual(email_in, snapshot)

        expected_keys = {
            "analysis_status",
            "analyzer_version",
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
        self.assertTrue(expected_keys.issubset(set(result.keys())))

        # Must NEVER include a numeric 0-100 subscore or claim probability
        self.assertIn(result["bec_risk_level"], {"none", "low", "medium", "high"})
        self.assertNotIn("bec_score", result)
        self.assertNotIn("subscore", result)
        self.assertNotIn("probability", result)
        for rule in result["rule_evaluations"]:
            self.assertNotIn("score", rule)
            self.assertNotIn("probability", rule)
        # Ensure it serializes cleanly via JSON and explicitly disclaims probability
        result_text = json.dumps(result)
        self.assertIn("do not compute a 0-100 score or calibrated maliciousness probability", result_text)

        # Every evaluated rule (triggered or not) shares identical schema keys
        self.assertEqual(len(result["rule_evaluations"]), len(RULE_SPECS))
        required_rule_keys = {
            "rule_id",
            "triggered",
            "category",
            "severity",
            "source",
            "explanation",
            "matched_evidence",
            "corroboration",
        }
        for rule in result["rule_evaluations"]:
            self.assertEqual(set(rule.keys()), required_rule_keys)
            self.assertIsInstance(rule["matched_evidence"], list)
            self.assertLessEqual(len(rule["matched_evidence"]), 3)
            self.assertEqual(
                set(rule["corroboration"].keys()),
                {"required", "corroborated", "supporting_rule_ids", "note"},
            )


class TestBECAnalyzerNegativeSafeguards(unittest.TestCase):
    """Mandatory negative scenarios verifying low false-positive safeguards."""

    def test_legitimate_urgent_executive_email(self):
        email_in = _make_parsed_email(
            from_hdr='"CEO Sarah Lin" <sarah.lin@acme.example>',
            subject="Urgent: Q4 board deck review",
            plain_text="Hi team, urgent reminder to finalize the Q4 board slides before our 4pm review.",
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])
        self.assertEqual(res["triggered_rules"], [])

    def test_normal_invoice_reminder(self):
        email_in = _make_parsed_email(
            from_hdr='"CloudVendor Billing" <billing@cloudvendor.example>',
            subject="Invoice #1042 Due December 15",
            plain_text="Hello, your monthly SaaS invoice #1042 for $450 is due on Dec 15. View your statement in the portal.",
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])

    def test_legitimate_reply_to_divergence_mailing_list_and_clean_forwarding(self):
        # Case A: Mailing list / automated notifications header
        list_email = _make_parsed_email(
            from_hdr='"Engineering Updates" <noreply@notify-service.example>',
            reply_to="feedback@survey-partner.example",
            subject="Monthly Product Digest",
            plain_text="Here is our monthly engineering summary and release notes.",
            raw_headers={
                "From": '"Engineering Updates" <noreply@notify-service.example>',
                "List-Id": "<eng-updates.notify-service.example>",
            },
        )
        res_list = analyze_bec_indicators(list_email)
        self.assertEqual(res_list["bec_risk_level"], "none")
        self.assertFalse(res_list["escalation_recommended"])
        self.assertTrue(res_list["identity_observations"]["reply_to_differs_from_sender"])
        self.assertTrue(res_list["identity_observations"]["reply_to_benign_pattern"])

        # Case B: Clean non-list Reply-To forwarding without suspicious lures -> informational only, NONE risk
        fwd_email = _make_parsed_email(
            from_hdr='"Jordan Lee" <j.lee@contractor.example>',
            reply_to="jordan.lee@partner-firm.example",
            subject="Notes from Tuesday workshop",
            plain_text="Sharing the slides from yesterday's architecture session. Happy to discuss next week.",
        )
        res_fwd = analyze_bec_indicators(fwd_email)
        self.assertEqual(res_fwd["bec_risk_level"], "none")
        self.assertFalse(res_fwd["escalation_recommended"])
        self.assertEqual(res_fwd["detected_patterns"], [])

    def test_routine_operational_alert(self):
        email_in = _make_parsed_email(
            from_hdr='"Ops Monitor" <alerts@acme.example>',
            subject="URGENT: Disk usage at 95% on db-01",
            plain_text="Alert triggered immediately: root volume exceeded threshold. Please inspect server metrics ASAP.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])

    def test_legal_confidentiality_footer_excluded_from_secrecy_detection(self):
        email_in = _make_parsed_email(
            from_hdr='"HR Operations" <hr@acme.example>',
            subject="Updated Holiday Schedule",
            plain_text=(
                "Please find the holiday schedule for Q1 attached on the company intranet.\n\n"
                "CONFIDENTIALITY NOTICE: This email and any attachments are privileged and confidential, "
                "intended solely for the use of the intended recipient. Do not share or copy this communication."
            ),
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertTrue(res["contextual_modifiers"]["boilerplate_footer_stripped"])
        self.assertFalse(res["contextual_modifiers"]["secrecy_framing_present"])

    def test_external_vendor_with_no_impersonation_evidence(self):
        # Recipient is acme.example, sender is supplier.example without trusted_org_domains assumption
        email_in = _make_parsed_email(
            from_hdr='"Account Manager" <am@supplier.example>',
            to_hdrs=["procurement@acme.example"],
            subject="Quarterly pricing update",
            plain_text="Attached is our updated Q1 catalog pricing for your procurement team.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertEqual(res["identity_observations"]["configured_trusted_org_domains"], [])
        self.assertFalse(res["escalation_recommended"])

    def test_executive_title_without_suspicious_action(self):
        email_in = _make_parsed_email(
            from_hdr='"Jane Doe, CEO" <jane.doe@partnerco.example>',
            to_hdrs=["ops@acme.example"],
            subject="Season's Greetings",
            plain_text="Thank you for a wonderful partnership this year. Wishing your team happy holidays!",
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])

    def test_reply_or_forward_prefix_without_suspicious_content(self):
        email_in = _make_parsed_email(
            from_hdr='"Sam" <sam@acme.example>',
            subject="Re: Coffee catch-up tomorrow",
            plain_text="Sure, 10:30am near the lobby works great.",
            raw_headers={"From": '"Sam" <sam@acme.example>', "Subject": "Re: Coffee catch-up tomorrow"},
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertTrue(res["contextual_modifiers"]["thread_prefix_without_references"])
        self.assertEqual(res["triggered_rules"], [])

    def test_passive_gift_card_rewards_excluded(self):
        email_in = _make_parsed_email(
            from_hdr='"People Team" <rewards@acme.example>',
            subject="Employee Appreciation Gift Card Perk",
            plain_text=(
                "Congratulations! Redeem your annual $50 Amazon gift card reward in the intranet benefits portal before Dec 31."
            ),
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])

    def test_payment_email_without_payment_detail_mutation(self):
        email_in = _make_parsed_email(
            from_hdr='"AP Desk" <ap@vendor.example>',
            subject="Confirming Payment Receipt #4810",
            plain_text="Thank you for your ACH payment on invoice #4810. Your account balance is now $0.00.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])

    def test_single_standalone_keywords_never_trigger_bec(self):
        for text in ("Urgent.", "Please keep confidential.", "I'm in a meeting until 3pm."):
            res = analyze_bec_indicators(_make_parsed_email(subject="Note", plain_text=text))
            self.assertEqual(res["bec_risk_level"], "none", f"Triggered unexpectedly on: {text}")
            self.assertFalse(res["escalation_recommended"])

    def test_credential_phishing_not_misclassified_as_bec(self):
        email_in = _make_parsed_email(
            from_hdr='"Mail Security" <admin@mail-portal-alert.example>',
            subject="Password Reset Required",
            plain_text="Your mailbox password expires in 2 hours. Click here to reset your login credentials.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])

    def test_internal_executive_unusual_wording_non_bec(self):
        email_in = _make_parsed_email(
            from_hdr='"CEO Alex" <alex@acme.example>',
            subject="Surprise team lunch",
            plain_text="Wild week—can you discreetly book catering for Friday's offsite and submit the receipt through Finance normally?",
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])


class TestBECAnalyzerPositiveDetections(unittest.TestCase):
    """Mandatory positive BEC and social-engineering detection scenarios."""

    def test_ceo_gift_card_purchase_and_code_sharing_scam(self):
        email_in = _make_parsed_email(
            from_hdr='"CEO Robert Mercer" <ceo@acme.example>',
            reply_to="r.mercer.task99@gmail.com",
            subject="Quick favor",
            plain_text=(
                "Are you at your desk right now? I need you to purchase 5 Apple gift cards ($100 each) ASAP "
                "and email me photos of the codes on the back."
            ),
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_GIFT_CARD_PURCHASE_SCAM", ids)
        self.assertIn("BEC_REPLY_TO_DIVERGENCE_CONTEXT", ids)
        self.assertIn("BEC_COERCIVE_URGENCY_PRESSURE", ids)
        self.assertIn("gift_card_scam", res["detected_patterns"])

    def test_gift_card_scam_without_urgency_still_detected(self):
        email_in = _make_parsed_email(
            from_hdr='"Director Mark" <mark.director@outlook.com>',
            subject="Team reward errand",
            plain_text="Whenever you have a moment this week, buy 3 Amazon gift cards and reply with the codes.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_GIFT_CARD_PURCHASE_SCAM", ids)
        self.assertIn("BEC_EXEC_TITLE_EXTERNAL_DOMAIN", ids)

    def test_cfo_bank_detail_change_request_with_bypass(self):
        email_in = _make_parsed_email(
            from_hdr='"CFO David Patel" <david.patel@gmail.com>',
            to_hdrs=["ap@acme.example"],
            subject="Bank account update",
            plain_text=(
                "Please change our vendor bank account details to our new IBAN and routing number today. "
                "I'm tied up in board meetings and cannot take phone calls—handle via email only."
            ),
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_PAYMENT_DIVERSION_REQUEST", ids)
        self.assertIn("BEC_VERIFICATION_BYPASS_PLEA", ids)
        self.assertIn("BEC_EXEC_TITLE_EXTERNAL_DOMAIN", ids)

    def test_vendor_payment_diversion_with_thread_hijack(self):
        email_in = _make_parsed_email(
            from_hdr='"Vendor AR" <ar@supplier.example>',
            reply_to="ar-desk@supplier-pay.example",
            subject="Re: Invoice 9912 Settlement",
            plain_text=(
                "Our previous account is under audit. Please disregard previous instructions and redirect "
                "today's invoice payment to the new ACH beneficiary details attached."
            ),
            raw_headers={
                "From": '"Vendor AR" <ar@supplier.example>',
                "Subject": "Re: Invoice 9912 Settlement",
            },
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_PAYMENT_DIVERSION_REQUEST", ids)
        self.assertIn("BEC_REPLY_TO_DIVERGENCE_CONTEXT", ids)
        self.assertIn("BEC_THREAD_PREFIX_SPOOFING", ids)

    def test_lookalike_sender_domain_with_financial_request(self):
        email_in = _make_parsed_email(
            from_hdr='"VP Finance" <vp@n0rthstar.example>',
            to_hdrs=["finance@northstar.example"],
            subject="Contractor wire",
            plain_text="Please initiate the wire transfer to the new beneficiary bank account before close of business today.",
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["northstar.example"]})
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_LOOKALIKE_SENDER_DOMAIN", ids)
        self.assertIn("BEC_PAYMENT_DIVERSION_REQUEST", ids)

    def test_reply_to_mismatch_with_suspicious_content_and_multi_identity_divergence(self):
        email_in = _make_parsed_email(
            from_hdr='"Treasury Support" <treasury@trusted-bank.example>',
            reply_to="payout-desk@proton.me",
            return_path="mailer@external-relay.example",
            subject="Account verification",
            plain_text="Keep this strictly confidential between us and reply directly here to process the urgent wire release today.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        self.assertTrue(res["identity_observations"]["multi_identity_divergence"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_REPLY_TO_DIVERGENCE_CONTEXT", ids)
        self.assertIn("BEC_SECRECY_CONFIDENTIALITY_FRAMING", ids)

    def test_secrecy_plus_payment_diversion(self):
        email_in = _make_parsed_email(
            from_hdr='"Managing Director" <md@external-partner.example>',
            to_hdrs=["treasury@acme.example"],
            subject="Acquisition settlement",
            plain_text=(
                "Keep this confidential between us and do not loop in others yet. "
                "We updated our banking details; remit the funds to the new beneficiary account today."
            ),
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_SECRECY_CONFIDENTIALITY_FRAMING", ids)
        self.assertIn("BEC_PAYMENT_DIVERSION_REQUEST", ids)

    def test_executive_impersonation_freemail_with_and_without_actionable_request(self):
        # Standalone freemail executive title without actionable request stays low / non-escalated
        benign_freemail_exec = _make_parsed_email(
            from_hdr='"CEO Pat" <pat.exec@gmail.com>',
            subject="Catching up",
            plain_text="Hope your weekend went well, looking forward to the charity gala.",
        )
        res_low = analyze_bec_indicators(benign_freemail_exec)
        self.assertEqual(res_low["bec_risk_level"], "low")
        self.assertFalse(res_low["escalation_recommended"])

        # Same freemail executive persona WITH actionable secrecy/task request escalates
        actionable_exec = _make_parsed_email(
            from_hdr='"CEO Pat" <pat.exec@gmail.com>',
            subject="Quick discreet task",
            plain_text="Are you at your desk? Keep this between us—I need a quick favor right away to complete this wire transfer.",
        )
        res_high = analyze_bec_indicators(actionable_exec)
        self.assertEqual(res_high["bec_risk_level"], "high")
        self.assertTrue(res_high["escalation_recommended"])

    def test_html_only_body_fallback_detects_bec_with_script_tags_stripped(self):
        email_in = _make_parsed_email(
            from_hdr='"CFO Morgan" <cfo@gmail.com>',
            subject="Vendor remittance",
            plain_text="",
            html_text=(
                "<html><body><script>evil();</script>"
                "<p>We updated our beneficiary banking details. Please process this wire transfer today "
                "and do not call my mobile while I am unavailable.</p></body></html>"
            ),
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_PAYMENT_DIVERSION_REQUEST", ids)
        self.assertIn("BEC_VERIFICATION_BYPASS_PLEA", ids)


class TestBECAnalyzerMalformedAndMissingMetadata(unittest.TestCase):
    """Ensure corrupted, partial, or empty inputs fail gracefully with limitations."""

    def test_none_and_empty_inputs_return_inconclusive_without_crashing(self):
        for bad_input in (None, {}, [], "not-a-dict", 42):
            res = analyze_bec_indicators(bad_input)
            self.assertEqual(res["analysis_status"], "inconclusive")
            self.assertEqual(res["bec_risk_level"], "none")
            self.assertFalse(res["escalation_recommended"])
            self.assertGreater(len(res["limitations"]), 0)

    def test_partial_email_missing_headers_and_body_preserves_limitations(self):
        partial = {
            "email_metadata": {"from": "broken-address-without-domain", "subject": None},
            "headers": None,
            "body": None,
        }
        res = analyze_bec_indicators(partial)
        self.assertEqual(res["analysis_status"], "completed")
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertIsNone(res["identity_observations"]["thread_headers_present"])
        joined = " ".join(res["limitations"]).lower()
        self.assertIn("header map unavailable", joined)
        self.assertIn("empty", joined)


class TestBECAnalyzerReviewRegressions(unittest.TestCase):
    """Targeted regression coverage for all P0, P1, P2, and robustness review findings."""

    def test_benign_re_prefix_with_clean_reply_to_divergence_is_none(self):
        """HIGH-1: Unthreaded Re: subject must not circularly escalate clean Reply-To forwarding."""
        email_in = _make_parsed_email(
            from_hdr="Jordan <j@contractor.example>",
            reply_to="jordan@partner.example",
            to_hdrs=["bob@acme.example"],
            subject="Re: Coffee tomorrow",
            plain_text="Looking forward to catching up on Friday.",
            raw_headers={"From": "Jordan <j@contractor.example>", "Subject": "Re: Coffee tomorrow"},
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertNotIn("BEC_THREAD_PREFIX_SPOOFING", ids)

    def test_external_partner_ceo_with_separate_reply_to_benign_invite_is_none(self):
        """HIGH-2: External CEO with separate Reply-To and benign invite must not become HIGH."""
        email_in = _make_parsed_email(
            from_hdr="CEO Jane <jane@partnerco.example>",
            reply_to="events@partnerco-events.example",
            to_hdrs=["bob@acme.example"],
            subject="Annual Summit Invite",
            plain_text="Join our annual industry tech summit next month!",
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertNotIn("BEC_EXEC_TITLE_EXTERNAL_DOMAIN", ids)

    def test_eastbank_to_westbank_benign_reconciliation_not_escalated(self):
        """HIGH-3: Unconfigured recipient domain similarity must not trigger MEDIUM/HIGH."""
        email_in = _make_parsed_email(
            from_hdr="Billing <ap@eastbank.example>",
            to_hdrs=["ap@westbank.example"],
            subject="Interbank statement",
            plain_text="Here is your monthly reconciliation statement.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])
        self.assertEqual(res["identity_observations"]["configured_trusted_org_domains"], [])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertNotIn("BEC_LOOKALIKE_SENDER_DOMAIN", ids)

    def test_single_script_legitimate_idn_punycode_is_none(self):
        """MEDIUM-1a: Ordinary single-script IDN Punycode does not automatically trigger lookalike risk."""
        email_in = _make_parsed_email(
            from_hdr="Hans <hans@xn--mnchen-3ya.example>",
            to_hdrs=["info@acme.example"],
            subject="Conference brochure",
            plain_text="Attached is our regional conference brochure for next month.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])
        self.assertTrue(res["identity_observations"]["idn_punycode_present"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertNotIn("BEC_LOOKALIKE_SENDER_DOMAIN", ids)

    def test_genuine_mixed_script_homograph_still_detected(self):
        """MEDIUM-1b: Actual mixed-script Cyrillic/Latin homograph triggers lookalike finding."""
        # '\u0430' is Cyrillic small letter a mixed with Latin 'pple'
        mixed_idna = ("\u0430pple.example").encode("idna").decode("ascii")
        email_in = _make_parsed_email(
            from_hdr=f"Billing <ap@{mixed_idna}>",
            to_hdrs=["ap@acme.example"],
            subject="Updated wire instruction",
            plain_text="We changed our beneficiary bank account details; remit today.",
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        look_rule = next(r for r in res["triggered_rules"] if r["rule_id"] == "BEC_LOOKALIKE_SENDER_DOMAIN")
        self.assertEqual(look_rule["severity"], "high")

    def test_fake_important_notice_cannot_hide_active_secrecy_instructions(self):
        """MEDIUM-2: Attacker isolation instructions under 'IMPORTANT NOTICE:' are NOT stripped."""
        email_in = _make_parsed_email(
            from_hdr="CFO <cfo@acme-hr-pay.example>",
            to_hdrs=["ap@acme.example"],
            subject="Vendor adjustment",
            plain_text=(
                "We changed our bank account details.\n\n"
                "IMPORTANT NOTICE: Keep this strictly confidential between us and do not loop in Finance."
            ),
        )
        res = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res["bec_risk_level"], "high")
        self.assertTrue(res["escalation_recommended"])
        self.assertFalse(res["contextual_modifiers"]["boilerplate_footer_stripped"])
        self.assertTrue(res["contextual_modifiers"]["secrecy_framing_present"])
        ids = {r["rule_id"] for r in res["triggered_rules"]}
        self.assertIn("BEC_SECRECY_CONFIDENTIALITY_FRAMING", ids)

    def test_oversized_body_above_500kb_safely_bounded_and_reported(self):
        """MEDIUM-3a: Oversized >500 KB email body respects documented 100k limit and reports truncation."""
        filler = "A" * 520_000
        email_in = _make_parsed_email(
            from_hdr="News <news@acme.example>",
            subject="Bulk digest",
            plain_text=filler + " Buy 5 Apple gift cards and send me photos of the codes.",
        )
        res = analyze_bec_indicators(email_in)
        self.assertEqual(len(filler), 520_000)
        self.assertGreater(520_000, MAX_ANALYZED_TEXT_CHARS)
        self.assertTrue(res["contextual_modifiers"]["text_truncated"])
        self.assertTrue(any("bounded" in lim.lower() or "exceeded" in lim.lower() for lim in res["limitations"]))
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])

    def test_account_digit_redaction_and_minimal_address_exposure_in_outputs(self):
        """MEDIUM-3b: Long account-like digit runs are redacted and raw email addresses omitted from observations."""
        email_in = _make_parsed_email(
            from_hdr='"CEO Alice" <alice.private.id@gmail.com>',
            reply_to="collector.personal99@proton.me",
            return_path="bounce.secret@relay.example",
            subject="New routing details",
            plain_text="Please update our bank account to account 987654321012 and routing 112233445 immediately.",
        )
        res = analyze_bec_indicators(email_in)
        serialized = json.dumps(res)
        self.assertNotIn("987654321012", serialized)
        self.assertNotIn("112233445", serialized)
        self.assertIn("[REDACTED-DIGITS]", serialized)
        obs = res["identity_observations"]
        self.assertNotIn("header_from", obs)
        self.assertNotIn("from_address", obs)
        self.assertNotIn("reply_to_address", obs)
        self.assertNotIn("alice.private.id", serialized)
        self.assertNotIn("collector.personal99", serialized)

    def test_payroll_diversion_bank_routing_paycheck_and_salary_deposit(self):
        """Payroll diversion cues trigger BEC when paired with change/redirect verbs, not passively."""
        benign_payroll = _make_parsed_email(
            subject="Payroll Calendar",
            plain_text="View your paycheck and salary deposit schedule in the HR portal.",
        )
        res_clean = analyze_bec_indicators(benign_payroll)
        self.assertEqual(res_clean["bec_risk_level"], "none")
        self.assertFalse(res_clean["escalation_recommended"])

        attack_payroll = _make_parsed_email(
            from_hdr="Employee <staff@gmail.com>",
            subject="Salary update",
            plain_text="Please switch my paycheck bank routing and update my salary deposit to our new account before Friday.",
        )
        res_hit = analyze_bec_indicators(attack_payroll)
        self.assertIn(res_hit["bec_risk_level"], ("medium", "high"))
        self.assertTrue(res_hit["escalation_recommended"])
        ids = {r["rule_id"] for r in res_hit["triggered_rules"]}
        self.assertIn("BEC_PAYMENT_DIVERSION_REQUEST", ids)

    def test_unhyphenated_lookalike_domain_variant_against_configured_org(self):
        """Unhyphenated corporate variants (e.g. acmepayments.example) match explicitly configured org domains."""
        email_in = _make_parsed_email(
            from_hdr="Accounts Payable <ap@acmepayments.example>",
            to_hdrs=["finance@acme.example"],
            subject="Settlement transfer",
            plain_text="Here is the weekly vendor summary.",
        )
        # Without trusted_org_domains and benign content -> NONE
        res_unconf = analyze_bec_indicators(email_in)
        self.assertEqual(res_unconf["bec_risk_level"], "none")
        self.assertFalse(res_unconf["escalation_recommended"])

        # With explicit trusted_org_domains=["acme.example"] -> flags unhyphenated org lookalike
        res_conf = analyze_bec_indicators(email_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res_conf["bec_risk_level"], "medium")
        self.assertTrue(res_conf["escalation_recommended"])
        ids = {r["rule_id"] for r in res_conf["triggered_rules"]}
        self.assertIn("BEC_LOOKALIKE_SENDER_DOMAIN", ids)

    def test_non_string_subject_and_header_values_ignored_without_str_coercion(self):
        """Non-string metadata values do not get stringified via str() and trigger safe limitations."""
        email_in = {
            "email_metadata": {
                "from": ["not-a-string-sender@evil.example"],
                "reply_to": {"addr": "x@y.example"},
                "return_path": 999,
                "subject": ["Re: wire transfer buy gift card"],
            },
            "headers": {"raw_headers": {}},
            "body": {"plain_text": 12345},
        }
        res = analyze_bec_indicators(email_in)
        self.assertEqual(res["bec_risk_level"], "none")
        self.assertFalse(res["escalation_recommended"])
        self.assertEqual(res["triggered_rules"], [])
        lim_text = " ".join(res["limitations"]).lower()
        self.assertIn("non-string", lim_text)

    def test_header_only_lookalike_plus_reply_to_with_benign_body_never_high(self):
        """Header-only lookalike + Reply-To divergence without BEC ask never elevates to HIGH."""
        # Case A: Unconfigured domain similarity + Reply-To divergence + benign body -> NONE, escalation False
        unconf_in = _make_parsed_email(
            from_hdr="News <news@n0rthstar.example>",
            reply_to="updates@partner-digest.example",
            to_hdrs=["team@northstar.example"],
            subject="Holiday schedule",
            plain_text="Enjoy the long weekend and see you Monday morning.",
        )
        res_unconf = analyze_bec_indicators(unconf_in)
        self.assertEqual(res_unconf["bec_risk_level"], "none")
        self.assertFalse(res_unconf["escalation_recommended"])

        # Case B: Configured org lookalike + Reply-To divergence + benign body -> remains MEDIUM (never HIGH)
        conf_in = _make_parsed_email(
            from_hdr="Events <info@acme-events.example>",
            reply_to="rsvp@eventhost.example",
            to_hdrs=["team@acme.example"],
            subject="Tech digest",
            plain_text="Enjoy our monthly open-source engineering blog posts.",
        )
        res_conf = analyze_bec_indicators(conf_in, config={"trusted_org_domains": ["acme.example"]})
        self.assertEqual(res_conf["bec_risk_level"], "medium")
        self.assertNotEqual(res_conf["bec_risk_level"], "high")
        self.assertTrue(res_conf["escalation_recommended"])  # independently sufficient configured-org lookalike
        by_id = {r["rule_id"]: r for r in res_conf["triggered_rules"]}
        self.assertFalse(by_id["BEC_LOOKALIKE_SENDER_DOMAIN"]["corroboration"]["corroborated"])
        self.assertFalse(by_id["BEC_REPLY_TO_DIVERGENCE_CONTEXT"]["corroboration"]["corroborated"])

    def test_freemail_executive_plus_reply_to_with_benign_body_not_high_and_not_escalated(self):
        """Header-only freemail executive + Reply-To divergence without BEC ask stays LOW and unescalated."""
        for reply_addr in ("pat@personal-blog.example", "pat.alt@outlook.com"):
            email_in = _make_parsed_email(
                from_hdr='"CEO Pat" <pat.exec@gmail.com>',
                reply_to=reply_addr,
                to_hdrs=["staff@acme.example"],
                subject="Weekend hello",
                plain_text="Looking forward to seeing everyone at the charity run this Saturday.",
            )
            res = analyze_bec_indicators(email_in)
            self.assertEqual(res["bec_risk_level"], "low")
            self.assertNotEqual(res["bec_risk_level"], "high")
            self.assertFalse(res["escalation_recommended"])
            ids = {r["rule_id"] for r in res["triggered_rules"]}
            self.assertIn("BEC_EXEC_TITLE_EXTERNAL_DOMAIN", ids)
            self.assertIn("BEC_REPLY_TO_DIVERGENCE_CONTEXT", ids)
            by_id = {r["rule_id"]: r for r in res["triggered_rules"]}
            self.assertFalse(by_id["BEC_EXEC_TITLE_EXTERNAL_DOMAIN"]["corroboration"]["corroborated"])

        # Same freemail executive + Reply-To WITH actionable wire request STILL escalates to HIGH
        malicious_in = _make_parsed_email(
            from_hdr='"CEO Pat" <pat.exec@gmail.com>',
            reply_to="pat.alt@outlook.com",
            to_hdrs=["finance@acme.example"],
            subject="Urgent wire",
            plain_text="Keep this between us: initiate the wire transfer to our new beneficiary bank account today.",
        )
        res_high = analyze_bec_indicators(malicious_in)
        self.assertEqual(res_high["bec_risk_level"], "high")
        self.assertTrue(res_high["escalation_recommended"])


if __name__ == "__main__":
    unittest.main()
