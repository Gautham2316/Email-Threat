"""
app.py
======
Module 8: Interactive Forensic Intelligence Dashboard
SIH 2026 — AI-Powered Email Threat Detection and Forensic Intelligence Platform

A lightweight, local-first, explainable Streamlit SOC workbench for forensic email analysis.

KEY CAPABILITIES:
1. Ingestion of .eml email artifacts via drag-and-drop or built-in sample loaders.
2. Safe defanged preview of email metadata and body without rendering HTML or scripts.
3. Local-first hybrid execution with explicit per-session opt-in controls for live DNS
   and Hugging Face model downloads (both disabled by default).
4. Five-pillar risk scoreboard (including Attachment Forensics) with Pre-Cap and Capped points,
   plus explicit separation and discrepancy escalation between composite risk and AI softmax output.
5. Laptop-friendly forensic inspection workbench (Auth, URLs, Attachments, Routing, AI NLP, Ledger, Recommendations).
6. One-click generation and download of publication-grade PDF investigation reports (Module 7).
7. Strict epistemic honesty disclosures for DNS/SPF, GeoIP, threat intel, and AI confidence.
"""

from __future__ import annotations

import hashlib
import html
import os
import re
import sys
import tempfile
from email.utils import parseaddr
from typing import Any

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import pandas as pd
import streamlit as st

from src.dashboard_pipeline import (
    apply_manual_case_id_input,
    assess_score_ai_discrepancy,
    build_dashboard_view_data,
    build_discrepancy_notice_html,
    build_pdf_report_filename,
    build_routing_status_banner_html,
    build_score_ai_comparison_html,
    build_soc_header_html,
    build_threat_banner_html,
    extract_safe_email_preview,
    get_local_build_ref,
    initialize_case_id_state,
    reset_case_id_to_auto,
    run_forensic_pipeline,
    sync_case_id_for_artifact,
    validate_email_input,
)
from src.report_generator import generate_forensic_pdf


# --- BEC DASHBOARD HELPERS START ---
BEC_INDEPENDENT_DISCLOSURE: str = (
    "Business Email Compromise analysis is a separate behavioural and identity-risk assessment. "
    "It does not contribute points to the five-pillar composite risk score."
)

_BEC_EMAIL_MASK_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def _mask_bec_pii(value: Any, max_len: int = 320) -> str:
    """Safely format BEC strings while masking accidental full email local-parts."""
    raw = " ".join(str(value or "").split())
    masked = _BEC_EMAIL_MASK_RE.sub(r"[redacted]@\1", raw)
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked


def extract_bec_view_data(bec_raw: Any) -> dict[str, Any]:
    """
    Normalize pipeline['bec_analysis'] defensively for SOC UI rendering without
    raising on missing/malformed inputs or exposing raw email addresses.
    """
    if not isinstance(bec_raw, dict) or not bec_raw:
        return {
            "is_available": False,
            "is_missing": bec_raw is None or bec_raw == {},
            "analysis_status": "unavailable",
            "bec_risk_level": "unavailable",
            "escalation_recommended": False,
            "detected_patterns": [],
            "rule_rows": [],
            "corroborated_rows": [],
            "identity_rows": [],
            "modifier_rows": [],
            "limitations": [
                "BEC analysis data was not supplied or is unavailable in this pipeline result. "
                "Absence of BEC output does NOT indicate this message is safe from social engineering."
            ],
            "error_message": "BEC analysis output unavailable or not executed.",
            "disclosure_note": BEC_INDEPENDENT_DISCLOSURE,
        }

    raw_status = str(bec_raw.get("analysis_status") or "unavailable").strip().lower()
    raw_level = str(bec_raw.get("bec_risk_level") or "unavailable").strip().lower()
    valid_levels = {"none", "low", "medium", "high", "unavailable"}
    norm_level = raw_level if raw_level in valid_levels else "unavailable"

    is_available = raw_status == "completed" and norm_level != "unavailable"
    if not is_available:
        norm_level = "unavailable"
        if raw_status in ("completed", "none", "ok", ""):
            raw_status = "unavailable"

    esc_flag = bool(bec_raw.get("escalation_recommended", False)) if is_available else False

    raw_patterns = bec_raw.get("detected_patterns")
    patterns = (
        [_mask_bec_pii(p, max_len=64) for p in raw_patterns if p]
        if isinstance(raw_patterns, list) and is_available
        else []
    )

    rule_rows: list[dict[str, str]] = []
    raw_rules = bec_raw.get("triggered_rules") if is_available else []
    if isinstance(raw_rules, list):
        for r in raw_rules:
            if not isinstance(r, dict):
                continue
            corr = r.get("corroboration") if isinstance(r.get("corroboration"), dict) else {}
            supp = corr.get("supporting_rule_ids") if isinstance(corr.get("supporting_rule_ids"), list) else []
            ev_list = r.get("matched_evidence") if isinstance(r.get("matched_evidence"), list) else []
            rule_rows.append({
                "Rule ID": _mask_bec_pii(r.get("rule_id") or "UNKNOWN", max_len=64),
                "Category": _mask_bec_pii(r.get("category") or "unknown", max_len=48),
                "Severity": _mask_bec_pii(str(r.get("severity") or "none").upper(), max_len=16),
                "Source": _mask_bec_pii(r.get("source") or "unknown", max_len=32),
                "Corroborated": "YES" if corr.get("corroborated") else "NO",
                "Supporting Rules": _mask_bec_pii(", ".join(str(s) for s in supp if s) or "None", max_len=160),
                "Explanation": _mask_bec_pii(r.get("explanation") or "", max_len=360),
                "Bounded Evidence": _mask_bec_pii(" | ".join(str(e) for e in ev_list if e) or "None", max_len=240),
            })

    corroborated_rows: list[dict[str, str]] = []
    raw_corr = bec_raw.get("corroborated_evidence") if is_available else []
    if isinstance(raw_corr, list):
        for c in raw_corr:
            if not isinstance(c, dict):
                continue
            supp_c = c.get("supporting_rule_ids") if isinstance(c.get("supporting_rule_ids"), list) else []
            corroborated_rows.append({
                "Primary Rule": _mask_bec_pii(c.get("rule_id") or "UNKNOWN", max_len=64),
                "Category": _mask_bec_pii(c.get("category") or "unknown", max_len=48),
                "Severity": _mask_bec_pii(str(c.get("severity") or "none").upper(), max_len=16),
                "Supporting Signals": _mask_bec_pii(", ".join(str(s) for s in supp_c if s) or "None", max_len=160),
                "Rationale": _mask_bec_pii(c.get("summary") or "", max_len=320),
            })

    id_obs = bec_raw.get("identity_observations") if isinstance(bec_raw.get("identity_observations"), dict) else {}
    identity_specs = (
        ("from_display_name", "Sender Display Name Claim"),
        ("from_domain", "Sender Domain"),
        ("from_org_domain", "Sender Organizational Domain"),
        ("from_is_freemail", "Sender Uses Public Freemail"),
        ("from_claims_executive_title", "Display Claims Executive Title"),
        ("reply_to_domain", "Reply-To Domain"),
        ("reply_to_org_domain", "Reply-To Organizational Domain"),
        ("reply_to_is_freemail", "Reply-To Uses Freemail"),
        ("reply_to_differs_from_sender", "Reply-To Diverges From Sender"),
        ("reply_to_benign_pattern", "Reply-To Matches Automated/List Pattern"),
        ("return_path_domain", "Return-Path Domain"),
        ("return_path_differs_from_sender", "Return-Path Diverges From Sender"),
        ("recipient_domains", "Observed Recipient Domains (Untrusted)"),
        ("configured_trusted_org_domains", "Explicitly Configured Trusted Org Domains"),
        ("idn_punycode_present", "IDN Punycode Present"),
        ("untrusted_recipient_domain_similarity", "Untrusted Recipient Similarity Flag"),
        ("thread_headers_present", "Threading Headers Present"),
        ("multi_identity_divergence", "Multi-Identity Header Divergence"),
    )
    identity_rows: list[dict[str, str]] = []
    for key, label in identity_specs:
        if key not in id_obs:
            continue
        val = id_obs.get(key)
        if isinstance(val, list):
            val_disp = ", ".join(_mask_bec_pii(v, max_len=64) for v in val if v) or "None"
        elif isinstance(val, bool):
            val_disp = "Yes" if val else "No"
        elif val is None or val == "":
            val_disp = "Not present / N/A"
        else:
            val_disp = _mask_bec_pii(val, max_len=120)
        identity_rows.append({"Identity Signal": label, "Observed Value": val_disp})

    mod_obs = bec_raw.get("contextual_modifiers") if isinstance(bec_raw.get("contextual_modifiers"), dict) else {}
    modifier_specs = (
        ("verification_bypass_present", "Verification Bypass Plea"),
        ("secrecy_framing_present", "Secrecy / Isolation Framing"),
        ("coercive_urgency_present", "Coercive Urgency + Task Pressure"),
        ("thread_prefix_without_references", "Re:/Fwd: Prefix Without Thread Headers"),
        ("reply_to_divergence_present", "Reply-To Organizational Divergence"),
        ("boilerplate_footer_stripped", "Trailing Legal Boilerplate Excluded"),
        ("text_truncated", "Text Bounded at Analysis Ceiling"),
        ("benign_mail_flow_hints", "Benign Automated/List Flow Hints"),
    )
    modifier_rows: list[dict[str, str]] = []
    for key, label in modifier_specs:
        if key not in mod_obs:
            continue
        val = mod_obs.get(key)
        if isinstance(val, list):
            val_disp = ", ".join(_mask_bec_pii(v, max_len=64) for v in val if v) or "None"
        elif isinstance(val, bool):
            val_disp = "Yes" if val else "No"
        else:
            val_disp = _mask_bec_pii(val, max_len=100)
        modifier_rows.append({"Contextual Modifier": label, "State": val_disp})

    raw_lims = bec_raw.get("limitations")
    limitations = (
        [_mask_bec_pii(l, max_len=400) for l in raw_lims if l]
        if isinstance(raw_lims, list)
        else []
    )
    err_msg = _mask_bec_pii(bec_raw.get("error") or "", max_len=280) if not is_available else ""
    if not is_available and not limitations:
        limitations = [
            err_msg or "BEC analysis was unavailable or returned an incomplete response.",
            "Absence of BEC findings does NOT indicate this message is safe.",
        ]

    return {
        "is_available": is_available,
        "is_missing": False,
        "analysis_status": raw_status,
        "bec_risk_level": norm_level,
        "escalation_recommended": esc_flag,
        "detected_patterns": patterns,
        "rule_rows": rule_rows,
        "corroborated_rows": corroborated_rows,
        "identity_rows": identity_rows,
        "modifier_rows": modifier_rows,
        "limitations": limitations,
        "error_message": err_msg,
        "disclosure_note": BEC_INDEPENDENT_DISCLOSURE,
    }


def build_bec_status_banner_html(bec_view: dict[str, Any]) -> str:
    """Build restrained dark-SOC banner for independent BEC evaluation with strict HTML escaping."""
    level = str(bec_view.get("bec_risk_level") or "unavailable").strip().lower()
    is_avail = bool(bec_view.get("is_available"))
    esc = bool(bec_view.get("escalation_recommended"))
    patterns = bec_view.get("detected_patterns") or []

    if not is_avail or level == "unavailable":
        cls_name = "bec-banner-unavailable"
        headline = "BEC ASSESSMENT: UNAVAILABLE (DOES NOT INDICATE SAFETY)"
        detail = bec_view.get("error_message") or "BEC analysis was unavailable or incomplete; manual review advised."
    elif level == "high":
        cls_name = "bec-banner-high"
        headline = "BEC BEHAVIORAL RISK: HIGH — ANALYST ESCALATION RECOMMENDED"
        detail = f"Corroborated BEC patterns detected: {', '.join(patterns)}." if patterns else "High-severity BEC indicators flagged."
    elif level == "medium":
        cls_name = "bec-banner-medium"
        headline = "BEC BEHAVIORAL RISK: MEDIUM — ANALYST ESCALATION RECOMMENDED"
        detail = f"Suspicious BEC patterns detected: {', '.join(patterns)}." if patterns else "Moderate BEC indicators require review."
    elif level == "low":
        cls_name = "bec-banner-low"
        headline = "BEC BEHAVIORAL RISK: LOW — NO ESCALATION TRIGGERED"
        detail = "Minor non-escalated identity observation noted; no corroborated actionable BEC lure."
    else:
        cls_name = "bec-banner-none"
        headline = "BEC BEHAVIORAL RISK: NONE — NO CORROBORATED BEC PATTERNS"
        detail = "Deterministic identity and pretext rules did not flag BEC social engineering."

    safe_head = html.escape(headline, quote=True)
    safe_detail = html.escape(str(detail), quote=True)
    safe_note = html.escape(str(bec_view.get("disclosure_note") or BEC_INDEPENDENT_DISCLOSURE), quote=True)
    esc_badge = (
        '<span class="bec-esc-pill bec-esc-yes">ESCALATION: RECOMMENDED</span>'
        if esc
        else (
            '<span class="bec-esc-pill bec-esc-unavail">ESCALATION: MANUAL CHECK ADVISED</span>'
            if not is_avail
            else '<span class="bec-esc-pill bec-esc-no">ESCALATION: NOT REQUIRED</span>'
        )
    )
    return (
        f'<div class="{cls_name}">\n'
        f'  <div class="bec-banner-top"><span class="bec-banner-title">{safe_head}</span>{esc_badge}</div>\n'
        f'  <p class="bec-banner-detail">{safe_detail}</p>\n'
        f'  <p class="bec-banner-note">{safe_note}</p>\n'
        '</div>'
    )
# --- BEC DASHBOARD HELPERS END ---


# -----------------------------------------------------------------------------
# PAGE CONFIGURATION & DARK SOC STYLING
# -----------------------------------------------------------------------------

st.set_page_config(
    page_title="Email Threat Forensics Workbench | SIH 2026",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    /* Global layout & typography */
    .block-container {
        padding-top: 1.2rem;
        padding-bottom: 2.5rem;
        max-width: 1400px;
    }
    h1, h2, h3, h4, h5 {
        letter-spacing: -0.01em;
        color: #f1f5f9;
    }

    /* Compact enterprise SOC header */
    .soc-header {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        background-color: #111827;
        border: 1px solid #263143;
        border-left: 4px solid #3b82f6;
        border-radius: 5px;
        padding: 14px 18px;
        margin-bottom: 1rem;
    }
    .soc-kicker {
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.08em;
        color: #94a3b8;
        text-transform: uppercase;
        margin-bottom: 3px;
    }
    .soc-title {
        font-size: 1.28rem;
        font-weight: 700;
        color: #f8fafc;
        line-height: 1.25;
    }
    .soc-header-right {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        align-items: center;
    }
    .soc-pill {
        display: inline-block;
        padding: 3px 9px;
        border-radius: 4px;
        font-size: 0.73rem;
        font-weight: 600;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        border: 1px solid #334155;
        background-color: #0f172a;
        color: #cbd5e1;
    }
    .soc-pill-blue {
        border-color: #1d4ed8;
        background-color: #0f1e3a;
        color: #bfdbfe;
    }
    .soc-pill-amber {
        border-color: #92400e;
        background-color: #1c1408;
        color: #fde68a;
    }
    .soc-pill-neutral {
        border-color: #334155;
        background-color: #0f172a;
        color: #cbd5e1;
    }

    /* Metric cards */
    div[data-testid="stMetric"] {
        background-color: #111827;
        border: 1px solid #263143;
        border-radius: 5px;
        padding: 10px 14px;
    }
    div[data-testid="stMetric"] label {
        color: #94a3b8 !important;
        font-size: 0.76rem !important;
        text-transform: uppercase;
        letter-spacing: 0.04em;
    }
    div[data-testid="stMetric"] div[data-testid="stMetricValue"] {
        color: #f8fafc !important;
        font-size: 1.35rem !important;
        font-weight: 700 !important;
    }

    /* Composite score vs AI softmax comparison panels */
    .soc-compare-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
        gap: 12px;
        margin: 0.65rem 0 0.85rem 0;
    }
    .soc-compare-card {
        background-color: #111827;
        border: 1px solid #263143;
        border-radius: 5px;
        padding: 12px 14px;
    }
    .soc-compare-label {
        font-size: 0.71rem;
        font-weight: 700;
        letter-spacing: 0.06em;
        color: #94a3b8;
        text-transform: uppercase;
        margin-bottom: 4px;
    }
    .soc-compare-value {
        font-size: 1.02rem;
        font-weight: 700;
        color: #f1f5f9;
        margin-bottom: 5px;
    }
    .soc-compare-note {
        font-size: 0.81rem;
        line-height: 1.4;
        color: #94a3b8;
    }
    .soc-compare-note code {
        color: #e2e8f0;
        background-color: #1e293b;
        padding: 1px 4px;
        border-radius: 3px;
    }

    /* Dark SOC verdict banners */
    .threat-banner-critical {
        background-color: #1f1014;
        border: 1px solid #5c1d24;
        border-left: 4px solid #ef4444;
        padding: 12px 16px;
        border-radius: 5px;
        color: #fecaca;
        margin-bottom: 0.75rem;
    }
    .threat-banner-high {
        background-color: #1f150f;
        border: 1px solid #633118;
        border-left: 4px solid #f97316;
        padding: 12px 16px;
        border-radius: 5px;
        color: #fed7aa;
        margin-bottom: 0.75rem;
    }
    .threat-banner-medium {
        background-color: #1c180d;
        border: 1px solid #5c4614;
        border-left: 4px solid #f59e0b;
        padding: 12px 16px;
        border-radius: 5px;
        color: #fde68a;
        margin-bottom: 0.75rem;
    }
    .threat-banner-low {
        background-color: #0e1c16;
        border: 1px solid #1b4d38;
        border-left: 4px solid #22c55e;
        padding: 12px 16px;
        border-radius: 5px;
        color: #bbf7d0;
        margin-bottom: 0.75rem;
    }
    .threat-banner-none {
        background-color: #111827;
        border: 1px solid #263143;
        border-left: 4px solid #64748b;
        padding: 12px 16px;
        border-radius: 5px;
        color: #cbd5e1;
        margin-bottom: 0.75rem;
    }

    /* Prominent Analyst Review / Indicator Discrepancy Banner */
    .discrepancy-banner {
        background-color: #1b160b;
        border: 1px solid #664914;
        border-left: 4px solid #f59e0b;
        border-radius: 5px;
        padding: 13px 16px;
        margin-bottom: 0.9rem;
    }
    .discrepancy-title {
        font-size: 0.85rem;
        font-weight: 700;
        letter-spacing: 0.03em;
        color: #fcd34d;
        margin-bottom: 6px;
        text-transform: uppercase;
    }
    .discrepancy-body {
        font-size: 0.88rem;
        line-height: 1.48;
        color: #fef3c7;
        margin: 0 0 6px 0;
    }
    .discrepancy-guidance {
        font-size: 0.84rem;
        line-height: 1.42;
        color: #fde68a;
        margin: 0;
    }

    /* Independent BEC & Social-Engineering SOC banners */
    .bec-banner-high {
        background-color: #1f1014;
        border: 1px solid #5c1d24;
        border-left: 4px solid #ef4444;
        border-radius: 5px;
        padding: 12px 16px;
        margin: 0.55rem 0 0.85rem 0;
        color: #fecaca;
    }
    .bec-banner-medium {
        background-color: #1c180d;
        border: 1px solid #5c4614;
        border-left: 4px solid #f59e0b;
        border-radius: 5px;
        padding: 12px 16px;
        margin: 0.55rem 0 0.85rem 0;
        color: #fde68a;
    }
    .bec-banner-low {
        background-color: #0f1e3a;
        border: 1px solid #1e3a8a;
        border-left: 4px solid #3b82f6;
        border-radius: 5px;
        padding: 12px 16px;
        margin: 0.55rem 0 0.85rem 0;
        color: #bfdbfe;
    }
    .bec-banner-none {
        background-color: #111827;
        border: 1px solid #263143;
        border-left: 4px solid #64748b;
        border-radius: 5px;
        padding: 12px 16px;
        margin: 0.55rem 0 0.85rem 0;
        color: #cbd5e1;
    }
    .bec-banner-unavailable {
        background-color: #1b160b;
        border: 1px dashed #92400e;
        border-left: 4px solid #f59e0b;
        border-radius: 5px;
        padding: 12px 16px;
        margin: 0.55rem 0 0.85rem 0;
        color: #fef3c7;
    }
    .bec-banner-top {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 8px;
        margin-bottom: 5px;
    }
    .bec-banner-title {
        font-size: 0.86rem;
        font-weight: 700;
        letter-spacing: 0.03em;
        text-transform: uppercase;
    }
    .bec-esc-pill {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.72rem;
        font-weight: 700;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    .bec-esc-yes {
        background-color: #450a0a;
        border: 1px solid #ef4444;
        color: #fecaca;
    }
    .bec-esc-unavail {
        background-color: #2d1b06;
        border: 1px solid #f59e0b;
        color: #fde68a;
    }
    .bec-esc-no {
        background-color: #0f172a;
        border: 1px solid #475569;
        color: #cbd5e1;
    }
    .bec-banner-detail {
        font-size: 0.86rem;
        line-height: 1.44;
        margin: 0 0 4px 0;
    }
    .bec-banner-note {
        font-size: 0.78rem;
        line-height: 1.38;
        opacity: 0.88;
        margin: 0;
    }

    /* Restrained dark panels & audit ledger */
    .soc-panel-note {
        background-color: #111827;
        border: 1px solid #263143;
        border-left: 3px solid #475569;
        border-radius: 5px;
        padding: 10px 14px;
        font-size: 0.85rem;
        line-height: 1.45;
        color: #cbd5e1;
        margin-bottom: 0.75rem;
    }
    .soc-sidebar-card {
        background-color: #0f172a;
        border: 1px solid #263143;
        border-radius: 5px;
        padding: 10px 12px;
        font-size: 0.79rem;
        line-height: 1.45;
        color: #cbd5e1;
    }
    .soc-sidebar-card div {
        margin-bottom: 5px;
    }
    .soc-sidebar-card div:last-child {
        margin-bottom: 0;
    }
    .audit-box {
        background-color: #0f172a;
        border: 1px solid #263143;
        border-radius: 5px;
        padding: 14px;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.84rem;
        line-height: 1.5;
        color: #cbd5e1;
    }

    /* Compact wrap-friendly horizontal navigation bar */
    div[data-testid="stRadio"] > div[role="radiogroup"] {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        background-color: #0f172a;
        border: 1px solid #263143;
        border-radius: 5px;
        padding: 6px;
    }
    div[data-testid="stRadio"] > div[role="radiogroup"] > label {
        background-color: #111827;
        border: 1px solid #263143;
        border-radius: 4px;
        padding: 5px 10px;
        margin: 0 !important;
        cursor: pointer;
    }
    div[data-testid="stRadio"] > div[role="radiogroup"] > label:hover {
        border-color: #475569;
        background-color: #162033;
    }
    div[data-testid="stRadio"] > div[role="radiogroup"] > label p {
        font-size: 0.82rem !important;
        font-weight: 600 !important;
        color: #e2e8f0 !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# -----------------------------------------------------------------------------
# SESSION STATE INITIALIZATION
# -----------------------------------------------------------------------------

if "pipeline_result" not in st.session_state:
    st.session_state["pipeline_result"] = None

if "active_artifact_bytes" not in st.session_state:
    st.session_state["active_artifact_bytes"] = None

if "active_artifact_filename" not in st.session_state:
    st.session_state["active_artifact_filename"] = None

initialize_case_id_state(st.session_state)
sync_case_id_for_artifact(st.session_state, st.session_state.get("active_artifact_bytes"))

if "generated_pdf_bytes" not in st.session_state:
    st.session_state["generated_pdf_bytes"] = None

if "allow_live_dns" not in st.session_state:
    st.session_state["allow_live_dns"] = False

if "allow_model_download" not in st.session_state:
    st.session_state["allow_model_download"] = False

if "active_forensic_view" not in st.session_state:
    st.session_state["active_forensic_view"] = "Authentication & Identity"


def _load_sample_artifact(filename: str) -> None:
    sample_path = os.path.join(PROJECT_ROOT, "samples", filename)
    if os.path.exists(sample_path):
        with open(sample_path, "rb") as fh:
            raw_sample = fh.read()
            st.session_state["active_artifact_bytes"] = raw_sample
            st.session_state["active_artifact_filename"] = filename
            st.session_state["pipeline_result"] = None
            st.session_state["generated_pdf_bytes"] = None
            sync_case_id_for_artifact(st.session_state, raw_sample)
        st.rerun()


# -----------------------------------------------------------------------------
# SIDEBAR: CONTROL PANEL, SAMPLES & LOCAL-FIRST HYBRID CONFIG
# -----------------------------------------------------------------------------

with st.sidebar:
    st.markdown("### Forensic Control Panel")
    st.caption("SIH 2026 · PS26106 Investigation Console")
    st.markdown("---")

    prev_locked = bool(st.session_state.get("case_id_locked", False))
    case_input = st.text_input(
        "Case Reference ID",
        value=st.session_state["case_id"],
        placeholder="Auto-generated per .eml artifact (CASE-YYYYMMDD-HHMMSS-SHA8)",
        help="Auto-generated uniquely per artifact (CASE-YYYYMMDD-HHMMSS-SHA8) unless manually edited or locked.",
    )
    lock_checked = st.checkbox(
        "Lock Case ID across new uploads",
        value=prev_locked,
        help="Keep the current/manual Case ID preserved across new .eml uploads until changed or unlocked.",
    )
    if case_input != st.session_state["case_id"]:
        apply_manual_case_id_input(
            st.session_state,
            case_input,
            lock_requested=True if case_input.strip() else False,
            artifact_bytes=st.session_state.get("active_artifact_bytes"),
        )
        st.rerun()
    elif lock_checked != prev_locked:
        apply_manual_case_id_input(
            st.session_state,
            case_input,
            lock_requested=lock_checked,
            artifact_bytes=st.session_state.get("active_artifact_bytes"),
        )
        st.rerun()

    if st.session_state.get("case_id_is_manual") or st.session_state.get("case_id_locked"):
        if st.button("Use Auto Per-Artifact Case ID", width="stretch"):
            reset_case_id_to_auto(
                st.session_state,
                st.session_state.get("active_artifact_bytes"),
            )
            st.rerun()

    st.markdown("#### Demonstration Samples")
    st.caption("Load local RFC-2822 sample artifacts:")

    sample_col1, sample_col2 = st.columns(2)
    with sample_col1:
        if st.button("Phishing", width="stretch"):
            _load_sample_artifact("phishing_sample.eml")
        if st.button("Plain Text", width="stretch"):
            _load_sample_artifact("plain_text.eml")

    with sample_col2:
        if st.button("DKIM Signed", width="stretch"):
            _load_sample_artifact("dkim_signed.eml")
        if st.button("Multipart", width="stretch"):
            _load_sample_artifact("multipart.eml")

    st.markdown("---")
    st.markdown("#### Hybrid Network Controls")
    st.caption("Local-first by default. Network-capable toggles initialize OFF each session.")
    st.checkbox(
        "Enable Live DNS Lookups (SPF / DMARC / DKIM)",
        key="allow_live_dns",
        help=(
            "OFF by default. When enabled, sender and DKIM domain names from the email "
            "are sent to your configured DNS resolver to retrieve SPF, DMARC, and DKIM TXT records."
        ),
    )
    if st.session_state["allow_live_dns"]:
        st.warning("Live DNS ENABLED: domain names will be queried via your system DNS resolver.")
    else:
        st.caption("Live DNS DISABLED: DNS-dependent checks report `not_checked` locally.")

    st.checkbox(
        "Allow Hugging Face Model Downloads",
        key="allow_model_download",
        help=(
            "OFF by default. When enabled, Transformers may contact Hugging Face Hub to download "
            "the DistilBERT model if missing from cache. Email content is never transmitted."
        ),
    )
    if st.session_state["allow_model_download"]:
        st.warning("Hugging Face downloads ENABLED (model weights only; email text remains local).")
    else:
        st.caption("Hugging Face downloads DISABLED: cache-only (`local_files_only=True`).")

    with st.expander("Routing, BEC & Offline GeoIP (Optional)", expanded=False):
        trusted_hosts_raw = st.text_input(
            "Trusted Receiving Hosts (comma-separated)",
            value="",
            help="Optional local hostnames (e.g. mx.example-victim.com) defining your Received trust boundary.",
        )
        trusted_org_domains_raw = st.text_input(
            "BEC Trusted Organization Domains (comma-separated)",
            value="",
            help="Optional explicitly trusted organizational domains for BEC lookalike checks (never inferred from recipients).",
        )
        geoip_db_path_input = st.text_input(
            "Local MaxMind GeoLite2 .mmdb Path",
            value="",
            help="Optional local filesystem path to GeoLite2-City.mmdb. Zero network downloads are performed.",
        )
    trusted_hosts_cfg = [h.strip() for h in trusted_hosts_raw.split(",") if h.strip()] if trusted_hosts_raw else None
    trusted_org_cfg = [d.strip() for d in trusted_org_domains_raw.split(",") if d.strip()] if trusted_org_domains_raw else None
    geoip_db_path_cfg = geoip_db_path_input.strip() or None

    st.markdown("---")
    st.markdown("#### Local-First Status & Disclosures")
    curr_res = st.session_state.get("pipeline_result")
    ai_meta_sidebar = (curr_res.get("ai_result") or {}).get("model_metadata", {}) if isinstance(curr_res, dict) else {}
    ai_stat_sidebar = ai_meta_sidebar.get("model_status")
    if ai_stat_sidebar == "loaded":
        ai_disp = "MODEL LOADED (cached)"
    elif ai_stat_sidebar == "unavailable":
        ai_disp = "MODEL UNAVAILABLE (not cached / opt-in OFF)"
    elif ai_stat_sidebar == "error":
        ai_disp = "MODEL ERROR (inference failure)"
    elif ai_stat_sidebar == "not_run":
        ai_disp = "MODEL NOT RUN (empty input)"
    else:
        ai_disp = "Local cache only (pending run)"

    dns_state_str = "ENABLED (session opt-in)" if st.session_state["allow_live_dns"] else "DISABLED (local default)"
    hf_state_str = "ENABLED (session opt-in)" if st.session_state["allow_model_download"] else "DISABLED (local default)"
    st.markdown(
        f"""
        <div class="soc-sidebar-card">
          <div><b>Live DNS:</b> {html.escape(dns_state_str, quote=True)}</div>
          <div><b>HF Downloads:</b> {html.escape(hf_state_str, quote=True)}</div>
          <div><b>AI Model:</b> {html.escape(ai_disp, quote=True)}</div>
          <div><b>Threat Intel:</b> <code>not_checked</code> (URLs never fetched)</div>
          <div><b>SPF Context:</b> <code>not_checked</code> without live SMTP connection IP</div>
          <div><b>Attachments:</b> Metadata &amp; SHA-256 only (never executed/AV-scanned)</div>
          <div><b>AI Caveat:</b> Softmax confidence is NOT calibrated real-world probability</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


# -----------------------------------------------------------------------------
# COMPACT SOC HEADER
# -----------------------------------------------------------------------------

st.markdown(
    build_soc_header_html(
        case_id=st.session_state["case_id"],
        active_filename=st.session_state.get("active_artifact_filename"),
        live_dns=bool(st.session_state["allow_live_dns"]),
        model_download=bool(st.session_state["allow_model_download"]),
        build_ref=get_local_build_ref(PROJECT_ROOT),
    ),
    unsafe_allow_html=True,
)


# -----------------------------------------------------------------------------
# STEP 1: FILE INGESTION & UPLOAD
# -----------------------------------------------------------------------------

st.subheader("1. Artifact Ingestion & Integrity")

upload_col1, upload_col2 = st.columns([2, 1])

with upload_col1:
    uploaded_file = st.file_uploader(
        "Upload RFC-2822 .eml artifact (Max 25 MB)",
        type=["eml"],
        help="Uploaded artifacts are parsed strictly in-memory / local temp files without execution.",
    )

if uploaded_file is not None:
    file_bytes = uploaded_file.getvalue()
    if file_bytes != st.session_state["active_artifact_bytes"]:
        st.session_state["active_artifact_bytes"] = file_bytes
        st.session_state["active_artifact_filename"] = uploaded_file.name
        st.session_state["pipeline_result"] = None
        st.session_state["generated_pdf_bytes"] = None
        sync_case_id_for_artifact(st.session_state, file_bytes)
        st.rerun()

with upload_col2:
    st.markdown("##### Active Artifact")
    curr_fn = st.session_state.get("active_artifact_filename")
    curr_bytes = st.session_state.get("active_artifact_bytes")
    if curr_bytes:
        artifact_sha = hashlib.sha256(curr_bytes).hexdigest()
        st.markdown(
            f"""
            <div class="soc-panel-note">
              <b>File:</b> <code>{html.escape(str(curr_fn), quote=True)}</code><br/>
              <b>Size:</b> {len(curr_bytes):,} bytes<br/>
              <b>SHA-256:</b> <code>{artifact_sha[:16]}...{artifact_sha[-12:]}</code>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Clear Loaded Artifact", width="stretch"):
            st.session_state["active_artifact_bytes"] = None
            st.session_state["active_artifact_filename"] = None
            st.session_state["pipeline_result"] = None
            st.session_state["generated_pdf_bytes"] = None
            sync_case_id_for_artifact(st.session_state, None)
            st.rerun()
    else:
        st.markdown(
            '<div class="soc-panel-note">No `.eml` artifact loaded. Upload a file on the left or load a demonstration sample from the sidebar.</div>',
            unsafe_allow_html=True,
        )


# -----------------------------------------------------------------------------
# STEP 2: SAFE PRE-ANALYSIS INSPECTION & PRIMARY CTA
# -----------------------------------------------------------------------------

if st.session_state["active_artifact_bytes"]:
    raw_b = st.session_state["active_artifact_bytes"]
    fn = st.session_state["active_artifact_filename"] or "email.eml"
    valid, err_msg = validate_email_input(raw_b, fn)

    if not valid:
        st.error(f"Upload Validation Error: {err_msg}")
    else:
        with st.expander("Safe Pre-Analysis Inspection (Defanged Plain Text)", expanded=True):
            with tempfile.NamedTemporaryFile(suffix=".eml", delete=False) as tf:
                tf.write(raw_b)
                t_path = tf.name
            preview = None
            try:
                from src.email_parser import parse_email_file

                quick_parsed = parse_email_file(t_path)
                preview = extract_safe_email_preview(quick_parsed)
            except Exception as exc:
                st.error(f"Safe Pre-Analysis Preview Error: {exc}")
            finally:
                if os.path.exists(t_path):
                    os.remove(t_path)

            if preview is not None:
                meta_c1, meta_c2, meta_c3 = st.columns(3)
                with meta_c1:
                    st.text_input("Subject (Defanged)", value=preview["subject"], disabled=True)
                    st.text_input("Sender (From)", value=preview["from"], disabled=True)
                with meta_c2:
                    recipients_str = ", ".join(preview["to"]) if preview["to"] else "(None)"
                    st.text_input("Recipient (To)", value=recipients_str, disabled=True)
                    st.text_input("Reply-To", value=preview.get("reply_to", "(Not specified)"), disabled=True)
                with meta_c3:
                    st.text_input("Date", value=preview["date"], disabled=True)
                    st.text_input(
                        "Message-ID | URLs",
                        value=f"{preview['message_id'] or '(Missing)'} | {preview['url_count']} link(s)",
                        disabled=True,
                    )

                st.caption("Defanged Text Body Preview (HTML scripts stripped; active URLs neutralized):")
                st.text_area(
                    "Body Excerpt",
                    value=preview["body_preview"],
                    height=105,
                    disabled=True,
                    label_visibility="collapsed",
                )

        cta_col1, cta_col2 = st.columns([2, 1])
        with cta_col1:
            analyze_btn = st.button(
                "Run Multi-Pillar Forensic Analysis",
                type="primary",
                width="stretch",
            )
        with cta_col2:
            st.caption(
                f"Execution Policy: Live DNS `{'ON' if st.session_state['allow_live_dns'] else 'OFF'}` · "
                f"HF Download `{'ON' if st.session_state['allow_model_download'] else 'OFF'}`"
            )

        if analyze_btn:
            active_case_id = st.session_state["case_id"] or sync_case_id_for_artifact(
                st.session_state, raw_b
            )
            with st.spinner("Executing Local-First Multi-Pillar Forensic Pipeline..."):
                result = run_forensic_pipeline(
                    raw_b,
                    original_filename=fn,
                    case_id=active_case_id,
                    allow_live_dns=bool(st.session_state["allow_live_dns"]),
                    allow_model_download=bool(st.session_state["allow_model_download"]),
                    trusted_hosts=trusted_hosts_cfg,
                    geoip_db_path=geoip_db_path_cfg,
                    trusted_org_domains=trusted_org_cfg,
                )
                st.session_state["pipeline_result"] = result
                st.session_state["generated_pdf_bytes"] = None
            st.rerun()


# -----------------------------------------------------------------------------
# STEP 3: RESULTS DASHBOARD (POST-ANALYSIS)
# -----------------------------------------------------------------------------

pipeline_res = st.session_state.get("pipeline_result")

if pipeline_res:
    if pipeline_res.get("status") == "error":
        st.error(f"Analysis Pipeline Error: {pipeline_res.get('errors')}")
    else:
        risk_report = pipeline_res["risk_report"]
        score = risk_report["risk_score"]
        level = risk_report["risk_level"].lower()
        title = risk_report.get("verdict_title", "Threat Analysis Complete")
        summary_text = risk_report.get("summary", "")
        metadata = risk_report.get("scoring_metadata", {})
        pipe_meta = pipeline_res.get("pipeline_metadata", {})
        pillar_scores = risk_report.get("pillar_scores", {})
        view_data = build_dashboard_view_data(pipeline_res)
        ai_summary = view_data["ai_summary"]
        ai_verdict = ai_summary["verdict"]
        ai_conf = ai_summary["confidence"]

        st.markdown("---")
        st.subheader("2. Forensic Threat Evaluation Scoreboard")

        run_dns_flag = bool(pipe_meta.get("allow_live_dns", False))
        run_dl_flag = bool(pipe_meta.get("allow_model_download", False))
        st.caption(
            f"Active Run Policy — Live DNS: `{'ENABLED' if run_dns_flag else 'DISABLED'}` | "
            f"HF Model Download: `{'ENABLED' if run_dl_flag else 'DISABLED'}` | "
            "External Threat Intel: `not_checked`"
        )
        if (
            run_dns_flag != bool(st.session_state["allow_live_dns"])
            or run_dl_flag != bool(st.session_state["allow_model_download"])
        ):
            st.info(
                "Sidebar network controls changed since this analysis ran. "
                "Click **Run Multi-Pillar Forensic Analysis** to re-run with updated settings."
            )

        math_terms = view_data["score_equation"].rsplit(" = ", 1)[0]

        # Top Metric Tiles
        col_m1, col_m2, col_m3, col_m4 = st.columns(4)
        with col_m1:
            st.metric("Composite Threat Score", f"{score} / 100")
        with col_m2:
            st.metric("Assigned Risk Tier", level.upper())
        with col_m3:
            conf_str = f"{ai_conf * 100:.1f}%" if isinstance(ai_conf, (int, float)) and not isinstance(ai_conf, bool) else "N/A"
            st.metric("AI Semantic Output", f"{str(ai_verdict).upper()} ({conf_str})")
        with col_m4:
            exec_time = pipe_meta.get("execution_time_seconds", 0.0)
            st.metric("Pipeline Duration", f"{exec_time:.2f} s")

        # Explicit distinction card: Composite Evidence Score vs Uncalibrated AI Softmax Confidence
        st.markdown(
            build_score_ai_comparison_html(
                score=score,
                level=level,
                ai_verdict=ai_verdict,
                ai_confidence=ai_conf,
                ai_status=ai_summary["model_status"],
                ai_pillar_score=ai_summary["pillar_score"],
                ai_max=ai_summary["pillar_max"],
            ),
            unsafe_allow_html=True,
        )

        # Visual Threat Banner
        st.markdown(
            build_threat_banner_html(
                title=title,
                score=score,
                level=level,
                summary_text=summary_text,
            ),
            unsafe_allow_html=True,
        )

        # Prominent Analyst Review / Indicator Discrepancy Notice when AI flags phishing under <=39 composite score
        discrepancy = assess_score_ai_discrepancy(pipeline_res)
        if discrepancy.get("has_discrepancy"):
            st.markdown(build_discrepancy_notice_html(discrepancy), unsafe_allow_html=True)

        # Five-Pillar Breakdown Table
        st.markdown("##### Five-Pillar Scoring Breakdown")
        st.dataframe(pd.DataFrame(view_data["pillar_rows"]), width="stretch", hide_index=True)
        st.caption(
            f"Score Equation: `{view_data['score_equation']}` — Individual pillars are capped at their independent budgets "
            "(sum of caps = 145); composite synergy, mitigation, and safeguards yield the final [0, 100] score."
        )

        # Orthogonal BEC & Social-Engineering Escalation Strip (separate from 5 pillars)
        bec_view = extract_bec_view_data(pipeline_res.get("bec_analysis"))
        if bec_view["escalation_recommended"] or not bec_view["is_available"] or bec_view["bec_risk_level"] in ("high", "medium"):
            st.markdown("##### Business Email Compromise (BEC) Behavioral Layer (Independent)")
            st.markdown(build_bec_status_banner_html(bec_view), unsafe_allow_html=True)

        # ---------------------------------------------------------------------
        # STEP 4: LAPTOP-FRIENDLY FORENSIC WORKBENCH
        # ---------------------------------------------------------------------
        st.markdown("---")
        st.subheader("3. Forensic Investigation Workbench")

        nav_options = [
            "Authentication & Identity",
            "Business Email Compromise (BEC)",
            "URL Threat Analysis",
            "Attachment Forensics",
            "Email Routing & IP Trace",
            "AI Phishing Classification",
            "Evidence Ledger & Audit Trail",
            "Recommendations & Limitations",
        ]
        active_view = st.radio(
            "Investigation View",
            options=nav_options,
            key="active_forensic_view",
            horizontal=True,
            label_visibility="collapsed",
        )

        # --- VIEW 1: AUTHENTICATION & IDENTITY ---
        if active_view == "Authentication & Identity":
            st.markdown("#### Sender Authentication & Identity Verification")
            auth_data = pipeline_res["auth_result"] or {}
            observed = auth_data.get("observed_evidence", {})
            dns_auth = auth_data.get("dns_authorization", {})

            st.caption(
                f"DNS Authorization: `{dns_auth.get('status', 'disabled_local_only')}` | "
                f"SPF DNS Queried: `{dns_auth.get('spf_dns_performed', False)}` | "
                f"DKIM DNS Queried: `{dns_auth.get('dkim_dns_performed', False)}` | "
                f"DMARC DNS Queried: `{dns_auth.get('dmarc_dns_performed', False)}`"
            )

            col_a1, col_a2, col_a3 = st.columns(3)
            with col_a1:
                spf_ind = auth_data.get("spf", {}).get("independent_result", "not_checked")
                spf_dns_stat = auth_data.get("spf", {}).get("dns_policy", {}).get("lookup_result", "not_checked")
                st.metric("SPF Verification", spf_ind.upper())
                st.caption(
                    f"DNS Policy Lookup: `{spf_dns_stat}`. Independent evaluation requires original SMTP "
                    "connection IP (absent in static `.eml`)."
                )
            with col_a2:
                dkim_res = auth_data.get("dkim", {}).get("overall_result", "none")
                st.metric("DKIM Signature", dkim_res.upper())
                st.caption(
                    auth_data.get("dkim", {}).get(
                        "overall_result_reason", "Cryptographic signature evaluation over raw email bytes."
                    )
                )
            with col_a3:
                dmarc_res = auth_data.get("dmarc", {}).get("result", "not_checked")
                st.metric("DMARC Policy Check", dmarc_res.upper())
                st.caption(auth_data.get("dmarc", {}).get("result_reason", "Evaluated domain alignment against Header From."))

            spf_raw_rec = auth_data.get("spf", {}).get("dns_policy", {}).get("raw_record")
            dmarc_raw_rec = auth_data.get("dmarc", {}).get("dns_lookup", {}).get("raw_record")
            reply_to_val = (pipeline_res.get("parsed_email") or {}).get("email_metadata", {}).get("reply_to")
            _, from_addr_parsed = parseaddr(observed.get("header_from") or "")
            _, reply_to_parsed = parseaddr(reply_to_val or "")
            from_dom_rt = from_addr_parsed.rsplit("@", 1)[-1].lower() if "@" in from_addr_parsed else ""
            reply_dom_rt = reply_to_parsed.rsplit("@", 1)[-1].lower() if "@" in reply_to_parsed else ""
            if not reply_to_val:
                rt_status_str = "NOT PRESENT"
            elif from_dom_rt and reply_dom_rt:
                rt_status_str = "ALIGNED" if from_dom_rt == reply_dom_rt else f"DIVERGENT ({reply_dom_rt} != {from_dom_rt})"
            else:
                rt_status_str = "PRESENT (Unparsed)"

            st.markdown("##### Observed Header Claims vs Independent Verification")
            auth_rows = [
                {"Attribute": "Header From", "Observed Value": observed.get("header_from") or "(None)", "Trust / Status": "UNTRUSTED (Sender Controlled)"},
                {"Attribute": "Reply-To Header", "Observed Value": reply_to_val or "(None)", "Trust / Status": rt_status_str},
                {"Attribute": "Return-Path", "Observed Value": observed.get("return_path") or "(None)", "Trust / Status": observed.get("envelope_domain_trust", "UNTRUSTED")},
                {"Attribute": "Received-SPF Header", "Observed Value": observed.get("received_spf_header") or "(None)", "Trust / Status": observed.get("received_spf_trust", "UNTRUSTED")},
                {"Attribute": "SPF DNS TXT Record", "Observed Value": spf_raw_rec or f"Not retrieved ({spf_dns_stat})", "Trust / Status": f"DNS Policy Lookup ({spf_dns_stat})"},
                {"Attribute": "DMARC DNS TXT Record", "Observed Value": dmarc_raw_rec or f"Not retrieved ({dmarc_res})", "Trust / Status": f"DNS Policy Lookup ({dmarc_res})"},
                {"Attribute": "DKIM Signatures Found", "Observed Value": f"{observed.get('dkim_signature_headers_count', 0)} signature header(s)", "Trust / Status": f"DKIM Status: {dkim_res.upper()}"},
            ]
            st.dataframe(pd.DataFrame(auth_rows), width="stretch", hide_index=True)

        # --- VIEW 2: URL THREAT ANALYSIS ---
        elif active_view == "URL Threat Analysis":
            st.markdown("#### Embedded Link & URL Threat Analysis")
            url_data = pipeline_res["url_result"] or {}
            total_u = url_data.get("total_urls_analyzed", 0)
            max_u_score = url_data.get("max_risk_score", 0)
            u_level = url_data.get("overall_url_risk_level", "none")
            url_recon = view_data["url_reconciliation"]

            col_u1, col_u2, col_u3, col_u4 = st.columns(4)
            with col_u1:
                st.metric("Total URLs Analyzed", total_u)
            with col_u2:
                st.metric("Max URL Score (Mod. 3)", f"{max_u_score} / 100")
            with col_u3:
                st.metric(
                    "URL Pillar Score (Ledger)",
                    f"{url_recon['capped_pillar_score']} / {url_recon['pillar_max']}",
                )
            with col_u4:
                st.metric("Overall URL Level", u_level.upper())

            ti_stat = html.escape(str(url_data.get("threat_intel_status", "not_checked")), quote=True)
            st.markdown(
                f'<div class="soc-panel-note"><b>Static Offline Heuristics Only:</b> URLs are never visited, fetched, or resolved via DNS. Threat intelligence reputation status: <code>{ti_stat}</code>.</div>',
                unsafe_allow_html=True,
            )

            if total_u > 0 and view_data["url_rows"]:
                st.markdown("##### Per-URL Heuristic Findings (Standalone Module 3 Scale: 0–100)")
                st.dataframe(pd.DataFrame(view_data["url_rows"]), width="stretch", hide_index=True)

                if url_recon["has_risk_data"] and url_recon["ledger_rows"]:
                    st.markdown("##### URL-to-Pillar Normalization & Evidence Ledger Reconciliation")
                    st.dataframe(pd.DataFrame(url_recon["ledger_rows"]), width="stretch", hide_index=True)
                    st.markdown(
                        f'<div class="soc-panel-note">{html.escape(url_recon["methodology_note"], quote=True)}</div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.success("No embedded URLs were detected in this email.")

        # --- VIEW 3: ATTACHMENT FORENSICS ---
        elif active_view == "Attachment Forensics":
            st.markdown("#### Attachment Forensics & Metadata Inspection")
            parsed_email_data = pipeline_res.get("parsed_email") or {}
            attachments_list = parsed_email_data.get("attachments")
            att_pillar = pillar_scores.get("attachment_threats", {}) if isinstance(pillar_scores, dict) else {}
            att_score_val = att_pillar.get("score", 0)
            att_status_val = str(att_pillar.get("status", "not_evaluated")).upper()

            st.markdown(
                '<div class="soc-panel-note"><b>Metadata-Only Inspection:</b> Attachment payloads were decoded in-memory solely to compute byte sizes and SHA-256 hashes. Payloads were NEVER written to disk, unpacked, executed, or antivirus/malware scanned.</div>',
                unsafe_allow_html=True,
            )

            if not isinstance(attachments_list, list) or len(attachments_list) == 0:
                col_at1, col_at2 = st.columns(2)
                with col_at1:
                    st.metric("Attachments Detected", 0)
                with col_at2:
                    st.metric("Attachment Pillar Score", f"{att_score_val} / {att_pillar.get('max_possible', 35)}")
                st.markdown(
                    '<div class="soc-panel-note">No file attachments or inline payload streams were detected. (Absence of attachments does not confirm message safety.)</div>',
                    unsafe_allow_html=True,
                )
            else:
                dangerous_cnt = sum(1 for a in attachments_list if isinstance(a, dict) and a.get("is_dangerous_extension"))
                double_cnt = sum(1 for a in attachments_list if isinstance(a, dict) and a.get("has_double_extension"))
                mismatch_cnt = sum(1 for a in attachments_list if isinstance(a, dict) and a.get("is_mime_mismatch"))

                col_at1, col_at2, col_at3, col_at4 = st.columns(4)
                with col_at1:
                    st.metric("Attachments Detected", len(attachments_list))
                with col_at2:
                    st.metric("Dangerous Extensions", dangerous_cnt)
                with col_at3:
                    st.metric("Double Ext / MIME Mismatch", f"{double_cnt} / {mismatch_cnt}")
                with col_at4:
                    st.metric("Attachment Pillar Score", f"{att_score_val} / {att_pillar.get('max_possible', 35)} ({att_status_val})")

                st.dataframe(pd.DataFrame(view_data["attachment_rows"]), width="stretch", hide_index=True)

                att_evidence = [
                    ev for ev in risk_report.get("evidence", [])
                    if isinstance(ev, dict) and ev.get("pillar") == "attachment_threats"
                ]
                if att_evidence:
                    st.markdown("##### Scored Attachment Risk Indicators")
                    for ev in att_evidence:
                        st.warning(
                            f"**{ev.get('title', 'Indicator')}** (+{ev.get('score_contribution', 0)} pts) — "
                            f"{ev.get('explanation', '')}"
                        )

        # --- VIEW 4: ROUTING & IP TRACE ---
        elif active_view == "Email Routing & IP Trace":
            st.markdown("#### Email Transmission Hop Trace & IP Infrastructure")
            routing_data = pipeline_res.get("routing_result") or {}
            routing_summary = view_data["routing_summary"]
            hops = routing_data.get("hops", []) if isinstance(routing_data, dict) else []
            trust_info = routing_data.get("trust_analysis", {}) if isinstance(routing_data, dict) else {}
            route_order = routing_data.get("route_order", {}) if isinstance(routing_data, dict) else {}
            geo_summary = routing_data.get("geolocation_summary", {}) if isinstance(routing_data, dict) else {}

            col_r1, col_r2, col_r3 = st.columns(3)
            with col_r1:
                st.metric("Total Mail Server Hops", routing_summary["total_hops"])
            with col_r2:
                st.metric("Usable Routing Hops", routing_summary["usable_hops"])
            with col_r3:
                st.metric(
                    "Trusted / Untrusted Hops",
                    f"{trust_info.get('trusted_hops_count', 0)} / {trust_info.get('untrusted_hops_count', len(hops))}",
                )

            st.markdown(build_routing_status_banner_html(routing_summary), unsafe_allow_html=True)

            st.caption(
                f"GeoIP Provider: `{geo_summary.get('provider_used', 'None')}` | "
                f"Public IPs Eligible: `{geo_summary.get('eligible_public_ips', 0)}` | "
                f"Geolocated: `{geo_summary.get('geolocated_ips', 0)}`. "
                f"{geo_summary.get('forensic_disclaimer', 'IP geolocation reflects server infrastructure only, never human sender location.')}"
            )
            if geo_summary.get("geoip_init_error"):
                st.warning(f"Offline GeoIP Unavailable: {geo_summary['geoip_init_error']}")
            if trust_info.get("summary"):
                st.markdown(
                    f'<div class="soc-panel-note"><b>Trust Boundary Assessment:</b> {html.escape(str(trust_info["summary"]), quote=True)}</div>',
                    unsafe_allow_html=True,
                )
            if route_order.get("ordering_notes"):
                st.caption(
                    f"Order (Header): `{route_order.get('header_order', [])}` | "
                    f"Order (Chronological): `{route_order.get('chronological_order', [])}` — {route_order['ordering_notes']}"
                )

            if view_data["hop_rows"]:
                st.dataframe(pd.DataFrame(view_data["hop_rows"]), width="stretch", hide_index=True)
            else:
                st.markdown(
                    '<div class="soc-panel-note">No Received headers found to reconstruct routing timeline.</div>',
                    unsafe_allow_html=True,
                )

            if view_data["unique_ip_rows"]:
                st.markdown("##### Unique Extracted IPs & Offline GeoIP Status")
                st.dataframe(pd.DataFrame(view_data["unique_ip_rows"]), width="stretch", hide_index=True)

        # --- VIEW 5: AI PHISHING CLASSIFICATION ---
        elif active_view == "AI Phishing Classification":
            st.markdown("#### Pretrained AI Intent Classification")
            ai_view_data = pipeline_res["ai_result"] or {}
            classification = ai_view_data.get("classification", {})
            model_meta = ai_view_data.get("model_metadata", {})

            col_ai1, col_ai2, col_ai3, col_ai4 = st.columns(4)
            with col_ai1:
                verdict_val = classification.get("semantic_verdict") or ai_view_data.get("verdict", "unknown")
                st.metric("AI Semantic Verdict", str(verdict_val).upper())
            with col_ai2:
                policy_val = classification.get("output_policy") or ai_view_data.get("output_policy") or "UNKNOWN"
                st.metric("AI Output Policy", str(policy_val))
            with col_ai3:
                confidence_val = classification.get("confidence")
                if confidence_val is None:
                    confidence_val = ai_view_data.get("confidence")
                conf_display = f"{confidence_val:.4f}" if isinstance(confidence_val, (int, float)) else "N/A"
                st.metric("Model Softmax Confidence", conf_display)
            with col_ai4:
                st.metric("Analysis Status", str(ai_view_data.get("analysis_status", "unknown")).upper())

            model_status_val = str(model_meta.get("model_status") or ai_view_data.get("analysis_status") or "unavailable").lower()
            detailed_ai_state = ai_summary.get("detailed_model_status") or model_meta.get("status_detail") or model_status_val.upper()
            if model_status_val == "unavailable":
                st.error(
                    f"{detailed_ai_state}: {model_meta.get('error_reason') or 'Local model cache missing.'} "
                    "Automatic Hugging Face downloads remain disabled by default (enable explicit sidebar opt-in if desired). "
                    "No benign or phishing AI classification was assigned."
                )
            elif model_status_val == "error":
                st.error(
                    f"{detailed_ai_state}: {model_meta.get('error_reason') or 'Model loading or inference raised an error.'} "
                    "No benign or phishing AI classification was assigned."
                )
            elif detailed_ai_state == "MODEL OUTPUT INVALID":
                st.warning(
                    "MODEL OUTPUT INVALID: Transformer returned malformed or unverified output labels; "
                    "Pillar 3 awarded 0 threat points."
                )
            elif str(classification.get("output_policy") or ai_view_data.get("output_policy") or "").upper() == "UNCERTAIN":
                st.info(
                    "MODEL OUTPUT UNCERTAIN (MODEL LOADED): Raw transformer label lacked corroborating credential/OTP/coercion "
                    "intent cues or confidence was below threshold; Pillar 3 awarded 0 threat points."
                )
            elif model_status_val == "loaded":
                st.success("MODEL LOADED — Transformer classification executed on local/session weights.")

            if discrepancy.get("has_discrepancy"):
                st.markdown(build_discrepancy_notice_html(discrepancy), unsafe_allow_html=True)

            st.markdown(
                '<div class="soc-panel-note"><b>Epistemic Calibration Caveat:</b> Pretrained DistilBERT softmax scores represent sequence affinity inside the model\'s training corpus — <b>NOT</b> a calibrated real-world Bayesian probability of maliciousness. Pillar 3 contributes at most 25 pts and should always be weighed alongside cryptographic, URL, routing, and attachment indicators.</div>',
                unsafe_allow_html=True,
            )

            st.markdown("##### Model Architecture & Inference Telemetry")
            st.dataframe(pd.DataFrame(view_data["ai_rows"]), width="stretch", hide_index=True)

        # --- VIEW 6: EVIDENCE LEDGER & AUDIT TRAIL ---
        elif active_view == "Evidence Ledger & Audit Trail":
            st.markdown("#### Itemized Evidence Ledger")
            evidence_items = risk_report.get("evidence", [])

            if evidence_items:
                ledger_rows = []
                for ev in evidence_items:
                    ledger_rows.append({
                        "Evidence ID": ev.get("id"),
                        "Pillar": ev.get("pillar"),
                        "Severity": ev.get("severity", "none").upper(),
                        "Confidence Category": ev.get("confidence_category", "heuristic"),
                        "Base Pts": ev.get("base_points", 0),
                        "Count": ev.get("occurrence_count", 1),
                        "Raw Pts": ev.get("raw_points", 0),
                        "Dampened Pts": ev.get("dampened_points", 0),
                        "Cap Reduction": ev.get("pillar_cap_reduction", 0),
                        "Effective Contribution": ev.get("effective_contribution", 0),
                        "Forensic Explanation": ev.get("explanation", ""),
                    })
                st.dataframe(pd.DataFrame(ledger_rows), width="stretch", hide_index=True)
            else:
                st.markdown(
                    '<div class="soc-panel-note">No risk evidence indicators were triggered.</div>',
                    unsafe_allow_html=True,
                )

            st.markdown("##### Dual-Pathway Mathematical Audit Trail")
            p_raw = metadata.get("pillar_raw_points_sum", 0)
            p_dim = metadata.get("multi_occurrence_dampening_reduction", 0)
            p_damp = metadata.get("pillar_dampened_points_sum", 0)
            p_cap = metadata.get("pillar_cap_reduction", 0)
            p_capped = metadata.get("capped_pillar_scores_sum", 0)
            syn_b = metadata.get("synergy_bonus", 0)
            mit_d = metadata.get("mitigation_discount", 0)
            safeguard_r = metadata.get("single_signal_safeguard_reduction", 0)
            floor_a = metadata.get("critical_floor_adjustment", 0)
            clamp_a = metadata.get("clamp_adjustment", 0)
            reconciliation_formula = metadata.get("mathematical_reconciliation") or f"final_risk_score ({score}) = {math_terms}"

            l_raw = metadata.get("raw_signal_points_sum", 0)
            l_damp = metadata.get("dampened_points_sum", 0)
            adj_summary = f"+ {syn_b} Synergy - {mit_d} Mitigation"
            if safeguard_r:
                adj_summary += f" - {safeguard_r} Safeguard"
            if floor_a:
                adj_summary += f" + {floor_a} Critical Floor"
            if clamp_a:
                adj_summary += f" + ({clamp_a}) Clamp"

            safe_formula = html.escape(str(reconciliation_formula), quote=True)
            safe_adj_summary = html.escape(str(adj_summary), quote=True)
            safe_score_disp = html.escape(str(score), quote=True)
            st.markdown(
                f"""
                <div class="audit-box">
                <b>1. Pillar Vectors Pathway:</b><br/>
                &nbsp;&nbsp;{html.escape(str(p_raw), quote=True)} Raw Signal Pts - {html.escape(str(p_dim), quote=True)} Diminishing Returns = {html.escape(str(p_damp), quote=True)} Pre-Cap (Dampened) Pts<br/>
                &nbsp;&nbsp;{html.escape(str(p_damp), quote=True)} Pre-Cap Pts - {html.escape(str(p_cap), quote=True)} Budget Cap Reduction = {html.escape(str(p_capped), quote=True)} Capped Pillar Pts<br/>
                &nbsp;&nbsp;{html.escape(str(p_capped), quote=True)} Capped Pts {safe_adj_summary} = <b>{safe_score_disp} Final Risk Score</b><br/><br/>
                <b>2. Evidence Ledger Pathway:</b><br/>
                &nbsp;&nbsp;{html.escape(str(l_raw), quote=True)} Total Raw Points (including synergy) - {html.escape(str(p_dim), quote=True)} Diminishing Returns Reduction = {html.escape(str(l_damp), quote=True)} Total Dampened Points<br/>
                &nbsp;&nbsp;{html.escape(str(l_damp), quote=True)} Total Dampened Points - {html.escape(str(p_cap), quote=True)} Budget Cap Reduction (- {html.escape(str(mit_d), quote=True)} Mit, - {html.escape(str(safeguard_r), quote=True)} Safeguard, + {html.escape(str(floor_a), quote=True)} Floor, + {html.escape(str(clamp_a), quote=True)} Clamp) = <b>{safe_score_disp} Final Risk Score</b><br/><br/>
                <b>3. Scorer Reconciliation Formula:</b><br/>
                &nbsp;&nbsp;{safe_formula}
                </div>
                """,
                unsafe_allow_html=True,
            )

        # --- VIEW 7: RECOMMENDATIONS & LIMITATIONS ---
        elif active_view == "Recommendations & Limitations":
            st.markdown("#### Recommended Investigative Actions & Mitigation")
            recs = view_data.get("recommended_actions", [])
            for i, r in enumerate(recs, 1):
                st.markdown(f"**{i}.** {r}")

            st.markdown("##### Missing or Inconclusive Evidence")
            if view_data["missing_items"]:
                for m_item in view_data["missing_items"]:
                    st.warning(f"**{m_item['field']}**: {m_item['reason']}")
            else:
                st.markdown(
                    '<div class="soc-panel-note">No missing evidence categories were flagged.</div>',
                    unsafe_allow_html=True,
                )

            st.markdown("##### Standard Forensic Limitations")
            limits = risk_report.get("limitations", [])
            for lim in limits:
                st.caption(f"• {lim}")

        # --- VIEW 8: BUSINESS EMAIL COMPROMISE (BEC) ANALYSIS ---
        elif active_view == "Business Email Compromise (BEC)":
            st.markdown("#### Business Email Compromise (BEC) Analysis")
            st.markdown(
                f'<div class="soc-panel-note"><b>Independent Layer Notice:</b> {html.escape(bec_view["disclosure_note"], quote=True)}</div>',
                unsafe_allow_html=True,
            )
            st.markdown(build_bec_status_banner_html(bec_view), unsafe_allow_html=True)

            col_b1, col_b2, col_b3, col_b4 = st.columns(4)
            with col_b1:
                st.metric("BEC Analysis Status", str(bec_view["analysis_status"]).upper())
            with col_b2:
                st.metric("BEC Risk Level", str(bec_view["bec_risk_level"]).upper())
            with col_b3:
                esc_label = (
                    "RECOMMENDED"
                    if bec_view["escalation_recommended"]
                    else ("MANUAL CHECK" if not bec_view["is_available"] else "NOT TRIGGERED")
                )
                st.metric("Analyst Escalation", esc_label)
            with col_b4:
                st.metric("Triggered BEC Rules", str(len(bec_view["rule_rows"])) if bec_view["is_available"] else "Unavailable")

            st.markdown("##### Detected BEC Patterns")
            if not bec_view["is_available"]:
                st.warning(bec_view["error_message"] or "BEC analysis was unavailable; patterns could not be evaluated.")
            elif bec_view["detected_patterns"]:
                st.dataframe(
                    pd.DataFrame([{"Detected Pattern Category": p} for p in bec_view["detected_patterns"]]),
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.markdown(
                    '<div class="soc-panel-note">No corroborated BEC patterns detected.</div>',
                    unsafe_allow_html=True,
                )

            st.markdown("##### Triggered Rules & Corroboration Rationale")
            if not bec_view["is_available"]:
                st.info("Triggered rules are unavailable because BEC analysis did not complete.")
            elif bec_view["rule_rows"]:
                st.dataframe(pd.DataFrame(bec_view["rule_rows"]), width="stretch", hide_index=True)
            else:
                st.markdown(
                    '<div class="soc-panel-note">Zero BEC rules triggered across evaluated headers and text.</div>',
                    unsafe_allow_html=True,
                )

            if bec_view["corroborated_rows"]:
                st.markdown("##### Corroborated Evidence Groups")
                st.dataframe(pd.DataFrame(bec_view["corroborated_rows"]), width="stretch", hide_index=True)

            col_bi1, col_bi2 = st.columns(2)
            with col_bi1:
                st.markdown("##### Identity Observations (Domain & Role Scope Only)")
                if bec_view["identity_rows"]:
                    st.dataframe(pd.DataFrame(bec_view["identity_rows"]), width="stretch", hide_index=True)
                else:
                    st.caption("Identity observations unavailable.")
            with col_bi2:
                st.markdown("##### Contextual & Behavioral Modifiers")
                if bec_view["modifier_rows"]:
                    st.dataframe(pd.DataFrame(bec_view["modifier_rows"]), width="stretch", hide_index=True)
                else:
                    st.caption("Contextual modifiers unavailable.")

            st.markdown("##### BEC Analysis Limitations")
            for lim in bec_view["limitations"]:
                st.caption(f"• {lim}")

        # ---------------------------------------------------------------------
        # STEP 5: PDF REPORT EXPORT INTEGRATION
        # ---------------------------------------------------------------------
        st.markdown("---")
        st.subheader("4. Official Forensic Intelligence Report Export")
        st.caption("Compile an auditable, timestamped ReportLab PDF dossier directly from the active investigation state.")

        pdf_col1, pdf_col2 = st.columns([1, 2])

        with pdf_col1:
            gen_pdf_btn = st.button("Generate PDF Investigation Report", type="secondary", width="stretch")

        if gen_pdf_btn:
            active_case_id = (
                st.session_state.get("case_id")
                or pipeline_res.get("case_id")
                or sync_case_id_for_artifact(
                    st.session_state, st.session_state.get("active_artifact_bytes")
                )
            )
            with st.spinner("Compiling ReportLab Forensic PDF Document..."):
                with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
                    temp_pdf_path = tf.name

                try:
                    generate_forensic_pdf(
                        email_data=pipeline_res["parsed_email"],
                        auth_data=pipeline_res["auth_result"],
                        url_data=pipeline_res["url_result"],
                        routing_data=pipeline_res["routing_result"],
                        ai_data=pipeline_res["ai_result"],
                        bec_data=pipeline_res.get("bec_analysis"),
                        risk_data=pipeline_res["risk_report"],
                        output_path=temp_pdf_path,
                        case_id=active_case_id,
                        include_body_excerpt=True,
                    )
                    with open(temp_pdf_path, "rb") as fh:
                        st.session_state["generated_pdf_bytes"] = fh.read()
                except Exception as exc:
                    st.session_state["generated_pdf_bytes"] = None
                    st.error(f"PDF Investigation Report generation failed: {exc}")
                finally:
                    if os.path.exists(temp_pdf_path):
                        os.remove(temp_pdf_path)

        with pdf_col2:
            if st.session_state.get("generated_pdf_bytes"):
                pdf_b = st.session_state["generated_pdf_bytes"]
                if pdf_b.startswith(b"%PDF-"):
                    sha256_hash = hashlib.sha256(pdf_b).hexdigest()
                    active_case_id = (
                        st.session_state.get("case_id")
                        or pipeline_res.get("case_id")
                        or "CASE-UNASSIGNED"
                    )
                    out_filename = build_pdf_report_filename(active_case_id)
                    st.download_button(
                        label="Download Official Forensic Report (PDF)",
                        data=pdf_b,
                        file_name=out_filename,
                        mime="application/pdf",
                        type="primary",
                        width="stretch",
                    )
                    st.caption(
                        f"Valid `%PDF-` artifact ({len(pdf_b):,} bytes) | "
                        f"SHA-256: `{sha256_hash[:16]}...{sha256_hash[-8:]}`"
                    )
                else:
                    st.error("Error: Generated artifact does not contain a valid %PDF- header.")
