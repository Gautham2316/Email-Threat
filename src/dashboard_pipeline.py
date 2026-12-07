"""
src/dashboard_pipeline.py
=========================
Module 8: Analysis Pipeline Orchestration for Interactive Forensic Dashboard
SIH 2026 — AI-Powered Email Threat Detection and Forensic Intelligence Platform

This module bridges the web UI (Module 8) with the existing forensic analysis
engines (Modules 1 through 6) and reporting system (Module 7).

KEY ARCHITECTURAL RESPONSIBILITIES:
1. Accept input either as a filesystem path or as in-memory raw bytes (from file upload).
2. Enforce defensive validation (25 MB limit, .eml format, non-empty content).
3. Securely handle temporary disk artifacts and guarantee safe cleanup.
4. Orchestrate Modules 1 to 6 deterministically, preserving byte fidelity for DKIM.
5. Return a unified, structured analysis payload containing all intermediate forensic
   dictionaries needed for interactive UI tabs, audit trails, and PDF export.
6. Provide safe text extraction and defanging helpers for untrusted email content.
"""
from __future__ import annotations

import hashlib
import html
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Callable

from src.email_parser import parse_email_file, MAX_FILE_SIZE_BYTES
from src.auth_verifier import verify_authentication
from src.url_analyzer import analyze_urls, defang_url
from src.routing_analyzer import analyze_email_routing
from src.ai_text_analyzer import analyze_email_text, derive_detailed_model_status, format_model_status_label
from src.bec_analyzer import BEC_ANALYZER_VERSION, analyze_bec_indicators
from src.risk_scorer import calculate_email_risk


PIPELINE_VERSION: str = "1.0.0"

# Exact SHA-256 digest of the bundled samples/dkim_signed.eml fixture
DKIM_DEMO_FIXTURE_SHA256: str = (
    "18d8790c953075b2d3f79532e46d58b19f1590dbbca4cbbd0887f2b42195ee2d"
)
DKIM_DEMO_SELECTOR_DOMAIN: bytes = b"test2026._domainkey.example.com"


def resolve_demo_fixture_dkim_dns(
    raw_bytes: bytes,
    mock_file_path: str | None = None,
    *,
    allow_live_dns: bool = False,
) -> Callable[[bytes, float], bytes | None] | None:
    """
    Construct a scoped DKIM DNS resolver specifically and exclusively for the
    bundled offline demo fixture (samples/dkim_signed.eml).

    Security & Integrity Guarantees:
    1. Positive Fixture Identification: ONLY activated if the raw email bytes match
       DKIM_DEMO_FIXTURE_SHA256 exactly. Domain or selector names alone NEVER trigger it.
    2. Zero Fabrication: Reads the genuine public key from samples/dkim_dns_mock.txt
       on demand and validates that it is present, non-empty, and contains a valid DKIM tag.
    3. Fail-Closed Design: If the mock file is missing or malformed, raises an explicit
       exception which auth_verifier marks as permerror (never a false pass).
    4. Scope Isolation: For any selector/domain other than test2026._domainkey.example.com,
       delegates to dkim.get_txt ONLY when allow_live_dns=True; otherwise returns None.
    5. Invariance: Returns None for any other email artifact, preserving the configured
       allow_live_dns policy.
    """
    if not isinstance(raw_bytes, bytes) or len(raw_bytes) == 0:
        return None

    calculated_hash = hashlib.sha256(raw_bytes).hexdigest()
    if calculated_hash != DKIM_DEMO_FIXTURE_SHA256:
        return None

    if mock_file_path is None:
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        mock_file_path = os.path.join(project_root, "samples", "dkim_dns_mock.txt")

    def _demo_dkim_dns(name: bytes, timeout: float = 5.0) -> bytes | None:
        normalized = (
            name.strip(b".").lower()
            if isinstance(name, bytes)
            else str(name).encode().strip(b".").lower()
        )
        if normalized == DKIM_DEMO_SELECTOR_DOMAIN:
            if not os.path.isfile(mock_file_path):
                raise FileNotFoundError(f"DKIM mock DNS file not found: {mock_file_path}")
            with open(mock_file_path, "r", encoding="utf-8") as f:
                record = f.read().strip()
            if not record or "v=DKIM1" not in record or "p=" not in record:
                raise ValueError(f"Malformed or empty DKIM record in {mock_file_path}")
            return record.encode("utf-8")
        if not allow_live_dns:
            return None
        import dkim
        return dkim.get_txt(name, timeout=timeout)

    return _demo_dkim_dns


def validate_email_input(
    input_data: str | bytes,
    original_filename: str | None = None,
) -> tuple[bool, str | None]:
    """
    Validate that the provided input is a valid .eml file or byte payload.

    Parameters
    ----------
    input_data : str | bytes
        Filesystem path to .eml file or raw in-memory bytes.
    original_filename : str, optional
        Filename when input_data is bytes.

    Returns
    -------
    tuple[bool, str | None]
        (True, None) if valid, or (False, "error message") if invalid.
    """
    if input_data is None:
        return False, "Input data is None. Please provide a valid .eml file."

    if isinstance(input_data, bytes):
        if len(input_data) == 0:
            return False, "Uploaded file is empty (0 bytes)."
        if len(input_data) > MAX_FILE_SIZE_BYTES:
            size_mb = len(input_data) / (1024 * 1024)
            limit_mb = MAX_FILE_SIZE_BYTES / (1024 * 1024)
            return False, f"Uploaded file exceeds size limit ({size_mb:.1f} MB > {limit_mb:.0f} MB)."
        if original_filename:
            base, ext = os.path.splitext(original_filename)
            if ext.lower() != ".eml":
                return False, f"File '{original_filename}' does not have a .eml extension."
        return True, None

    if isinstance(input_data, str):
        if not input_data.strip():
            return False, "File path string is empty."
        if not os.path.exists(input_data):
            return False, f"Email file not found at: '{input_data}'"
        if not os.path.isfile(input_data):
            return False, f"Path is not a regular file: '{input_data}'"
        base, ext = os.path.splitext(input_data)
        if ext.lower() != ".eml":
            return False, f"File '{input_data}' must have a .eml extension."
        size = os.path.getsize(input_data)
        if size == 0:
            return False, f"Email file '{input_data}' is empty (0 bytes)."
        if size > MAX_FILE_SIZE_BYTES:
            size_mb = size / (1024 * 1024)
            limit_mb = MAX_FILE_SIZE_BYTES / (1024 * 1024)
            return False, f"File exceeds size limit ({size_mb:.1f} MB > {limit_mb:.0f} MB)."
        return True, None

    return False, f"Unsupported input type '{type(input_data).__name__}'. Expected str or bytes."


def defang_content_text(text: str) -> str:
    """
    Defang URLs and suspicious protocols in arbitrary plain text for safe UI rendering.
    """
    if not text:
        return ""
    # Defang http/https schemes
    defanged = re.sub(r"https?://", lambda m: "hxxps://" if "https" in m.group(0).lower() else "hxxp://", text)
    # Defang domain dots in obvious URL-like contexts
    defanged = re.sub(r"(hxxps?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=]+)", lambda m: m.group(1).replace(".", "[.]"), defanged)
    return defanged


def extract_safe_email_preview(
    parsed_email: dict[str, Any],
    max_body_chars: int = 500,
) -> dict[str, Any]:
    """
    Extract safe, sanitized, and defanged preview metadata suitable for UI cards.

    Guarantees:
    - Never renders active HTML or scripts.
    - Defangs any URLs found in subject or snippet.
    - Truncates body safely to prevent UI overflow.
    """
    if not parsed_email or not isinstance(parsed_email, dict):
        return {
            "subject": "(No metadata)",
            "from": "(Unknown)",
            "to": [],
            "date": "(Not specified)",
            "message_id": None,
            "body_preview": "(No body content)",
            "url_count": 0,
            "is_multipart": False,
        }

    meta = parsed_email.get("email_metadata", {})
    body = parsed_email.get("body", {})
    plain_text = body.get("plain_text") or parsed_email.get("body_text") or ""
    html_text = body.get("html") or ""

    # Choose plain text first, or strip scripts/styles/tags if only html is present
    display_body = plain_text
    if not display_body and html_text:
        cleaned_html = re.sub(r"(?is)<(script|style).*?>.*?(</\1>)", " ", html_text)
        cleaned_html = re.sub(r"(?is)<[^>]+>", " ", cleaned_html)
        display_body = " ".join(html.unescape(cleaned_html).split())

    if len(display_body) > max_body_chars:
        snippet = display_body[:max_body_chars] + " ... [TRUNCATED FOR FORENSIC PREVIEW]"
    else:
        snippet = display_body or "(No readable text body found in message)"

    defanged_subject = defang_content_text(meta.get("subject") or "(No Subject)")
    defanged_snippet = defang_content_text(snippet)

    return {
        "subject": defanged_subject,
        "from": meta.get("from") or "(No Sender Specified)",
        "reply_to": meta.get("reply_to") or "(Not specified)",
        "to": meta.get("to") or [],
        "cc": meta.get("cc") or [],
        "date": meta.get("date") or "(Date Header Missing)",
        "message_id": meta.get("message_id") or "(No Message-ID)",
        "body_preview": defanged_snippet,
        "url_count": len(parsed_email.get("urls", [])),
        "is_multipart": bool(plain_text and html_text),
    }


def _normalize_bec_pipeline_config(
    trusted_org_domains: Any = None,
    bec_config: Any = None,
    warnings: list[str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """
    Build a strictly defensive, offline-only BEC configuration from explicit
    analyst parameters without ever inferring org domains from To/Cc recipients.
    """
    warn_list = warnings if warnings is not None else []
    explicit_trusted: list[str] = []
    seen_trusted: set[str] = set()
    resolved_cfg: dict[str, Any] = {}

    if bec_config is not None:
        if not isinstance(bec_config, dict):
            warn_list.append(
                f"Optional bec_config ignored (expected dict, got {type(bec_config).__name__})."
            )
        else:
            raw_cfg_orgs = bec_config.get("trusted_org_domains")
            if raw_cfg_orgs is None:
                raw_cfg_orgs = bec_config.get("org_domains")
            if raw_cfg_orgs is not None:
                if isinstance(raw_cfg_orgs, (list, tuple, set, frozenset)):
                    for item in raw_cfg_orgs:
                        if isinstance(item, str) and item.strip():
                            dom = item.strip().lower()
                            if dom not in seen_trusted:
                                seen_trusted.add(dom)
                                explicit_trusted.append(dom)
                else:
                    warn_list.append("Malformed bec_config trusted_org_domains ignored.")

            extra_free = bec_config.get("additional_freemail_domains")
            if extra_free is not None:
                if isinstance(extra_free, (list, tuple, set, frozenset)):
                    clean_free = [
                        item.strip().lower()
                        for item in extra_free
                        if isinstance(item, str) and item.strip()
                    ]
                    if clean_free:
                        resolved_cfg["additional_freemail_domains"] = clean_free
                else:
                    warn_list.append("Malformed bec_config additional_freemail_domains ignored.")

    if trusted_org_domains is not None:
        if isinstance(trusted_org_domains, (list, tuple, set, frozenset)):
            for item in trusted_org_domains:
                if isinstance(item, str) and item.strip():
                    dom = item.strip().lower()
                    if dom not in seen_trusted:
                        seen_trusted.add(dom)
                        explicit_trusted.append(dom)
        elif isinstance(trusted_org_domains, str) and trusted_org_domains.strip():
            for part in trusted_org_domains.split(","):
                dom = part.strip().lower()
                if dom and dom not in seen_trusted:
                    seen_trusted.add(dom)
                    explicit_trusted.append(dom)
        else:
            warn_list.append(
                f"Malformed trusted_org_domains ignored (unexpected type {type(trusted_org_domains).__name__})."
            )

    if explicit_trusted:
        resolved_cfg["trusted_org_domains"] = explicit_trusted

    return resolved_cfg, explicit_trusted


def _build_unavailable_bec_result(reason: str) -> dict[str, Any]:
    """
    Construct an explicit error/unavailable BEC payload when Module 5B fails.
    Never represents unavailability as 'none' or safe.
    """
    return {
        "analysis_status": "unavailable",
        "analyzer_version": BEC_ANALYZER_VERSION,
        "bec_risk_level": "unavailable",
        "detected_patterns": [],
        "rule_evaluations": [],
        "triggered_rules": [],
        "corroborated_evidence": [],
        "identity_observations": {},
        "contextual_modifiers": {},
        "escalation_recommended": False,
        "error": reason,
        "limitations": [
            reason,
            "BEC social-engineering evaluation could not complete; absence of BEC findings does NOT indicate this message is safe from impersonation or payment fraud.",
        ],
    }


def run_forensic_pipeline(
    eml_input: str | bytes,
    *,
    original_filename: str | None = None,
    case_id: str | None = None,
    allow_live_dns: bool = False,
    allow_model_download: bool = False,
    trusted_hosts: list[str] | None = None,
    geoip_db_path: str | None = None,
    trusted_org_domains: list[str] | None = None,
    bec_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Execute Modules 1 through 6 on an email artifact and return the unified
    forensic analysis payload.

    Parameters
    ----------
    eml_input : str | bytes
        Filesystem path to .eml file or raw in-memory bytes of the .eml artifact.
    original_filename : str, optional
        Original filename if eml_input is bytes.
    case_id : str, optional
        Case or ticket reference ID (e.g. 'SIH-2026-CASE-001').
    allow_live_dns : bool, optional
        Explicit per-run authorization for live DNS queries (default: False).
    allow_model_download : bool, optional
        Explicit per-run authorization for Hugging Face model downloads (default: False).

    Returns
    -------
    dict[str, Any]
        Structured payload containing:
        - status: 'success' | 'error'
        - case_id: str
        - filename: str
        - file_size_bytes: int
        - raw_bytes: bytes (preserved for DKIM & PDF export)
        - parsed_email: dict (Module 1)
        - auth_result: dict (Module 2)
        - url_result: dict (Module 3)
        - routing_result: dict (Module 4)
        - ai_result: dict (Module 5)
        - bec_analysis: dict (Module 5B standalone BEC & social-engineering layer)
        - risk_report: dict (Module 6)
        - safe_preview: dict
        - pipeline_metadata: dict
        - errors: list[str]
        - warnings: list[str]
    """
    start_time = time.time()
    errors: list[str] = []
    warnings: list[str] = []
    modules_executed: list[str] = []

    case_id = case_id or f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    resolved_bec_cfg, explicit_bec_orgs = _normalize_bec_pipeline_config(
        trusted_org_domains=trusted_org_domains,
        bec_config=bec_config,
        warnings=warnings,
    )

    # 1. Input Validation
    is_valid, validation_error = validate_email_input(eml_input, original_filename)
    if not is_valid:
        exec_duration = time.time() - start_time
        filename = original_filename or (os.path.basename(eml_input) if isinstance(eml_input, str) else "unknown.eml")
        size_bytes = len(eml_input) if isinstance(eml_input, bytes) else (os.path.getsize(eml_input) if os.path.exists(str(eml_input)) else 0)
        return {
            "status": "error",
            "case_id": case_id,
            "filename": filename,
            "file_size_bytes": size_bytes,
            "raw_bytes": eml_input if isinstance(eml_input, bytes) else b"",
            "parsed_email": None,
            "auth_result": None,
            "url_result": None,
            "routing_result": None,
            "ai_result": None,
            "bec_analysis": None,
            "risk_report": None,
            "safe_preview": None,
            "pipeline_metadata": {
                "executed_at": datetime.now(timezone.utc).isoformat(),
                "execution_time_seconds": round(exec_duration, 4),
                "pipeline_version": PIPELINE_VERSION,
                "modules_executed": [],
                "allow_live_dns": bool(allow_live_dns),
                "allow_model_download": bool(allow_model_download),
                "trusted_hosts_configured": bool(trusted_hosts),
                "trusted_org_domains_configured": bool(explicit_bec_orgs),
                "geoip_db_configured": bool(geoip_db_path and str(geoip_db_path).strip()),
            },
            "errors": [validation_error],
            "warnings": [],
        }

    # 2. Materialize filesystem path and raw bytes
    temp_path: str | None = None
    target_path: str = ""
    raw_bytes: bytes = b""

    try:
        if isinstance(eml_input, bytes):
            raw_bytes = eml_input
            # Create a secure temporary file with .eml suffix
            with tempfile.NamedTemporaryFile(suffix=".eml", delete=False) as tf:
                tf.write(raw_bytes)
                temp_path = tf.name
            target_path = temp_path
            filename = original_filename or "uploaded_email.eml"
        else:
            target_path = eml_input
            filename = original_filename or os.path.basename(target_path)
            try:
                with open(target_path, "rb") as fh:
                    raw_bytes = fh.read()
            except Exception as e:
                errors.append(f"Failed to read file bytes: {e}")
                return {
                    "status": "error",
                    "case_id": case_id,
                    "filename": filename,
                    "file_size_bytes": 0,
                    "raw_bytes": b"",
                    "parsed_email": None,
                    "auth_result": None,
                    "url_result": None,
                    "routing_result": None,
                    "ai_result": None,
                    "bec_analysis": None,
                    "risk_report": None,
                    "safe_preview": None,
                    "pipeline_metadata": {
                        "executed_at": datetime.now(timezone.utc).isoformat(),
                        "execution_time_seconds": round(time.time() - start_time, 4),
                        "pipeline_version": PIPELINE_VERSION,
                        "modules_executed": [],
                    },
                    "errors": errors,
                    "warnings": [],
                }

        # 3. Module 1: Email Ingestion and Parsing
        parsed_email = parse_email_file(target_path)
        modules_executed.append("email_parser")

        # Attach raw bytes and override filename with user-provided name if applicable
        parsed_email["raw_bytes"] = raw_bytes
        if original_filename and isinstance(parsed_email.get("file_metadata"), dict):
            parsed_email["file_metadata"]["filename"] = original_filename

        if parsed_email.get("errors"):
            errors.extend(parsed_email["errors"])
        if parsed_email.get("parse_warnings"):
            warnings.extend(parsed_email["parse_warnings"])

        # If fatal parsing error prevented header/metadata extraction, abort gracefully
        raw_headers = (parsed_email.get("headers") or {}).get("raw_headers")
        if not raw_headers and errors:
            exec_duration = time.time() - start_time
            return {
                "status": "error",
                "case_id": case_id,
                "filename": filename,
                "file_size_bytes": len(raw_bytes),
                "raw_bytes": raw_bytes,
                "parsed_email": parsed_email,
                "auth_result": None,
                "url_result": None,
                "routing_result": None,
                "ai_result": None,
                "bec_analysis": None,
                "risk_report": None,
                "safe_preview": extract_safe_email_preview(parsed_email),
                "pipeline_metadata": {
                    "executed_at": datetime.now(timezone.utc).isoformat(),
                    "execution_time_seconds": round(exec_duration, 4),
                    "pipeline_version": PIPELINE_VERSION,
                    "modules_executed": modules_executed,
                },
                "errors": errors,
                "warnings": warnings,
            }

        # 4. Module 2: Authentication Verification (SPF, DKIM, DMARC)
        try:
            demo_dkim_resolver = resolve_demo_fixture_dkim_dns(
                raw_bytes, allow_live_dns=allow_live_dns
            )
            auth_result = verify_authentication(
                parsed_email,
                raw_bytes=raw_bytes,
                allow_live_dns=allow_live_dns,
                dkim_dnsfunc=demo_dkim_resolver,
            )
            modules_executed.append("auth_verifier")
            if auth_result.get("warnings"):
                warnings.extend(auth_result["warnings"])
        except Exception as exc:
            errors.append(f"Authentication verifier encountered an internal error: {exc}")
            auth_result = {
                "overall_result": "error",
                "overall_result_reason": f"Execution error: {exc}",
                "spf": {"lookup_result": "error", "independent_result": "not_checked"},
                "dkim": {"overall_result": "error", "signatures": []},
                "dmarc": {"result": "error"},
                "warnings": [str(exc)],
            }

        # 5. Module 3: URL Threat Analysis
        try:
            from email.utils import parseaddr as _parse_addr_hdr
            meta_hdr = parsed_email.get("email_metadata") or {}
            _, from_email_hdr = _parse_addr_hdr(str(meta_hdr.get("from") or ""))
            sender_dom_ctx = from_email_hdr.rsplit("@", 1)[1].strip().lower() if "@" in from_email_hdr else None
            url_context: dict[str, Any] = {}
            if sender_dom_ctx:
                url_context["sender_domain"] = sender_dom_ctx
            if isinstance(auth_result, dict):
                url_context["auth_result"] = auth_result
            url_result = analyze_urls(
                parsed_email.get("urls", []),
                context=url_context or None,
            )
            modules_executed.append("url_analyzer")
            if url_result.get("warnings"):
                warnings.extend(url_result["warnings"])
        except Exception as exc:
            errors.append(f"URL analyzer encountered an internal error: {exc}")
            url_result = {
                "total_urls_analyzed": len(parsed_email.get("urls", [])),
                "max_risk_score": 0,
                "overall_url_risk_level": "error",
                "results": [],
                "warnings": [str(exc)],
            }

        # 6. Module 4: Email Routing Hop Trace & IP Geolocation
        try:
            routing_cfg: dict[str, Any] = {}
            if trusted_hosts:
                routing_cfg["trusted_hosts"] = [str(h).strip() for h in trusted_hosts if str(h).strip()]
            if geoip_db_path and str(geoip_db_path).strip():
                routing_cfg["geoip_db_path"] = str(geoip_db_path).strip()
            routing_result = analyze_email_routing(
                parsed_email.get("received_headers", []),
                raw_bytes=raw_bytes,
                config=routing_cfg or None,
            )
            modules_executed.append("routing_analyzer")
            if routing_result.get("warnings"):
                warnings.extend(routing_result["warnings"])
        except Exception as exc:
            errors.append(f"Routing analyzer encountered an internal error: {exc}")
            routing_result = {
                "hops": [],
                "unique_ips": [],
                "anomalies_detected": False,
                "warnings": [str(exc)],
            }

        # 7. Module 5: AI Phishing & Scam Intent Classification
        try:
            ai_result = analyze_email_text(
                parsed_email,
                config={
                    "local_files_only": not bool(allow_model_download),
                    "allow_model_download": bool(allow_model_download),
                },
            )
            modules_executed.append("ai_text_analyzer")
            if ai_result.get("warnings"):
                warnings.extend(ai_result["warnings"])
        except Exception as exc:
            errors.append(f"AI text analyzer encountered an internal error: {exc}")
            ai_result = {
                "analysis_status": "error",
                "output_policy": "MODEL ERROR",
                "raw_model_output": None,
                "classification": {
                    "semantic_verdict": "unknown",
                    "output_policy": "MODEL ERROR",
                    "confidence": None,
                    "interpretation_status": "inference_error",
                },
                "model_metadata": {
                    "model_status": "error",
                    "failure_stage": "inference",
                    "status_detail": "MODEL INFERENCE ERROR",
                    "model_id": "aamoshdahal/email-phishing-distilbert-finetuned",
                    "error_reason": str(exc),
                },
                "warnings": [str(exc)],
            }

        # 8. Module 5B: Offline BEC & Social-Engineering Layer (Separate from Five-Pillar Scoring)
        try:
            bec_raw = analyze_bec_indicators(
                parsed_email,
                config=resolved_bec_cfg or None,
            )
            required_bec_keys = (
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
            )
            if not isinstance(bec_raw, dict) or any(k not in bec_raw for k in required_bec_keys):
                reason = "BEC analyzer returned an incomplete or non-dictionary payload."
                errors.append(reason)
                bec_analysis = _build_unavailable_bec_result(reason)
            else:
                bec_analysis = bec_raw
                modules_executed.append("bec_analyzer")
        except Exception as exc:
            reason = f"BEC analyzer encountered an internal error: {exc}"
            errors.append(reason)
            bec_analysis = _build_unavailable_bec_result(reason)

        # 9. Module 6: Evidence-Based Multi-Pillar Risk Scorer (Five-Pillar Formulas Unchanged)
        try:
            risk_report = calculate_email_risk(
                parsed_email=parsed_email,
                auth_result=auth_result,
                url_result=url_result,
                routing_result=routing_result,
                ai_result=ai_result,
            )
            modules_executed.append("risk_scorer")
        except Exception as exc:
            errors.append(f"Risk scorer encountered an internal error: {exc}")
            risk_report = {
                "risk_score": 0,
                "risk_level": "inconclusive",
                "verdict_title": "Analysis Error",
                "verdict_description": f"Risk assessment could not complete: {exc}",
                "pillar_scores": {},
                "evidence_contributions": [],
                "scoring_metadata": {},
                "missing_evidence": [],
                "recommended_actions": ["Investigate email parsing errors."],
            }

        # Extract safe preview for user interface
        safe_preview = extract_safe_email_preview(parsed_email)

        exec_duration = time.time() - start_time
        return {
            "status": "success",
            "case_id": case_id,
            "filename": filename,
            "file_size_bytes": len(raw_bytes),
            "raw_bytes": raw_bytes,
            "parsed_email": parsed_email,
            "auth_result": auth_result,
            "url_result": url_result,
            "routing_result": routing_result,
            "ai_result": ai_result,
            "bec_analysis": bec_analysis,
            "risk_report": risk_report,
            "safe_preview": safe_preview,
            "pipeline_metadata": {
                "executed_at": datetime.now(timezone.utc).isoformat(),
                "execution_time_seconds": round(exec_duration, 4),
                "pipeline_version": PIPELINE_VERSION,
                "modules_executed": modules_executed,
                "allow_live_dns": bool(allow_live_dns),
                "allow_model_download": bool(allow_model_download),
                "trusted_hosts_configured": bool(trusted_hosts),
                "trusted_org_domains_configured": bool(explicit_bec_orgs),
                "geoip_db_configured": bool(geoip_db_path and str(geoip_db_path).strip()),
            },
            "errors": errors,
            "warnings": warnings,
        }

    finally:
        # Guarantee removal of temporary disk file if created
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass


def build_dashboard_view_data(pipeline_res: dict[str, Any]) -> dict[str, Any]:
    """
    Build normalized, UI-ready tables and equations directly from a
    run_forensic_pipeline() payload using exact backend schemas.
    """
    risk_report = pipeline_res.get("risk_report") or {}
    metadata = risk_report.get("scoring_metadata") or {}
    pillar_scores = risk_report.get("pillar_scores") or {}
    parsed_email = pipeline_res.get("parsed_email") or {}
    auth_data = pipeline_res.get("auth_result") or {}
    url_data = pipeline_res.get("url_result") or {}
    routing_data = pipeline_res.get("routing_result") or {}
    ai_data = pipeline_res.get("ai_result") or {}

    score = risk_report.get("risk_score", 0)
    capped_pts = metadata.get("capped_pillar_scores_sum", 0)
    syn = metadata.get("synergy_bonus", 0)
    mit = metadata.get("mitigation_discount", 0)
    safeguard_red = metadata.get("single_signal_safeguard_reduction", 0)
    floor_adj = metadata.get("critical_floor_adjustment", 0)
    clamp_adj = metadata.get("clamp_adjustment", 0)
    math_terms = f"{capped_pts} + {syn} - {mit}"
    if safeguard_red:
        math_terms += f" - {safeguard_red}"
    if floor_adj:
        math_terms += f" + {floor_adj}"
    if clamp_adj:
        math_terms += f" + ({clamp_adj})"

    pillar_specs = [
        ("identity_authentication", "1. Identity & Authentication (SPF, DKIM, DMARC, Sender)", 35),
        ("url_threats", "2. URL Threat Heuristics (Links, Schemes, Spoofs)", 35),
        ("ai_content_analysis", "3. AI NLP Intent Classification (DistilBERT)", 25),
        ("routing_transport", "4. Routing & Transport Anomalies (Hop Trace)", 15),
        ("attachment_threats", "5. Attachment Threat Heuristics (Metadata & Payloads)", 35),
    ]
    pillar_rows: list[dict[str, Any]] = []
    for p_key, p_label, default_cap in pillar_specs:
        p_info = pillar_scores.get(p_key, {}) if isinstance(pillar_scores, dict) else {}
        cap_val = p_info.get("max_possible", default_cap)
        cap_red = p_info.get("cap_reduction", 0)
        pillar_rows.append({
            "Pillar Vector": p_label,
            "Budget Cap (Pts)": cap_val,
            "Pre-Cap (Dampened)": p_info.get("uncapped_dampened_score", 0),
            "Capped Score": p_info.get("score", 0),
            "Cap Adjustment": -cap_red if cap_red else 0,
            "Signals": p_info.get("signals_count", 0),
            "Status": str(p_info.get("status", "not_evaluated")).upper(),
        })

    url_rows: list[dict[str, Any]] = []
    for u_item in url_data.get("results") or []:
        if not isinstance(u_item, dict):
            continue
        raw_u = u_item.get("original_url") or u_item.get("url") or u_item.get("raw_url") or ""
        defanged_u = u_item.get("defanged_url") or defang_url(raw_u)
        indicators = [ind.get("id") for ind in u_item.get("indicators", []) if isinstance(ind, dict)]
        intel = u_item.get("threat_intel") or {}
        ip_lit = u_item.get("ip_literal") if isinstance(u_item.get("ip_literal"), dict) else {}
        host_scope = str(ip_lit.get("ip_type_label") or "domain") if u_item.get("is_ip_literal") else "domain"
        dom_info = u_item.get("domain_info") if isinstance(u_item.get("domain_info"), dict) else {}
        url_rows.append({
            "Defanged URL": defanged_u or "(Empty)",
            "Hostname / Domain": u_item.get("hostname") or "(None)",
            "Host Scope": host_scope,
            "Resource Context": str(u_item.get("resource_context") or "navigation_link"),
            "Domain Relationship": str(dom_info.get("domain_relationship") or "unknown_relationship"),
            "Analysis Status": str(u_item.get("analysis_status", "analyzed")),
            "Risk Score": u_item.get("heuristic_risk_score", 0),
            "Risk Level": str(u_item.get("risk_level", "none")).upper(),
            "Threat Intel": intel.get("verdict", "not_checked"),
            "Triggered Heuristic Indicators": ", ".join(str(i) for i in indicators if i) if indicators else "None",
        })

    attachment_rows: list[dict[str, Any]] = []
    for idx_a, att in enumerate(parsed_email.get("attachments") or [], start=1):
        if not isinstance(att, dict):
            continue
        sanitized_fn = att.get("sanitized_filename") or att.get("filename") or f"attachment_{idx_a}"
        _, ext_str = os.path.splitext(str(sanitized_fn).lower())
        det_ext = att.get("detected_dangerous_extension") or ext_str or "(none)"
        defects = att.get("decoding_defects") or []
        payload_err = att.get("payload_error")
        issues_parts = []
        if defects:
            issues_parts.append(f"MIME defects: {', '.join(str(d) for d in defects)}")
        if payload_err:
            issues_parts.append(f"Payload error: {payload_err}")
        attachment_rows.append({
            "#": idx_a,
            "Original Filename": att.get("filename") or "(Unnamed)",
            "Sanitized Name": sanitized_fn,
            "Extension": det_ext,
            "Declared MIME Type": att.get("content_type") or "Unavailable",
            "Disposition": att.get("content_disposition") or ("inline" if att.get("is_inline") else "attachment"),
            "Size (Bytes)": att.get("size_bytes") if att.get("size_bytes") is not None else "Unavailable",
            "SHA-256": att.get("sha256") or "Not Computed",
            "Dangerous Ext": "YES" if att.get("is_dangerous_extension") else "NO",
            "Double Ext": att.get("double_extension_detected") or ("YES" if att.get("has_double_extension") else "NO"),
            "MIME Mismatch": att.get("mime_mismatch_details") or ("YES" if att.get("is_mime_mismatch") else "NO"),
            "Decoding Issues": "; ".join(issues_parts) if issues_parts else "None",
        })

    hop_rows: list[dict[str, Any]] = []
    for h in routing_data.get("hops") or []:
        if not isinstance(h, dict):
            continue
        extracted = h.get("extracted_ips") or []
        ip_strs = [str(x.get("ip")) for x in extracted if isinstance(x, dict) and x.get("ip")]
        scope_strs = [str(x.get("ip_type_label", "unknown")) for x in extracted if isinstance(x, dict)]
        hop_rows.append({
            "Hop #": h.get("index", 0),
            "Receiving Host (By)": h.get("by_host") or "(Unspecified)",
            "Sending Host (From)": h.get("from_host") or "(Unspecified)",
            "Extracted IPs": ", ".join(ip_strs) if ip_strs else "(No IP)",
            "IP Classification": ", ".join(scope_strs) if scope_strs else "none",
            "Trust Label": h.get("trust_label", "untrusted_header_claim"),
            "Anomalies": ", ".join(str(a) for a in (h.get("anomalies") or [])) or "None",
            "Parse Status": h.get("parsing_status", "unknown"),
            "Timestamp": h.get("timestamp_iso") or h.get("timestamp_str") or "(No timestamp)",
        })

    unique_ip_rows: list[dict[str, Any]] = []
    for u_ip in routing_data.get("unique_ips") or []:
        if not isinstance(u_ip, dict):
            continue
        geo = u_ip.get("geolocation") or {}
        unique_ip_rows.append({
            "IP Address": u_ip.get("ip", ""),
            "IP Scope": u_ip.get("ip_type_label", "unknown"),
            "Public GeoIP Eligible": "YES" if u_ip.get("is_eligible_for_geolocation") else "NO",
            "Hop Indices": ", ".join(str(idx) for idx in u_ip.get("hop_indices", [])),
            "GeoIP Status": geo.get("lookup_status", "not_checked"),
            "Country / Region / City": ", ".join(
                str(p) for p in (geo.get("city"), geo.get("region"), geo.get("country")) if p
            ) or "Not available",
            "GeoIP Notes": geo.get("reason") or "Located",
        })

    model_meta = ai_data.get("model_metadata") or {}
    classification = ai_data.get("classification") or {}
    text_meta = ai_data.get("text_extracted") or {}
    raw_ai_exec_status = str(model_meta.get("model_status") or ai_data.get("analysis_status") or "unavailable")
    ai_status_label = format_model_status_label(raw_ai_exec_status)
    ai_status_detail = str(model_meta.get("status_detail") or derive_detailed_model_status(ai_data))
    ai_rows = [
        {"Attribute": "Model Identifier", "Value": model_meta.get("model_id", "aamoshdahal/email-phishing-distilbert-finetuned")},
        {"Attribute": "Model Architecture", "Value": model_meta.get("architecture", "DistilBertForSequenceClassification")},
        {"Attribute": "Inference Device", "Value": str(model_meta.get("device", "unknown"))},
        {"Attribute": "Execution Status", "Value": f"{ai_status_label} ({raw_ai_exec_status})"},
        {"Attribute": "Detailed Model State", "Value": ai_status_detail},
        {"Attribute": "Output Policy", "Value": str(classification.get("output_policy") or ai_data.get("output_policy") or "unknown")},
        {"Attribute": "Intent Corroboration", "Value": str(classification.get("intent_corroboration") or "not_evaluated")},
        {"Attribute": "Local Files Only", "Value": str(model_meta.get("local_files_only", True))},
        {"Attribute": "Interpretation Status", "Value": str(classification.get("interpretation_status", "unknown"))},
        {"Attribute": "Text Source Evaluated", "Value": str(text_meta.get("text_source", "unknown"))},
        {"Attribute": "Subject Included", "Value": "Yes" if text_meta.get("subject") else "No / Empty"},
        {"Attribute": "Input Truncated (>512 tokens)", "Value": "Yes" if model_meta.get("is_truncated") else "No"},
    ]

    missing_items: list[dict[str, str]] = []
    for m in risk_report.get("missing_evidence") or []:
        if isinstance(m, dict):
            missing_items.append({
                "field": str(m.get("field") or m.get("pillar") or "General"),
                "reason": str(m.get("reason") or m.get("description") or "Verification not performed."),
            })
        else:
            missing_items.append({"field": "General", "reason": str(m)})

    raw_recs = risk_report.get("recommended_actions")
    if not isinstance(raw_recs, list):
        legacy_recs = risk_report.get("recommendations")
        raw_recs = legacy_recs if isinstance(legacy_recs, list) else []
    recommended_actions = [str(r) for r in raw_recs if r]

    ai_pillar_row = pillar_rows[2]
    ai_class_view = ai_data.get("classification") if isinstance(ai_data, dict) and isinstance(ai_data.get("classification"), dict) else {}
    ai_meta_view = ai_data.get("model_metadata") if isinstance(ai_data, dict) and isinstance(ai_data.get("model_metadata"), dict) else {}
    ai_conf_view = ai_class_view.get("confidence")
    if ai_conf_view is None and isinstance(ai_data, dict):
        ai_conf_view = ai_data.get("confidence")
    ai_summary = {
        "verdict": str(
            ai_class_view.get("semantic_verdict")
            or (ai_data.get("verdict") if isinstance(ai_data, dict) else None)
            or "unknown"
        ),
        "output_policy": str(
            ai_class_view.get("output_policy")
            or (ai_data.get("output_policy") if isinstance(ai_data, dict) else None)
            or "unknown"
        ),
        "confidence": ai_conf_view,
        "model_status": str(
            ai_meta_view.get("model_status")
            or (ai_data.get("analysis_status") if isinstance(ai_data, dict) else None)
            or "unknown"
        ),
        "model_status_label": format_model_status_label(
            ai_meta_view.get("model_status")
            or (ai_data.get("analysis_status") if isinstance(ai_data, dict) else None)
            or "unavailable"
        ),
        "detailed_model_status": derive_detailed_model_status(ai_data),
        "pillar_score": ai_pillar_row["Capped Score"],
        "pillar_max": ai_pillar_row["Budget Cap (Pts)"],
    }

    routing_summary = summarize_routing_status(pipeline_res.get("routing_result"))
    url_reconciliation = build_url_reconciliation_summary(url_data, risk_report)

    return {
        "score_equation": f"{math_terms} = {score}",
        "pillar_rows": pillar_rows,
        "ai_summary": ai_summary,
        "routing_summary": routing_summary,
        "url_reconciliation": url_reconciliation,
        "url_rows": url_rows,
        "attachment_rows": attachment_rows,
        "hop_rows": hop_rows,
        "unique_ip_rows": unique_ip_rows,
        "ai_rows": ai_rows,
        "missing_items": missing_items,
        "recommended_actions": recommended_actions,
    }


def build_url_reconciliation_summary(url_data: Any, risk_data: Any) -> dict[str, Any]:
    """
    Reconcile Module 3 per-URL heuristic indicator points against Module 6
    Five-Pillar normalized weights, multi-occurrence dampening, budget capping,
    and Evidence Ledger contributions so dashboard and PDF report identical numbers.
    """
    raw_by_ind: dict[str, list[int]] = {}
    module3_indicator_sum = 0
    if isinstance(url_data, dict):
        results = url_data.get("results") or []
        if isinstance(results, list) and results:
            for u_item in results:
                if not isinstance(u_item, dict):
                    continue
                for ind in u_item.get("indicators") or []:
                    if not isinstance(ind, dict):
                        continue
                    ind_id = str(ind.get("id") or ind.get("indicator") or "UNKNOWN").upper()
                    pts = int(ind.get("score_contribution") or 0)
                    raw_by_ind.setdefault(ind_id, []).append(pts)
                    module3_indicator_sum += pts
        else:
            for ind in (url_data.get("findings") or url_data.get("indicators") or []):
                if not isinstance(ind, dict):
                    continue
                ind_id = str(ind.get("id") or ind.get("indicator") or "UNKNOWN").upper()
                pts = int(ind.get("score_contribution") or ind.get("score") or 0)
                raw_by_ind.setdefault(ind_id, []).append(pts)
                module3_indicator_sum += pts

    pillar_scores = risk_data.get("pillar_scores") if isinstance(risk_data, dict) else {}
    url_pillar = pillar_scores.get("url_threats", {}) if isinstance(pillar_scores, dict) else {}
    url_evidence = [
        ev for ev in (risk_data.get("evidence") or [])
        if isinstance(ev, dict) and ev.get("pillar") == "url_threats"
    ] if isinstance(risk_data, dict) else []

    ledger_rows: list[dict[str, Any]] = []
    pillar_raw_sum = 0
    damp_reduction_sum = 0
    pre_cap_sum = 0
    cap_adj_sum = 0
    ledger_contrib_sum = 0

    for ev in url_evidence:
        ev_id = str(ev.get("id") or "")
        ind_key = ev_id[4:] if ev_id.startswith("URL_") else ev_id
        mod3_pts_list = raw_by_ind.get(ind_key.upper(), [])
        mod3_raw = sum(mod3_pts_list) if mod3_pts_list else None

        occ = int(ev.get("occurrence_count", 1) or 1)
        base_pts = int(ev.get("base_points", 0) or 0)
        raw_pts = int(ev.get("raw_points", 0) or 0)
        damp_pts = int(ev.get("dampened_points", 0) or 0)
        damp_red = int(ev.get("multi_occurrence_dampening_reduction", raw_pts - damp_pts) or 0)
        cap_adj = int(ev.get("pillar_cap_reduction", 0) or 0)
        eff_contrib = int(ev.get("score_contribution", ev.get("effective_contribution", damp_pts)) or 0)

        pillar_raw_sum += raw_pts
        damp_reduction_sum += damp_red
        pre_cap_sum += damp_pts
        cap_adj_sum += cap_adj
        ledger_contrib_sum += eff_contrib

        ledger_rows.append({
            "Ledger Indicator ID": ev_id or ind_key,
            "Module 3 Indicator ID": ind_key,
            "Severity": str(ev.get("severity") or "none").upper(),
            "Occurrences": occ,
            "Mod. 3 Raw Pts": mod3_raw if mod3_raw is not None else "N/A",
            "Pillar Base Weight": base_pts,
            "Pillar Raw Pts": raw_pts,
            "Dampening Adj": -damp_red if damp_red else 0,
            "Pre-Cap Pts": damp_pts,
            "Cap Adj": cap_adj,
            "Ledger Contrib": eff_contrib,
        })

    has_risk_data = isinstance(risk_data, dict) and bool(url_pillar or url_evidence)
    capped_pillar_score = int(url_pillar.get("score", ledger_contrib_sum)) if has_risk_data else ledger_contrib_sum
    pre_cap_pillar_score = int(url_pillar.get("uncapped_dampened_score", pre_cap_sum)) if has_risk_data else pre_cap_sum
    pillar_max = int(url_pillar.get("max_possible", 35)) if isinstance(url_pillar, dict) else 35
    pillar_cap_reduction = int(url_pillar.get("cap_reduction", abs(cap_adj_sum))) if has_risk_data else abs(cap_adj_sum)

    return {
        "has_risk_data": has_risk_data,
        "module3_raw_points_sum": module3_indicator_sum,
        "pillar_raw_points_sum": pillar_raw_sum,
        "dampening_reduction_sum": damp_reduction_sum,
        "pre_cap_score": pre_cap_pillar_score,
        "cap_reduction": pillar_cap_reduction,
        "capped_pillar_score": capped_pillar_score,
        "ledger_contribution_sum": ledger_contrib_sum,
        "pillar_max": pillar_max,
        "composite_risk_score": risk_data.get("risk_score") if isinstance(risk_data, dict) else None,
        "ledger_rows": ledger_rows,
        "methodology_note": (
            f"Module 3 computes standalone per-URL scores (raw indicator sum = {module3_indicator_sum} pts). "
            f"Module 6 normalizes unique URL indicator classes onto a {pillar_max}-pt Five-Pillar URL budget "
            f"({pillar_raw_sum} raw pillar pts - {damp_reduction_sum} dampening = {pre_cap_pillar_score} pre-cap pts "
            f"- {pillar_cap_reduction} cap reduction = {capped_pillar_score} capped URL pillar pts), "
            "matching the Five-Pillar breakdown and Evidence Ledger identically."
        ),
    }


SUSPICIOUS_ROUTING_WARNING_KEYWORDS: tuple[str, ...] = (
    "loop",
    "mismatch",
    "rfc1918",
    "inversion",
    "forged",
    "anomaly",
    "suspicious",
)


def summarize_routing_status(routing_data: Any) -> dict[str, Any]:
    """
    Derive an epistemically accurate, unified routing evaluation status for both the
    dashboard and PDF reports, strictly separating unavailable checks, absent routing
    evidence, clean completed evaluations, and flagged anomalies.
    """
    if not isinstance(routing_data, dict):
        return {
            "status_code": "unavailable",
            "status_label": "UNAVAILABLE — ROUTING ANALYSIS NOT PERFORMED",
            "total_hops": 0,
            "usable_hops": 0,
            "anomalies_detected": False,
            "anomaly_indicators": [],
            "detail_note": "Routing analysis data was not supplied or could not be executed.",
        }

    analysis_status = str(routing_data.get("analysis_status") or "").strip().lower()
    if analysis_status in ("unavailable", "error"):
        return {
            "status_code": "unavailable",
            "status_label": "UNAVAILABLE — ROUTING ANALYSIS NOT PERFORMED",
            "total_hops": 0,
            "usable_hops": 0,
            "anomalies_detected": False,
            "anomaly_indicators": [],
            "detail_note": "Routing analysis checks could not be completed due to an execution error.",
        }

    has_routing_shape = ("hops" in routing_data) or ("total_hops" in routing_data) or (analysis_status == "no_headers")
    if not has_routing_shape:
        return {
            "status_code": "unavailable",
            "status_label": "UNAVAILABLE — ROUTING ANALYSIS NOT PERFORMED",
            "total_hops": 0,
            "usable_hops": 0,
            "anomalies_detected": False,
            "anomaly_indicators": [],
            "detail_note": "Routing analysis result payload was incomplete or unavailable.",
        }

    raw_hops = routing_data.get("hops")
    hops = raw_hops if isinstance(raw_hops, list) else []
    raw_total = routing_data.get("total_hops")
    total_hops = int(raw_total) if isinstance(raw_total, int) and not isinstance(raw_total, bool) else len(hops)

    usable_hops = 0
    for h in hops:
        if not isinstance(h, dict):
            continue
        parse_stat = str(h.get("parsing_status") or "").strip().lower()
        if parse_stat != "failed":
            usable_hops += 1

    if analysis_status == "no_headers" or total_hops == 0 or len(hops) == 0 or usable_hops == 0:
        reason_detail = (
            "No Received headers or usable transmission hops were found in this email artifact; "
            "routing security could not be evaluated. Absence of routing headers is not evidence of safety or malice."
        )
        if len(hops) > 0 and usable_hops == 0:
            reason_detail = (
                f"{len(hops)} Received header(s) failed parsing with zero usable transmission hops; "
                "routing security could not be evaluated."
            )
        return {
            "status_code": "no_evidence",
            "status_label": "NOT EVALUATED — NO ROUTING EVIDENCE",
            "total_hops": total_hops,
            "usable_hops": usable_hops,
            "anomalies_detected": False,
            "anomaly_indicators": [],
            "detail_note": reason_detail,
        }

    warnings = routing_data.get("warnings") or routing_data.get("global_warnings") or []
    if not isinstance(warnings, list):
        warnings = [str(warnings)]

    anomaly_indicators: list[str] = []
    seen_indicators: set[str] = set()
    for h in hops:
        if not isinstance(h, dict):
            continue
        hop_num = h.get("hop_number") if h.get("hop_number") is not None else h.get("index", 0)
        for anom in h.get("anomalies") or []:
            label = f"Hop #{hop_num}: {anom}"
            if label not in seen_indicators:
                seen_indicators.add(label)
                anomaly_indicators.append(label)

    suspicious_warnings: list[str] = []
    for w in warnings:
        w_str = str(w).strip()
        if w_str and any(kw in w_str.lower() for kw in SUSPICIOUS_ROUTING_WARNING_KEYWORDS):
            suspicious_warnings.append(w_str)
            if w_str not in seen_indicators:
                seen_indicators.add(w_str)
                anomaly_indicators.append(w_str)

    route_order = routing_data.get("route_order") or {}
    ordering_ambig = bool(route_order.get("ordering_ambiguity")) if isinstance(route_order, dict) else False
    raw_anomalies = routing_data.get("anomalies_detected")

    if raw_anomalies is not None:
        anomalies_flag = bool(raw_anomalies)
    else:
        anomalies_flag = (
            any(bool(h.get("anomalies")) for h in hops if isinstance(h, dict))
            or bool(suspicious_warnings)
            or (
                ordering_ambig
                and any("inversion" in str(w).lower() or "loop" in str(w).lower() for w in warnings)
            )
        )

    trust_info = routing_data.get("trust_analysis") or {}
    trusted_count = trust_info.get("trusted_hops_count") if isinstance(trust_info, dict) else None
    verified_hop_count = sum(
        1 for h in hops
        if isinstance(h, dict) and str(h.get("trust_label") or "") == "verified_by_configured_source"
    )
    all_hops_unverified = (trusted_count == 0) if isinstance(trusted_count, int) and not isinstance(trusted_count, bool) else (verified_hop_count == 0)

    if anomalies_flag:
        if not anomaly_indicators:
            anomaly_indicators = [str(w).strip() for w in warnings if str(w).strip()] or [
                "Routing transport anomaly flagged by analyzer."
            ]
        return {
            "status_code": "anomalies_detected",
            "status_label": "ANOMALIES DETECTED",
            "total_hops": total_hops,
            "usable_hops": usable_hops,
            "trust_verified": not all_hops_unverified,
            "anomalies_detected": True,
            "anomaly_indicators": anomaly_indicators,
            "detail_note": f"Inspected {usable_hops} usable transmission hop(s); {len(anomaly_indicators)} routing anomaly indicator(s) flagged.",
        }

    if all_hops_unverified:
        return {
            "status_code": "clean_unverified",
            "status_label": "NO ANOMALIES DETECTED IN PARSED DATA — ROUTING UNVERIFIED",
            "total_hops": total_hops,
            "usable_hops": usable_hops,
            "trust_verified": False,
            "anomalies_detected": False,
            "anomaly_indicators": [],
            "detail_note": (
                f"Inspected {usable_hops} usable transmission hop(s) without structural anomalies, "
                "but all hops remain unverified (Received headers are unauthenticated relay claims unless anchored to trusted receiving hosts)."
            ),
        }

    return {
        "status_code": "clean_verified",
        "status_label": "NO ANOMALIES DETECTED",
        "total_hops": total_hops,
        "usable_hops": usable_hops,
        "trust_verified": True,
        "anomalies_detected": False,
        "anomaly_indicators": [],
        "detail_note": (
            f"Inspected {usable_hops} usable transmission hop(s) with configured trusted boundary verification; "
            "no routing anomalies detected."
        ),
    }


def build_routing_status_banner_html(routing_summary: dict[str, Any]) -> str:
    """Render semantic dark-SOC routing status panel with HTML escaping."""
    if not isinstance(routing_summary, dict):
        return ""
    code = str(routing_summary.get("status_code") or "unavailable").lower()
    if code == "anomalies_detected":
        cls = "threat-banner-high"
    elif code == "clean_verified":
        cls = "threat-banner-low"
    elif code in ("clean_unverified", "no_evidence"):
        cls = "threat-banner-medium"
    else:
        cls = "threat-banner-none"

    safe_label = html.escape(str(routing_summary.get("status_label") or "UNAVAILABLE"), quote=True)
    safe_detail = html.escape(str(routing_summary.get("detail_note") or ""), quote=True)
    indicators = routing_summary.get("anomaly_indicators") or []
    ind_html = ""
    if indicators:
        items = "".join(f"<li>{html.escape(str(ind), quote=True)}</li>" for ind in indicators)
        ind_html = f'<ul style="margin: 6px 0 0 18px; font-size: 0.86rem; line-height: 1.4;">{items}</ul>'

    return (
        f'<div class="{cls}">\n'
        f'  <div style="font-size: 0.72rem; font-weight: 700; letter-spacing: 0.05em; text-transform: uppercase; opacity: 0.85; margin-bottom: 2px;">ROUTING &amp; IP TRACE STATUS</div>\n'
        f'  <h4 style="margin: 0 0 4px 0;">{safe_label}</h4>\n'
        f'  <p style="margin: 0; font-size: 0.88rem; line-height: 1.45;">{safe_detail}</p>\n'
        f'  {ind_html}\n'
        f'</div>'
    )


def assess_score_ai_discrepancy(pipeline_res: dict[str, Any]) -> dict[str, Any]:
    """
    Detect and explain when the AI semantic verdict flags phishing while the
    composite risk score remains LOW/NONE (<= 39) due to single-pillar capping
    and absence of corroborating technical signals.

    Does NOT alter any risk scores, weights, thresholds, or AI verdicts.
    """
    if not isinstance(pipeline_res, dict):
        return {"has_discrepancy": False, "severity": "none"}

    risk_report = pipeline_res.get("risk_report") or {}
    ai_result = pipeline_res.get("ai_result") or {}
    if not isinstance(risk_report, dict) or not isinstance(ai_result, dict):
        return {"has_discrepancy": False, "severity": "none"}

    score = risk_report.get("risk_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return {"has_discrepancy": False, "severity": "none"}

    level = str(risk_report.get("risk_level") or "none").strip().lower()
    classification = ai_result.get("classification") or {}
    model_meta = ai_result.get("model_metadata") or {}
    verdict = str(
        classification.get("semantic_verdict")
        or ai_result.get("verdict")
        or "unknown"
    ).strip().lower()

    confidence = classification.get("confidence")
    if confidence is None:
        confidence = ai_result.get("confidence")

    pillar_scores = risk_report.get("pillar_scores") or {}
    ai_pillar = pillar_scores.get("ai_content_analysis", {}) if isinstance(pillar_scores, dict) else {}
    ai_pts = ai_pillar.get("score", 0) if isinstance(ai_pillar, dict) else 0
    ai_max = ai_pillar.get("max_possible", 25) if isinstance(ai_pillar, dict) else 25

    other_pts = 0
    if isinstance(pillar_scores, dict):
        for key in (
            "identity_authentication",
            "url_threats",
            "routing_transport",
            "attachment_threats",
        ):
            p_entry = pillar_scores.get(key)
            if isinstance(p_entry, dict) and isinstance(p_entry.get("score"), (int, float)):
                other_pts += int(p_entry["score"])

    if verdict == "phishing" and float(score) <= 39.0:
        conf_str = f"{float(confidence) * 100:.2f}%" if isinstance(confidence, (int, float)) and not isinstance(confidence, bool) else "N/A"
        explanation = (
            f"AI NLP intent classified this email as PHISHING (internal softmax confidence {conf_str}), "
            f"while the composite threat score is {int(score)}/100 ({level.upper()}). "
            f"In the five-pillar scoring architecture, AI intent is independently capped at {ai_max} pts "
            f"(contributing {ai_pts} pts here) and non-AI technical pillars (Authentication, URLs, Routing, "
            f"Attachments) contributed {other_pts} pts. A LOW composite score reflects limited multi-pillar "
            f"corroboration and does NOT confirm the message is safe, because DistilBERT softmax confidence "
            f"is an uncalibrated sequence score rather than a calibrated real-world probability."
        )
        guidance = (
            "Escalate for manual analyst review of social-engineering pretext, domain lookalikes, and business "
            "context before releasing or trusting this message."
        )
        return {
            "has_discrepancy": True,
            "severity": "warning",
            "composite_score": int(score),
            "composite_level": level,
            "ai_verdict": verdict,
            "ai_confidence": confidence,
            "ai_confidence_display": conf_str,
            "ai_pillar_score": ai_pts,
            "ai_pillar_max": ai_max,
            "other_pillars_total": other_pts,
            "model_status": str(model_meta.get("model_status") or "unknown"),
            "headline": "Manual Review Advised: High AI Phishing Signal vs. Low Composite Risk Score",
            "explanation": explanation,
            "analyst_guidance": guidance,
        }

    return {
        "has_discrepancy": False,
        "severity": "none",
        "composite_score": int(score),
        "composite_level": level,
        "ai_verdict": verdict,
        "ai_confidence": confidence,
        "ai_pillar_score": ai_pts,
        "ai_pillar_max": ai_max,
        "other_pillars_total": other_pts,
    }


def generate_artifact_case_id(
    artifact_bytes: bytes,
    timestamp: datetime | None = None,
) -> str:
    """Build a unique per-artifact case reference ID in CASE-YYYYMMDD-HHMMSS-<SHA8> format."""
    sha8 = hashlib.sha256(artifact_bytes).hexdigest()[:8].upper()
    ts_str = (timestamp or datetime.now(timezone.utc)).strftime("%Y%m%d-%H%M%S")
    return f"CASE-{ts_str}-{sha8}"


def build_pdf_report_filename(case_id: Any) -> str:
    """Derive a filesystem-safe forensic PDF filename matching the active case ID."""
    raw = str(case_id or "").strip() or "CASE-UNASSIGNED"
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._")
    if not safe:
        safe = "CASE-UNASSIGNED"
    return f"{safe}_forensic_report.pdf"


def initialize_case_id_state(session_state: dict[str, Any]) -> None:
    """Initialize per-artifact and manual-lock Case ID tracking keys without a static case ID."""
    if "case_id" not in session_state or session_state.get("case_id") is None:
        session_state["case_id"] = ""
    if "case_id_artifact_fingerprint" not in session_state:
        session_state["case_id_artifact_fingerprint"] = None
    if "case_id_locked" not in session_state:
        session_state["case_id_locked"] = False
    if "case_id_is_manual" not in session_state:
        session_state["case_id_is_manual"] = False
    if "artifact_case_id_cache" not in session_state or not isinstance(
        session_state.get("artifact_case_id_cache"), dict
    ):
        session_state["artifact_case_id_cache"] = {}


def sync_case_id_for_artifact(
    session_state: dict[str, Any],
    artifact_bytes: bytes | None,
    *,
    timestamp: datetime | None = None,
) -> str:
    """
    Keep session Case ID synchronized with the active .eml artifact fingerprint.

    - Repeated reruns or repeated uploads of the same bytes keep the same Case ID.
    - Distinct .eml artifacts generate a new CASE-YYYYMMDD-HHMMSS-<SHA8> ID.
    - Analyst-assigned or explicitly locked Case IDs are never silently overwritten.
    """
    initialize_case_id_state(session_state)

    if not artifact_bytes:
        session_state["case_id_artifact_fingerprint"] = None
        if not session_state["case_id_locked"] and not session_state["case_id_is_manual"]:
            session_state["case_id"] = ""
        return str(session_state["case_id"])

    fingerprint = hashlib.sha256(artifact_bytes).hexdigest()
    current_case_id = str(session_state.get("case_id") or "").strip()

    if (session_state["case_id_locked"] or session_state["case_id_is_manual"]) and current_case_id:
        session_state["case_id_artifact_fingerprint"] = fingerprint
        return current_case_id

    if session_state.get("case_id_artifact_fingerprint") == fingerprint and current_case_id:
        return current_case_id

    cache = session_state["artifact_case_id_cache"]
    if fingerprint in cache and str(cache[fingerprint]).strip():
        resolved_id = str(cache[fingerprint]).strip()
    else:
        resolved_id = generate_artifact_case_id(artifact_bytes, timestamp=timestamp)
        cache[fingerprint] = resolved_id

    session_state["case_id"] = resolved_id
    session_state["case_id_artifact_fingerprint"] = fingerprint
    session_state["case_id_is_manual"] = False
    return resolved_id


def apply_manual_case_id_input(
    session_state: dict[str, Any],
    entered_case_id: str,
    *,
    lock_requested: bool | None = None,
    artifact_bytes: bytes | None = None,
    timestamp: datetime | None = None,
) -> str:
    """Handle analyst edits or lock toggles on the sidebar Case Reference ID control."""
    initialize_case_id_state(session_state)
    cleaned = str(entered_case_id or "").strip()
    current = str(session_state.get("case_id") or "").strip()

    if cleaned != current:
        if not cleaned:
            session_state["case_id_is_manual"] = False
            session_state["case_id_locked"] = False
            return sync_case_id_for_artifact(
                session_state, artifact_bytes, timestamp=timestamp
            )
        session_state["case_id"] = cleaned
        session_state["case_id_is_manual"] = True
        session_state["case_id_locked"] = True if lock_requested is None else bool(lock_requested)
        return cleaned

    if lock_requested is not None and bool(lock_requested) != bool(session_state["case_id_locked"]):
        session_state["case_id_locked"] = bool(lock_requested)
        if not lock_requested:
            session_state["case_id_is_manual"] = False
            session_state["case_id"] = ""
            return sync_case_id_for_artifact(
                session_state, artifact_bytes, timestamp=timestamp
            )

    return str(session_state.get("case_id") or "")


def reset_case_id_to_auto(
    session_state: dict[str, Any],
    artifact_bytes: bytes | None,
    *,
    timestamp: datetime | None = None,
) -> str:
    """Explicitly unlock manual override and assign/restore the artifact's automatic Case ID."""
    initialize_case_id_state(session_state)
    session_state["case_id_locked"] = False
    session_state["case_id_is_manual"] = False
    session_state["case_id"] = ""
    return sync_case_id_for_artifact(session_state, artifact_bytes, timestamp=timestamp)


def get_local_build_ref(repo_root: str | None = None) -> str | None:
    """
    Read the active local Git branch and short commit SHA strictly from local .git files
    (zero subprocesses, zero network calls) for deployment parity diagnostics.
    """
    try:
        base = repo_root or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        head_path = os.path.join(base, ".git", "HEAD")
        if not os.path.isfile(head_path):
            return None
        with open(head_path, encoding="utf-8") as fh:
            head_val = fh.read().strip()
        if head_val.startswith("ref: "):
            rel_ref = head_val[5:].strip()
            branch_name = rel_ref.removeprefix("refs/heads/")
            ref_path = os.path.join(base, ".git", *rel_ref.split("/"))
            if os.path.isfile(ref_path):
                with open(ref_path, encoding="utf-8") as rfh:
                    sha = rfh.read().strip()[:7]
                if sha:
                    return f"{branch_name}@{sha}"
            packed_path = os.path.join(base, ".git", "packed-refs")
            if os.path.isfile(packed_path):
                with open(packed_path, encoding="utf-8") as pfh:
                    for line in pfh:
                        line_s = line.strip()
                        if line_s and not line_s.startswith("#") and not line_s.startswith("^"):
                            parts = line_s.split()
                            if len(parts) >= 2 and parts[1] == rel_ref:
                                return f"{branch_name}@{parts[0][:7]}"
            return branch_name
        if len(head_val) >= 7:
            return head_val[:7]
    except OSError:
        return None
    return None


def build_soc_header_html(
    case_id: Any,
    active_filename: Any = None,
    live_dns: bool = False,
    model_download: bool = False,
    build_ref: Any = None,
) -> str:
    """Render compact enterprise dark-SOC top header with strict HTML escaping."""
    safe_case = html.escape(str(case_id or "CASE-UNASSIGNED"), quote=True)
    safe_file = html.escape(str(active_filename), quote=True) if active_filename else "None Loaded"
    dns_badge = "DNS: LIVE OPT-IN" if live_dns else "DNS: OFF (LOCAL)"
    dns_cls = "soc-pill soc-pill-amber" if live_dns else "soc-pill soc-pill-neutral"
    hf_badge = "HF WEIGHTS: DOWNLOAD ON" if model_download else "HF WEIGHTS: CACHE ONLY"
    hf_cls = "soc-pill soc-pill-amber" if model_download else "soc-pill soc-pill-neutral"
    rev_pill = ""
    if build_ref:
        safe_rev = html.escape(str(build_ref), quote=True)
        rev_pill = f'\n    <span class="soc-pill soc-pill-neutral">BUILD: {safe_rev}</span>'
    return (
        '<div class="soc-header">\n'
        '  <div class="soc-header-left">\n'
        '    <div class="soc-kicker">SIH 2026 · PS26106 · LOCAL-FIRST FORENSIC WORKBENCH</div>\n'
        '    <div class="soc-title">Email Threat Detection &amp; Forensic Intelligence Platform</div>\n'
        '  </div>\n'
        '  <div class="soc-header-right">\n'
        f'    <span class="soc-pill soc-pill-blue">CASE: {safe_case}</span>\n'
        f'    <span class="soc-pill soc-pill-neutral">ARTIFACT: {safe_file}</span>\n'
        f'    <span class="{dns_cls}">{dns_badge}</span>\n'
        f'    <span class="{hf_cls}">{hf_badge}</span>{rev_pill}\n'
        '  </div>\n'
        '</div>'
    )


def build_score_ai_comparison_html(
    score: Any,
    level: Any,
    ai_verdict: Any,
    ai_confidence: Any,
    ai_status: Any,
    ai_pillar_score: Any,
    ai_max: Any,
) -> str:
    """Render side-by-side distinction card between Composite Score and AI Softmax Confidence."""
    safe_score = html.escape(str(score if score is not None else 0), quote=True)
    norm_level = str(level or "none").strip().lower()
    safe_level = html.escape(norm_level.upper(), quote=True)
    verdict_norm = str(ai_verdict or "unknown").strip().upper()
    safe_verdict = html.escape(verdict_norm, quote=True)
    if isinstance(ai_confidence, (int, float)) and not isinstance(ai_confidence, bool):
        conf_pct = f"{float(ai_confidence) * 100:.2f}%"
    else:
        conf_pct = "N/A"
    safe_conf = html.escape(conf_pct, quote=True)
    raw_status_str = str(ai_status or "unavailable").strip()
    norm_status = format_model_status_label(raw_status_str) if raw_status_str.lower() in ("loaded", "unavailable", "error", "not_run") else raw_status_str.upper()
    safe_status = html.escape(f"{norm_status} ({raw_status_str.lower()})", quote=True)
    safe_ai_pts = html.escape(str(ai_pillar_score if ai_pillar_score is not None else 0), quote=True)
    safe_ai_max = html.escape(str(ai_max if ai_max is not None else 25), quote=True)

    return (
        '<div class="soc-compare-grid">\n'
        '  <div class="soc-compare-card">\n'
        '    <div class="soc-compare-label">COMPOSITE EVIDENCE SCORE (5 PILLARS)</div>\n'
        f'    <div class="soc-compare-value">{safe_score} / 100 &middot; {safe_level} RISK</div>\n'
        '    <div class="soc-compare-note">Weighted sum across Authentication (35), URL (35), AI Intent (25), Routing (15), and Attachments (35), adjusted for synergy, mitigation, and single-signal safeguards.</div>\n'
        '  </div>\n'
        '  <div class="soc-compare-card">\n'
        '    <div class="soc-compare-label">DISTILBERT AI SEMANTIC OUTPUT (PILLAR 3)</div>\n'
        f'    <div class="soc-compare-value">{safe_verdict} &middot; {safe_conf} softmax ({safe_ai_pts}/{safe_ai_max} pts)</div>\n'
        f'    <div class="soc-compare-note">Model status: <code>{safe_status}</code>. Softmax confidence is uncalibrated training-distribution affinity, not a calibrated Bayesian probability of maliciousness.</div>\n'
        '  </div>\n'
        '</div>'
    )


def build_discrepancy_notice_html(discrepancy: dict[str, Any]) -> str:
    """Render amber Analyst Review banner when AI flags phishing under a LOW/NONE composite score."""
    if not isinstance(discrepancy, dict) or not discrepancy.get("has_discrepancy"):
        return ""
    safe_head = html.escape(str(discrepancy.get("headline") or "Analyst Review Required"), quote=True)
    safe_exp = html.escape(str(discrepancy.get("explanation") or ""), quote=True)
    safe_guide = html.escape(str(discrepancy.get("analyst_guidance") or ""), quote=True)
    return (
        '<div class="discrepancy-banner">\n'
        f'  <div class="discrepancy-title">ANALYST REVIEW NOTICE &mdash; {safe_head}</div>\n'
        f'  <p class="discrepancy-body">{safe_exp}</p>\n'
        f'  <p class="discrepancy-guidance"><strong>Recommended Check:</strong> {safe_guide}</p>\n'
        '</div>'
    )


def build_threat_banner_html(
    title: Any,
    score: Any,
    level: Any,
    summary_text: Any,
) -> str:
    """Build HTML for the dashboard verdict banner with strict HTML escaping."""
    norm_level = str(level or "low").strip().lower()
    banner_class = (
        f"threat-banner-{norm_level}"
        if norm_level in ("critical", "high", "medium", "low", "none")
        else "threat-banner-low"
    )
    safe_title = html.escape(str(title or "Threat Analysis Complete"), quote=True)
    safe_score = html.escape(str(score if score is not None else 0), quote=True)
    safe_level = html.escape(norm_level.upper(), quote=True)
    safe_summary = html.escape(str(summary_text or ""), quote=True)
    return (
        f'<div class="{banner_class}">\n'
        f'    <h4 style="margin: 0 0 6px 0;">{safe_title} (Score: {safe_score}/100 — {safe_level} RISK)</h4>\n'
        f'    <p style="margin: 0; font-size: 0.92rem; line-height: 1.45;">{safe_summary}</p>\n'
        f'</div>'
    )
