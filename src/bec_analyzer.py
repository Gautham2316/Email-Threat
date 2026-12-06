"""
src/bec_analyzer.py
===================
Module 5B: Offline Business Email Compromise (BEC) & Social-Engineering Rule Engine
SIH 2026 — AI-Powered Email Threat Detection and Forensic Intelligence Platform

Performs purely local, deterministic, rule-based detection of Business Email
Compromise (BEC), executive impersonation, gift-card fraud, payment diversion,
verification-bypass pleas, secrecy framing, coercive urgency, Reply-To
inconsistencies, and unthreaded Re:/Fwd: pretext cues.

CRITICAL FORENSIC & GOVERNANCE GUARANTEES:
1. Strictly Offline & Deterministic: Zero network calls, DNS lookups, external
   APIs, or model downloads. Uses only Python stdlib plus already-installed
   offline project helpers (Punycode/homograph checks and PSL _org_domain).
2. No Single-Keyword Triggers: Generic words such as "urgent", "confidential",
   or "invoice" alone never trigger a BEC risk classification. Content rules
   require co-occurring entity + action/mutation clauses; behavioral modifiers
   never independently escalate risk above none/low without corroboration.
3. Conservative Organizational Domain Policy: Never assumes recipient domains are
   trusted organizational domains and never penalizes unrelated vendor domains.
4. No Numeric Subscore or Probability Claim: Outputs categorical tiering
   ('none' | 'low' | 'medium' | 'high'), matched rules, corroboration metadata,
   and explicit limitations — never a 0-100 score or Bayesian probability.
5. Preserves Input Integrity: Never mutates the supplied parsed_email dictionary.
"""

from __future__ import annotations

import re
from email.utils import parseaddr
from typing import Any, Optional

try:
    from src.ai_text_analyzer import _strip_html_tags
    from src.auth_verifier import _org_domain
    from src.url_analyzer import _check_punycode_and_homograph
except ImportError:
    from ai_text_analyzer import _strip_html_tags  # type: ignore[no-redef]
    from auth_verifier import _org_domain  # type: ignore[no-redef]
    from url_analyzer import _check_punycode_and_homograph  # type: ignore[no-redef]


BEC_ANALYZER_VERSION: str = "1.0.0"

RISK_LEVEL_NONE: str = "none"
RISK_LEVEL_LOW: str = "low"
RISK_LEVEL_MEDIUM: str = "medium"
RISK_LEVEL_HIGH: str = "high"

MAX_EVIDENCE_SNIPPETS: int = 3
MAX_SNIPPET_LEN: int = 140
MAX_ANALYZED_TEXT_CHARS: int = 100_000
MAX_SUBJECT_CHARS: int = 2_000

_UNHYPHENATED_CORPORATE_AFFINITY_TOKENS: tuple[str, ...] = (
    "pay", "payment", "payments", "billing", "invoice", "mail", "email",
    "hr", "finance", "payroll", "portal", "security", "support", "auth",
    "login", "corp", "inc", "group", "app", "hq", "desk", "my",
)

_SENSITIVE_DIGITS_RE = re.compile(r"(?<!\d)\d{6,}(?!\d)")

# Conservative, explicit offline list of common public webmail providers.
# Never triggers network lookups; customizable only via config['additional_freemail_domains'].
DEFAULT_FREEMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "yahoo.co.uk",
    "yahoo.co.in",
    "ymail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "gmx.com",
    "gmx.net",
    "mail.com",
    "zoho.com",
    "yandex.com",
})

AUTOMATED_LOCAL_PARTS: frozenset[str] = frozenset({
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "notifications",
    "notification",
    "alerts",
    "alert",
    "newsletter",
    "newsletters",
    "mailer-daemon",
    "postmaster",
    "bounce",
    "bounces",
    "tickets",
    "ticket",
    "support",
    "helpdesk",
    "digest",
    "updates",
    "automated",
})

# Rule definitions (preserving deterministic schema ordering)
RULE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("BEC_EXEC_TITLE_EXTERNAL_DOMAIN", "executive_impersonation", "header"),
    ("BEC_LOOKALIKE_SENDER_DOMAIN", "lookalike_sender_domain", "header"),
    ("BEC_GIFT_CARD_PURCHASE_SCAM", "gift_card_scam", "subject_body"),
    ("BEC_PAYMENT_DIVERSION_REQUEST", "payment_diversion", "subject_body"),
    ("BEC_VERIFICATION_BYPASS_PLEA", "verification_bypass", "subject_body"),
    ("BEC_SECRECY_CONFIDENTIALITY_FRAMING", "secrecy_framing", "subject_body"),
    ("BEC_COERCIVE_URGENCY_PRESSURE", "coercive_urgency", "subject_body"),
    ("BEC_REPLY_TO_DIVERGENCE_CONTEXT", "reply_to_divergence", "header"),
    ("BEC_THREAD_PREFIX_SPOOFING", "thread_prefix_spoofing", "header_subject"),
)

PRIMARY_LURE_RULE_IDS: frozenset[str] = frozenset({
    "BEC_EXEC_TITLE_EXTERNAL_DOMAIN",
    "BEC_LOOKALIKE_SENDER_DOMAIN",
    "BEC_GIFT_CARD_PURCHASE_SCAM",
    "BEC_PAYMENT_DIVERSION_REQUEST",
})

MODIFIER_RULE_IDS: frozenset[str] = frozenset({
    "BEC_VERIFICATION_BYPASS_PLEA",
    "BEC_SECRECY_CONFIDENTIALITY_FRAMING",
    "BEC_COERCIVE_URGENCY_PRESSURE",
    "BEC_THREAD_PREFIX_SPOOFING",
})

# Compiled patterns for deterministic explainability
_EXEC_TITLE_RE = re.compile(
    r"\b(?:"
    r"ceo|cfo|cto|coo|cio|ciso|"
    r"chief\s+(?:executive|financial|operating|technology|information|security)\s+officer|"
    r"president|vice\s+president|managing\s+director|executive\s+director|director|"
    r"chairman|chairwoman|founder"
    r")\b",
    re.IGNORECASE,
)

# Gift card entity vs acquisition/transmission cues vs passive rewards exclusion
_GIFT_CARD_ENTITY_RE = re.compile(
    r"\b(?:"
    r"gift\s*cards?|gift\s*vouchers?|itunes\s*cards?|apple\s*(?:gift\s*)?cards?|"
    r"google\s*play\s*cards?|amazon\s*(?:gift\s*)?cards?|steam\s*cards?|"
    r"visa\s*(?:gift\s*)?cards?|prepaid\s*cards?|sephora\s*cards?|ebay\s*cards?"
    r")\b",
    re.IGNORECASE,
)
_GIFT_CARD_ACQUIRE_RE = re.compile(
    r"\b(?:"
    r"buy|purchase|pick\s+up|grab|procure|get\s+(?:me|us|\d+)|purchase\s+\d+"
    r")\b",
    re.IGNORECASE,
)
_GIFT_CARD_SHARE_RE = re.compile(
    r"\b(?:"
    r"send\s+(?:me\s+|the\s+)?(?:codes?|pins?|photos?|pictures?|images?|scans?|receipts?)|"
    r"(?:email|reply|text|forward|upload)\s+(?:me\s+)?(?:with\s+)?(?:the\s+)?(?:codes?|pins?|photos?|pictures?|images?|digits?|back\s+of)|"
    r"scratch\s+(?:off|the\s+back)|"
    r"photo(?:graph)?s?\s+of\s+(?:the\s+)?(?:back|codes?|pins?|cards?)|"
    r"redemption\s+codes?"
    r")\b",
    re.IGNORECASE,
)
_GIFT_CARD_PASSIVE_REWARD_RE = re.compile(
    r"\b(?:"
    r"redeem\s+your|claim\s+your|employee\s+appreciation|wellness\s+(?:stipend|reward)|"
    r"holiday\s+bonus|company\s+perk|raffle|sweepstakes|annual\s+reward|"
    r"intranet\s+portal|benefits?\s+portal"
    r")\b",
    re.IGNORECASE,
)

# Payment diversion: instrument + mutation/redirection/immediate unverified release
_PAYMENT_INSTRUMENT_RE = re.compile(
    r"\b(?:"
    r"wire\s+transfer|bank\s+transfer|ach\s+(?:payment|transfer|details|account)|"
    r"swift(?:\s+code)?|iban|aba\s+(?:number|routing)|routing\s+number|bank\s+routing|sort\s+code|"
    r"bank\s+account(?:\s+(?:details?|number|info(?:rmation)?))?|"
    r"banking\s+details?|beneficiary(?:\s+details?)?|remittance(?:\s+details?)?|"
    r"direct\s+deposit|payroll(?:\s+(?:account|deposit|transfer|routing))?|"
    r"salary\s+(?:deposit|account|payment)|paycheck(?:\s+(?:deposit|routing))?|"
    r"invoice\s+payment|vendor\s+payment"
    r")\b",
    re.IGNORECASE,
)
_PAYMENT_MUTATION_RE = re.compile(
    r"\b(?:"
    r"(?:update|change|switch|amend|modify|revise)d?\s+(?:our|the|my|vendor|bank|banking|ach|wire|beneficiary|remittance|payment|payroll|salary|paycheck|direct\s+deposit)|"
    r"(?:bank|banking|account|beneficiary|routing|iban|direct\s+deposit|payroll|salary)\s+(?:details?\s+)?(?:have\s+|has\s+)?(?:been\s+)?(?:changed|updated|revised|switched)|"
    r"new\s+(?:bank(?:ing)?(?:\s+(?:account|details?))?|ach|wire|beneficiary|routing|iban|remittance|payroll|salary\s+account|account(?:\s+(?:number|details?))?)|"
    r"alternate\s+account|redirect\s+(?:payment|funds|remittance|deposit|payroll|salary)|"
    r"disregard\s+(?:previous|old|prior)|"
    r"(?:previous|old)\s+account\s+(?:is\s+)?(?:frozen|closed|under\s+audit)|"
    r"remit\s+(?:to\s+the\s+new|funds\s+today)|"
    r"(?:release|process|initiate|complete)\s+(?:this\s+|the\s+)?(?:wire|ach|payment|transfer)\s+(?:today|immediately|now|right\s+away)"
    r")\b",
    re.IGNORECASE,
)
_PAYMENT_ROUTINE_REMINDER_RE = re.compile(
    r"\b(?:"
    r"invoice\s+#?\w+\s+(?:is\s+)?due|"
    r"view\s+(?:your\s+)?(?:statement|invoice)\s+in\s+(?:the\s+)?portal|"
    r"thank\s+you\s+for\s+your\s+payment|"
    r"payment\s+(?:confirmation|receipt)\s+attached|"
    r"auto-?pay\s+(?:scheduled|enabled)"
    r")\b",
    re.IGNORECASE,
)

# Verification bypass pleas (strictly avoids bare "in a meeting")
_BYPASS_PLEA_RE = re.compile(
    r"\b(?:"
    r"(?:do\s+not|don't|no\s+need\s+to)\s+call|"
    r"(?:cannot|can't|unable\s+to)\s+(?:take|answer)\s+(?:phone\s+)?calls?|"
    r"tied\s+up\s+in\s+(?:a\s+)?(?:board\s+)?meetings?\s+(?:all\s+day\s+)?and\s+(?:can't|cannot|won't)|"
    r"(?:reach|contact)\s+me\s+(?:strictly\s+|only\s+)?(?:here|via\s+email|by\s+email)|"
    r"handle\s+(?:this\s+)?(?:via\s+email\s+only|outside\s+(?:the\s+)?(?:normal\s+)?(?:portal|workflow))|"
    r"(?:skip|bypass)\s+(?:standard\s+|normal\s+)?(?:verification|callback|approval)|"
    r"before\s+(?:standard|normal)\s+approval"
    r")\b",
    re.IGNORECASE,
)

# Secrecy / isolation cues (applied only after recognizable trailing footer stripping)
_SECRECY_CUE_RE = re.compile(
    r"\b(?:"
    r"keep\s+(?:this|it|things?)\s+(?:strictly\s+)?(?:confidential|quiet|private|between\s+(?:us|you\s+and\s+me))|"
    r"(?:just\s+)?between\s+(?:us|you\s+and\s+me)|"
    r"(?:do\s+not|don't)\s+(?:mention|discuss|tell|share|loop\s+in)\s+(?:this\s+|it\s+)?(?:with\s+|to\s+)?(?:anyone|finance|accounting|hr|others|the\s+team)|"
    r"handle\s+(?:this\s+)?discreetly|"
    r"keep\s+(?:this\s+)?(?:under\s+wraps|off\s+the\s+record)"
    r")\b",
    re.IGNORECASE,
)

# Trailing legal disclaimer detector: matches ONLY clearly recognizable legal footers
_TRAILING_LEGAL_MARKER_RE = re.compile(
    r"(?:^|\n|\.\s+|\s{2,})"
    r"(?:"
    r"(?:CONFIDENTIALITY\s+NOTICE|PRIVILEGE\s+NOTICE|LEGAL\s+DISCLAIMER|IMPORTANT\s+NOTICE)\s*:|"
    r"This\s+(?:e-?mail|message|communication)\s+(?:and\s+any\s+attachments?\s+)?(?:is|are)\s+(?:intended\s+solely\s+for|confidential\s+and\s+(?:legally\s+)?privileged)"
    r")",
    re.IGNORECASE,
)
_TRAILING_LEGAL_CONFIRM_RE = re.compile(
    r"\b(?:"
    r"intended\s+(?:solely|only)\s+for|"
    r"not\s+the\s+intended\s+recipient|"
    r"received\s+this\s+(?:e-?mail|message|communication)\s+in\s+error|"
    r"dissemination,?\s+distribution,?\s+or\s+copying|"
    r"privileged\s+and\s+confidential|"
    r"outside\s+(?:the\s+)?company|"
    r"do\s+not\s+(?:share|distribute)\s+(?:this\s+(?:communication|message)\s+)?outside"
    r")\b",
    re.IGNORECASE,
)

# Coercive urgency + task/consequence pairing (bare "urgent" / "ASAP" never triggers)
_URGENCY_DEADLINE_RE = re.compile(
    r"\b(?:"
    r"within\s+the\s+(?:hour|next\s+\d+\s+minutes)|"
    r"before\s+(?:close\s+of\s+business|eod|end\s+of\s+(?:the\s+)?day|the\s+cutoff)|"
    r"(?:by|before)\s+\d{1,2}\s*(?:am|pm)|"
    r"right\s+away|urgently|asap|time[- ]sensitive|immediately"
    r")\b",
    re.IGNORECASE,
)
_URGENCY_PRESSURE_TASK_RE = re.compile(
    r"\b(?:"
    r"are\s+you\s+(?:at\s+your\s+desk|available\s+right\s+now|free\s+right\s+now)|"
    r"quick\s+favor|"
    r"audit\s+penalty|late\s+fee|account\s+suspension|deal\s+(?:will\s+|could\s+)?fall\s+through|"
    r"(?:release|wire|transfer|purchase|buy|send)\s+(?:the\s+)?(?:funds|money|payment|wire|cards?|codes?)"
    r")\b",
    re.IGNORECASE,
)

_THREAD_PREFIX_RE = re.compile(r"^\s*(?:re|fwd|fw)\s*:", re.IGNORECASE)

# Homoglyph character map for domain lookalike normalization
_LEET_MAP: dict[str, str] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "$": "s",
}


# ---------------------------------------------------------------------------
# INTERNAL SAFE EXTRACTION & NORMALIZATION HELPERS
# ---------------------------------------------------------------------------

def _redact_sensitive_numbers(text: str) -> str:
    """Redact sequences of 6 or more consecutive digits in exported snippets to protect PII/accounts."""
    return _SENSITIVE_DIGITS_RE.sub("[REDACTED-DIGITS]", text)


def _truncate_snippet(text: str, limit: int = MAX_SNIPPET_LEN) -> str:
    """Trim, normalize whitespace, and redact sensitive digit runs for bounded evidence snippets."""
    compact = _redact_sensitive_numbers(" ".join(str(text or "").split()))
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."


def _collect_regex_snippets(
    pattern: re.Pattern[str],
    text: str,
    *,
    limit: int = MAX_EVIDENCE_SNIPPETS,
) -> list[str]:
    """Return bounded, deduplicated context snippets around regex hits."""
    if not text:
        return []
    snippets: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(text):
        start = max(0, match.start() - 28)
        end = min(len(text), match.end() + 45)
        frag = _truncate_snippet(text[start:end])
        key = frag.lower()
        if frag and key not in seen:
            seen.add(key)
            snippets.append(frag)
            if len(snippets) >= limit:
                break
    return snippets


def _parse_address_parts(header_val: Any) -> tuple[str, str, str, str, str]:
    """
    Parse RFC-2822 address string safely into:
    (display_name, email_address, local_part, domain, org_domain).
    Handles nested angle brackets conservatively without modifying input.
    """
    if not isinstance(header_val, str) or not header_val.strip():
        return "", "", "", "", ""
    clean = header_val.strip()
    disp, addr = parseaddr(clean)
    disp_clean = disp.strip().strip('"').strip("'")
    addr_clean = addr.strip().strip("<>").lower()

    if (not addr_clean or "@" not in addr_clean) and "<" in clean and ">" in clean:
        addr_clean = clean.rsplit("<", 1)[1].split(">")[0].strip().lower()
    if not disp_clean and "<" in clean and ">" in clean:
        disp_clean = clean.rsplit("<", 1)[0].strip().strip('"').strip("'")

    if "@" not in addr_clean:
        return disp_clean, addr_clean, "", "", ""

    local_part, domain = addr_clean.rsplit("@", 1)
    local_part = local_part.strip()
    domain = domain.strip().rstrip(".")
    org_dom = _org_domain(domain) if domain else ""
    return disp_clean, addr_clean, local_part, domain, org_dom


def _extract_recipient_domains(meta: dict[str, Any]) -> list[str]:
    """Extract normalized recipient domains from 'to' and 'cc' fields purely for similarity audit."""
    domains: list[str] = []
    seen: set[str] = set()
    for key in ("to", "cc"):
        raw = meta.get(key)
        entries: list[str] = []
        if isinstance(raw, str):
            entries = [part.strip() for part in raw.split(",") if part.strip()]
        elif isinstance(raw, (list, tuple)):
            entries = [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
        for entry in entries:
            _, _, _, dom, org_dom = _parse_address_parts(entry)
            cand = org_dom or dom
            if cand and cand not in seen:
                seen.add(cand)
                domains.append(cand)
    return domains


def _extract_header_lookup(parsed_email: dict[str, Any]) -> tuple[dict[str, list[str]], bool]:
    """
    Build lowercase header lookup from parsed_email['headers'] cleanly.
    Returns (header_map, headers_inspectable).
    """
    headers_obj = parsed_email.get("headers")
    if not isinstance(headers_obj, dict):
        return {}, False

    raw_hdrs = headers_obj.get("raw_headers")
    target: dict[str, list[str]] = {}
    inspectable = False

    if isinstance(raw_hdrs, dict):
        inspectable = bool(raw_hdrs)
        for k, v in raw_hdrs.items():
            key_l = str(k).lower().strip()
            vals = [str(item) for item in v] if isinstance(v, list) else ([str(v)] if v is not None else [])
            target.setdefault(key_l, []).extend(vals)
    elif isinstance(raw_hdrs, list):
        inspectable = bool(raw_hdrs)
        for pair in raw_hdrs:
            if isinstance(pair, (tuple, list)) and len(pair) >= 2:
                key_l = str(pair[0]).lower().strip()
                target.setdefault(key_l, []).append(str(pair[1]))

    # Include direct normalized top-level header keys if present
    for k, v in headers_obj.items():
        if k == "raw_headers" or v is None:
            continue
        key_l = str(k).lower().strip()
        inspectable = True
        vals = [str(item) for item in v] if isinstance(v, list) else [str(v)]
        if key_l not in target:
            target[key_l] = vals

    return target, inspectable


def _strip_trailing_legal_disclaimer(text: str) -> tuple[str, bool]:
    """
    Exclude clearly recognizable trailing legal/confidentiality disclaimers from
    secrecy analysis without discarding earlier email prose or altering input.

    Requires BOTH a plausible trailing-footer boundary AND recognized legal
    boilerplate phrasing without active social-engineering secrecy lures.
    """
    if not text:
        return "", False

    matches = list(_TRAILING_LEGAL_MARKER_RE.finditer(text))
    if not matches:
        return text, False

    for match in reversed(matches):
        marker_start = match.start()
        tail = text[marker_start:]
        prefix = text[:marker_start]
        preceded_by_boundary = (
            marker_start == 0
            or "\n\n" in text[max(0, marker_start - 2) : match.end()]
            or bool(re.search(r"\n[-=_]{2,}\s*$", prefix))
            or marker_start >= max(20, int(len(text) * 0.35))
        )
        has_legal_language = bool(_TRAILING_LEGAL_CONFIRM_RE.search(tail))
        has_personal_isolation_lure = bool(_SECRECY_CUE_RE.search(tail))
        if (
            preceded_by_boundary
            and has_legal_language
            and not has_personal_isolation_lure
            and marker_start >= max(15, int(len(text) * 0.20))
        ):
            return prefix.rstrip(), True

    return text, False


def _domain_base_label(org_domain: str) -> str:
    """Return leftmost registered label of an organizational domain (e.g. 'acme.example' -> 'acme')."""
    if not org_domain or "." not in org_domain:
        return org_domain.lower().strip()
    return org_domain.lower().strip().split(".", 1)[0]


def _normalize_homoglyph_label(label: str) -> str:
    """Normalize common ASCII lookalike substitutions without external dependencies."""
    norm = label.lower().replace("rn", "m").replace("vv", "w")
    return "".join(_LEET_MAP.get(ch, ch) for ch in norm)


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute exact Damerau-Levenshtein edit distance (adjacent transpositions = 1 edit)."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def _decode_idn_hostname(hostname: str) -> tuple[str, bool, bool, str | None]:
    """Inspect Punycode/IDN traits safely offline, separating single-script IDN from homographs."""
    is_puny, is_homo, decoded, idn_details = _check_punycode_and_homograph(hostname)
    decoded_norm = (decoded or hostname).lower().strip()
    return decoded_norm, bool(is_puny), bool(is_homo), idn_details


def _check_domain_lookalike(
    candidate_domain: str,
    candidate_org: str,
    target_orgs: list[tuple[str, str]],
    *,
    allow_recipient_fuzzy: bool = False,
) -> tuple[bool, str, str, bool, bool]:
    """
    Evaluate whether candidate_domain is an actual homograph, typosquat,
    hyphenated, or unhyphenated corporate lookalike of target_orgs.

    Returns (is_lookalike, kind, detail, is_idn_punycode, is_untrusted_recipient_match).
    Single-script IDN Punycode alone never raises a lookalike finding unless
    mixed-script/homograph risk is detected or it matches a configured org target.
    """
    if not candidate_domain or not candidate_org:
        return False, "", "", False, False

    decoded_dom, is_puny, is_homo, idn_details = _decode_idn_hostname(candidate_domain)
    if is_homo:
        return (
            True,
            "mixed_script_homograph",
            idn_details or f"Mixed-script or homograph characters detected in domain '{candidate_domain}'.",
            is_puny,
            False,
        )

    cand_org_eval = _org_domain(decoded_dom) if is_puny else candidate_org
    cand_label = _domain_base_label(cand_org_eval or candidate_org)
    cand_norm = _normalize_homoglyph_label(cand_label)

    for target_org, provenance in target_orgs:
        if not target_org or candidate_org == target_org or cand_org_eval == target_org:
            continue
        is_configured_org = provenance == "configured_trusted_org"
        targ_label = _domain_base_label(target_org)
        if len(targ_label) < 4:
            continue
        targ_norm = _normalize_homoglyph_label(targ_label)

        # 1. Exact homoglyph substitution (e.g. 'n0rthstar' vs 'northstar', 'acrne' vs 'acme')
        if cand_norm == targ_norm and cand_label != targ_label:
            return (
                True,
                f"homoglyph_substitution ({provenance})",
                f"Domain '{candidate_domain}' uses character substitution resembling '{target_org}'.",
                is_puny,
                not is_configured_org,
            )

        # 2. Hyphenated padding (e.g. 'acme-hr-mail.example' vs 'acme.example')
        tokens = [t for t in cand_label.split("-") if t]
        if len(tokens) >= 2 and targ_label in tokens:
            return (
                True,
                f"hyphenated_lookalike ({provenance})",
                f"Domain '{candidate_domain}' embeds target label '{targ_label}' as a hyphenated lookalike of '{target_org}'.",
                is_puny,
                not is_configured_org,
            )

        # 3. Unhyphenated org lookalike variants (only vs configured orgs OR when allowed with corroboration)
        if is_configured_org or allow_recipient_fuzzy:
            for affix in _UNHYPHENATED_CORPORATE_AFFINITY_TOKENS:
                if cand_norm in (f"{targ_norm}{affix}", f"{affix}{targ_norm}"):
                    return (
                        True,
                        f"unhyphenated_org_variant ({provenance})",
                        f"Domain '{candidate_domain}' prepends/appends corporate token '{affix}' to '{targ_label}' ('{target_org}').",
                        is_puny,
                        not is_configured_org,
                    )

        # 4. Small Damerau-Levenshtein distance: allowed vs explicitly configured orgs (or strict dist==1 when corroborated)
        if is_configured_org and len(targ_label) >= 5:
            dist = _damerau_levenshtein(cand_norm, targ_norm)
            if dist <= 1 or (len(targ_label) >= 7 and dist <= 2):
                return (
                    True,
                    f"typosquat_similarity ({provenance})",
                    f"Domain '{candidate_domain}' differs by {dist} character edit(s) from configured org '{target_org}'.",
                    is_puny,
                    False,
                )
        elif allow_recipient_fuzzy and len(targ_label) >= 5:
            dist = _damerau_levenshtein(cand_norm, targ_norm)
            if dist == 1:
                return (
                    True,
                    f"untrusted_recipient_typosquat ({provenance})",
                    f"Domain '{candidate_domain}' differs by 1 edit from recipient domain '{target_org}' (untrusted contextual observation).",
                    is_puny,
                    True,
                )

    return False, "", "", is_puny, False


def _make_rule_record(
    rule_id: str,
    category: str,
    source: str,
    *,
    triggered: bool,
    severity: str,
    explanation: str,
    matched_evidence: list[str] | None = None,
    corroboration_required: bool = False,
    corroborated: bool = False,
    supporting_rule_ids: list[str] | None = None,
    corroboration_note: str = "",
) -> dict[str, Any]:
    """Construct a single, uniform schema record for triggered and non-triggered rules."""
    return {
        "rule_id": rule_id,
        "triggered": bool(triggered),
        "category": category,
        "severity": severity,
        "source": source,
        "explanation": explanation,
        "matched_evidence": list(matched_evidence or [])[:MAX_EVIDENCE_SNIPPETS],
        "corroboration": {
            "required": bool(corroboration_required),
            "corroborated": bool(corroborated),
            "supporting_rule_ids": sorted(set(supporting_rule_ids or [])),
            "note": corroboration_note,
        },
    }


# ---------------------------------------------------------------------------
# PUBLIC ENTRY POINT
# ---------------------------------------------------------------------------

def analyze_bec_indicators(
    parsed_email: Any,
    config: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """
    Evaluate Business Email Compromise (BEC) and social-engineering patterns
    deterministically using extracted email headers and body content.

    Parameters
    ----------
    parsed_email : dict[str, Any]
        Parsed output dictionary produced by Module 1 (email_parser). Never mutated.
    config : dict[str, Any], optional
        Optional offline configuration:
        - 'trusted_org_domains' / 'org_domains': iterable[str] of analyst-trusted org domains.
        - 'additional_freemail_domains': iterable[str] extending conservative freemail set.

    Returns
    -------
    dict[str, Any]
        Structured BEC analysis dictionary with categorical risk tier, uniform rule
        evaluations, triggered rules, corroborated evidence groups, identity observations,
        contextual modifiers, analyst escalation recommendation, and explicit limitations.
    """
    cfg = config if isinstance(config, dict) else {}
    limitations: list[str] = [
        "BEC rules rely on deterministic phrase and header heuristics; they do not compute a 0-100 score or calibrated maliciousness probability.",
        "Text and header clues cannot independently verify sender account compromise without enterprise directory or delivery-time logs.",
    ]

    if not isinstance(parsed_email, dict) or not parsed_email:
        limitations.append("Supplied parsed_email payload was missing or invalid; BEC evaluation returned inconclusive.")
        empty_rules = [
            _make_rule_record(
                rid,
                cat,
                src,
                triggered=False,
                severity=RISK_LEVEL_NONE,
                explanation="Rule skipped because parsed_email input was missing or invalid.",
            )
            for rid, cat, src in RULE_SPECS
        ]
        return {
            "analysis_status": "inconclusive",
            "analyzer_version": BEC_ANALYZER_VERSION,
            "bec_risk_level": RISK_LEVEL_NONE,
            "detected_patterns": [],
            "rule_evaluations": empty_rules,
            "triggered_rules": [],
            "corroborated_evidence": [],
            "identity_observations": {
                "from_display_name": "",
                "from_domain": "",
                "from_org_domain": "",
                "from_is_freemail": False,
                "from_claims_executive_title": False,
                "reply_to_domain": "",
                "reply_to_org_domain": "",
                "reply_to_is_freemail": False,
                "reply_to_differs_from_sender": False,
                "reply_to_benign_pattern": False,
                "return_path_domain": "",
                "return_path_org_domain": "",
                "return_path_differs_from_sender": False,
                "recipient_domains": [],
                "configured_trusted_org_domains": [],
                "idn_punycode_present": False,
                "untrusted_recipient_domain_similarity": False,
                "thread_headers_present": None,
                "multi_identity_divergence": False,
            },
            "contextual_modifiers": {
                "verification_bypass_present": False,
                "secrecy_framing_present": False,
                "coercive_urgency_present": False,
                "thread_prefix_without_references": False,
                "reply_to_divergence_present": False,
                "boilerplate_footer_stripped": False,
                "text_truncated": False,
                "benign_mail_flow_hints": [],
            },
            "escalation_recommended": False,
            "limitations": limitations,
        }

    # 1. Resolve offline configuration safely
    raw_trusted = cfg.get("trusted_org_domains")
    if raw_trusted is None:
        raw_trusted = cfg.get("org_domains")
    trusted_org_domains: list[str] = []
    if isinstance(raw_trusted, (list, tuple, set, frozenset)):
        seen_t: set[str] = set()
        for item in raw_trusted:
            if isinstance(item, str) and item.strip():
                org_t = _org_domain(item.strip())
                if org_t and org_t not in seen_t:
                    seen_t.add(org_t)
                    trusted_org_domains.append(org_t)

    freemail_set = set(DEFAULT_FREEMAIL_DOMAINS)
    extra_free = cfg.get("additional_freemail_domains")
    if isinstance(extra_free, (list, tuple, set, frozenset)):
        for item in extra_free:
            if isinstance(item, str) and item.strip():
                freemail_set.add(item.strip().lower())

    # 2. Extract metadata, headers, and subject/body text defensively (strictly strings, bounded)
    meta = parsed_email.get("email_metadata")
    if not isinstance(meta, dict):
        meta = {}
        limitations.append("email_metadata dictionary unavailable; header-based BEC rules had limited visibility.")

    def _optional_str(val: Any, field_label: str) -> str | None:
        if val is None:
            return None
        if isinstance(val, str):
            return val
        limitations.append(f"Field '{field_label}' had non-string type '{type(val).__name__}' and was safely ignored.")
        return None

    from_raw = _optional_str(meta.get("from"), "email_metadata.from")
    reply_to_raw = _optional_str(meta.get("reply_to"), "email_metadata.reply_to")
    return_path_raw = _optional_str(meta.get("return_path"), "email_metadata.return_path")
    raw_subj = _optional_str(meta.get("subject"), "email_metadata.subject")
    if raw_subj is None:
        raw_subj = _optional_str(parsed_email.get("subject"), "subject")

    text_truncated = False
    subject_full = (raw_subj or "").strip()
    if len(subject_full) > MAX_SUBJECT_CHARS:
        subject = subject_full[:MAX_SUBJECT_CHARS]
        text_truncated = True
    else:
        subject = subject_full

    from_disp, from_addr, from_local, from_dom, from_org = _parse_address_parts(from_raw)
    _, reply_addr, _, reply_dom, reply_org = _parse_address_parts(reply_to_raw)
    _, _, _, rp_dom, rp_org = _parse_address_parts(return_path_raw)

    recipient_domains = _extract_recipient_domains(meta)
    header_map, headers_inspectable = _extract_header_lookup(parsed_email)
    if not headers_inspectable:
        limitations.append("RFC header map unavailable; threading and mailing-list header checks were omitted.")

    body_dict = parsed_email.get("body")
    body_text = ""
    if isinstance(body_dict, dict):
        plain = _optional_str(body_dict.get("plain_text"), "body.plain_text")
        html_raw = _optional_str(body_dict.get("html"), "body.html")
        if plain and plain.strip():
            raw_body = plain.strip()
            if len(raw_body) > MAX_ANALYZED_TEXT_CHARS:
                body_text = raw_body[:MAX_ANALYZED_TEXT_CHARS]
                text_truncated = True
            else:
                body_text = raw_body
        elif html_raw and html_raw.strip():
            raw_html = html_raw.strip()
            if len(raw_html) > MAX_ANALYZED_TEXT_CHARS:
                raw_html = raw_html[:MAX_ANALYZED_TEXT_CHARS]
                text_truncated = True
            body_text = _strip_html_tags(raw_html)
    elif isinstance(body_dict, str) and body_dict.strip():
        raw_body = body_dict.strip()
        if len(raw_body) > MAX_ANALYZED_TEXT_CHARS:
            body_text = raw_body[:MAX_ANALYZED_TEXT_CHARS]
            text_truncated = True
        else:
            body_text = raw_body
    elif body_dict is not None:
        limitations.append(f"Field 'body' had non-string/non-dict type '{type(body_dict).__name__}' and was safely ignored.")

    if not body_text:
        fallback_body = _optional_str(parsed_email.get("body_text"), "body_text")
        if fallback_body and fallback_body.strip():
            raw_body = fallback_body.strip()
            if len(raw_body) > MAX_ANALYZED_TEXT_CHARS:
                body_text = raw_body[:MAX_ANALYZED_TEXT_CHARS]
                text_truncated = True
            else:
                body_text = raw_body

    if text_truncated:
        limitations.append(
            f"Input text exceeded {MAX_ANALYZED_TEXT_CHARS:,} characters and was bounded prior to BEC regex/HTML scanning."
        )

    if not subject and not body_text:
        limitations.append("Email subject and body text were both empty; textual BEC rules could not inspect prose.")

    combined_text = f"{subject}\n\n{body_text}".strip() if (subject and body_text) else (subject or body_text)
    if len(combined_text) > MAX_ANALYZED_TEXT_CHARS:
        combined_text = combined_text[:MAX_ANALYZED_TEXT_CHARS]
        text_truncated = True
    body_no_footer, footer_stripped = _strip_trailing_legal_disclaimer(body_text)
    secrecy_scan_text = f"{subject}\n\n{body_no_footer}".strip() if (subject and body_no_footer) else (subject or body_no_footer)

    # 3. Identity & Flow Signals
    from_is_freemail = bool(from_dom in freemail_set or from_org in freemail_set)
    reply_is_freemail = bool(reply_dom in freemail_set or reply_org in freemail_set)
    from_claims_exec = bool(from_disp and _EXEC_TITLE_RE.search(from_disp))

    reply_to_differs = bool(from_org and reply_org and reply_org != from_org)
    return_path_differs = bool(from_org and rp_org and rp_org != from_org)
    multi_identity_div = bool(reply_to_differs and return_path_differs)

    benign_flow_hints: list[str] = []
    if any(h in header_map for h in ("list-id", "list-unsubscribe")):
        benign_flow_hints.append("mailing_list_headers")
    auto_sub_vals = " ".join(header_map.get("auto-submitted", [])).lower()
    if auto_sub_vals and "no" not in auto_sub_vals:
        benign_flow_hints.append("auto_submitted_header")
    prec_vals = " ".join(header_map.get("precedence", [])).lower()
    if any(tok in prec_vals for tok in ("bulk", "list", "junk")):
        benign_flow_hints.append("bulk_or_list_precedence")
    if from_local and (from_local in AUTOMATED_LOCAL_PARTS or any(from_local.startswith(p) for p in ("noreply", "no-reply"))):
        benign_flow_hints.append("automated_sender_local_part")
    reply_to_benign_pattern = bool(reply_to_differs and benign_flow_hints)

    has_in_reply_to = bool(header_map.get("in-reply-to"))
    has_references = bool(header_map.get("references"))
    thread_headers_present: bool | None = (
        bool(has_in_reply_to or has_references) if headers_inspectable else None
    )
    fake_thread_prefix = bool(
        headers_inspectable
        and subject
        and _THREAD_PREFIX_RE.match(subject)
        and not thread_headers_present
    )

    # 4. Evaluate Content Lure Rules (require two-clause co-occurrence)
    # 4a. Gift-card purchase + code/photo sharing scam
    gc_entities = _collect_regex_snippets(_GIFT_CARD_ENTITY_RE, combined_text)
    gc_acquire = _collect_regex_snippets(_GIFT_CARD_ACQUIRE_RE, combined_text)
    gc_share = _collect_regex_snippets(_GIFT_CARD_SHARE_RE, combined_text)
    gc_passive = bool(_GIFT_CARD_PASSIVE_REWARD_RE.search(combined_text))
    gift_card_hit = bool(gc_entities and gc_acquire and gc_share)
    # Also handle explicit scratch/photo of back + card even without separate 'buy' verb if employee task present
    if not gift_card_hit and gc_entities and gc_share and re.search(r"\b(?:scratch|photo(?:graph)?s?\s+of\s+the\s+back|pin\s+numbers?)\b", combined_text, re.IGNORECASE):
        if not gc_passive:
            gift_card_hit = True

    # 4b. Payment diversion (instrument + mutation/redirect/unverified immediate wire)
    pay_inst = _collect_regex_snippets(_PAYMENT_INSTRUMENT_RE, combined_text)
    pay_mut = _collect_regex_snippets(_PAYMENT_MUTATION_RE, combined_text)
    pay_routine = bool(_PAYMENT_ROUTINE_REMINDER_RE.search(combined_text))
    payment_div_hit = bool(pay_inst and pay_mut)
    if payment_div_hit and pay_routine and not re.search(r"\b(?:changed|new\s+(?:bank|account|beneficiary|routing|iban)|redirect|disregard)\b", combined_text, re.IGNORECASE):
        payment_div_hit = False

    # 4c. Modifiers (Bypass, Secrecy, Urgency)
    bypass_hits = _collect_regex_snippets(_BYPASS_PLEA_RE, combined_text)
    # Bypass requires actionable task/financial/identity context rather than standalone phrasing
    has_action_or_identity_context = bool(
        gift_card_hit or payment_div_hit or pay_inst or gc_entities or from_is_freemail or reply_to_differs or fake_thread_prefix
    )
    bypass_hit = bool(bypass_hits and has_action_or_identity_context)

    secrecy_hits = _collect_regex_snippets(_SECRECY_CUE_RE, secrecy_scan_text)
    secrecy_hit = bool(secrecy_hits)

    urg_deadline = _collect_regex_snippets(_URGENCY_DEADLINE_RE, combined_text)
    urg_pressure = _collect_regex_snippets(_URGENCY_PRESSURE_TASK_RE, combined_text)
    # Coercive urgency requires BOTH deadline AND task/consequence pressure, AND must not fire on operational alerts alone
    urgency_hit = bool(urg_deadline and urg_pressure)

    # 5. Evaluate Lookalike Sender / Reply-To Domain
    # Strictly prioritize explicitly configured trusted_org_domains.
    # Unconfigured recipient domains are ONLY inspected when strong independent BEC content
    # corroboration exists, or logged as an untrusted contextual observation without escalation.
    has_strong_content_lure = bool(gift_card_hit or payment_div_hit or secrecy_hit or bypass_hit)
    similarity_targets: list[tuple[str, str]] = [
        (org_d, "configured_trusted_org") for org_d in trusted_org_domains
    ]
    for rec_d in recipient_domains:
        if rec_d not in trusted_org_domains:
            similarity_targets.append((rec_d, "untrusted_recipient_domain"))

    from_look_raw, from_look_kind, from_look_detail, from_idn_puny, from_untrusted_rec = _check_domain_lookalike(
        from_dom,
        from_org,
        similarity_targets,
        allow_recipient_fuzzy=has_strong_content_lure,
    )
    reply_look_raw, reply_look_kind, reply_look_detail, reply_idn_puny, reply_untrusted_rec = (
        _check_domain_lookalike(
            reply_dom,
            reply_org,
            similarity_targets,
            allow_recipient_fuzzy=has_strong_content_lure,
        )
        if reply_to_differs
        else (False, "", "", False, False)
    )
    idn_punycode_present = bool(from_idn_puny or reply_idn_puny)
    untrusted_recipient_similarity = bool(
        (from_look_raw and from_untrusted_rec) or (reply_look_raw and reply_untrusted_rec)
    )
    # Recipient-domain similarity promotes to a lookalike rule finding ONLY when explicitly
    # configured as a trusted org OR corroborated by strong independent BEC content lures.
    from_lookalike = bool(from_look_raw and (not from_untrusted_rec or has_strong_content_lure))
    reply_lookalike = bool(reply_look_raw and (not reply_untrusted_rec or has_strong_content_lure))
    lookalike_hit = bool(from_lookalike or reply_lookalike)

    # 6. Evaluate Executive Title Impersonation (Safeguarded)
    # Bare Reply-To divergence or external domain alone must NEVER trigger executive impersonation.
    has_actionable_bec_ask = bool(
        gift_card_hit or payment_div_hit or bypass_hit or secrecy_hit or urgency_hit
    )
    exec_external_hit = False
    exec_reason = ""
    if from_claims_exec and from_org:
        if from_is_freemail:
            exec_external_hit = True
            exec_reason = (
                f"Display name '{_truncate_snippet(from_disp, 60)}' claims an executive/leadership title while sending from "
                f"public freemail domain '{from_dom}'."
            )
        elif trusted_org_domains and from_org not in trusted_org_domains and has_actionable_bec_ask:
            exec_external_hit = True
            exec_reason = (
                f"Display name '{_truncate_snippet(from_disp, 60)}' claims an executive title from domain '{from_org}', which is outside "
                "explicitly configured trusted organization domains and is accompanied by an actionable BEC or social-engineering lure."
            )
        elif (not trusted_org_domains) and has_strong_content_lure:
            exec_external_hit = True
            exec_reason = (
                f"Display name '{_truncate_snippet(from_disp, 60)}' claims an executive title from domain '{from_org}' paired with "
                "high-risk actionable BEC content indicators."
            )

    # 7. Reply-To Divergence Context Evaluation
    # Benign list/automated Reply-To without suspicious lures does NOT trigger as a threat indicator.
    has_lure_or_modifier = bool(
        gift_card_hit or payment_div_hit or exec_external_hit or lookalike_hit or secrecy_hit or bypass_hit or urgency_hit
    )
    reply_to_rule_triggered = bool(
        reply_to_differs and (not reply_to_benign_pattern or has_lure_or_modifier)
    )

    # 8. Thread Prefix Spoofing (Weak contextual corroborator only: never triggered merely by Reply-To)
    thread_spoof_triggered = bool(
        fake_thread_prefix and has_lure_or_modifier
    )

    # 9. Compute Cross-Rule Corroboration & Severities
    raw_triggered_ids: set[str] = set()
    if exec_external_hit:
        raw_triggered_ids.add("BEC_EXEC_TITLE_EXTERNAL_DOMAIN")
    if lookalike_hit:
        raw_triggered_ids.add("BEC_LOOKALIKE_SENDER_DOMAIN")
    if gift_card_hit:
        raw_triggered_ids.add("BEC_GIFT_CARD_PURCHASE_SCAM")
    if payment_div_hit:
        raw_triggered_ids.add("BEC_PAYMENT_DIVERSION_REQUEST")
    if bypass_hit:
        raw_triggered_ids.add("BEC_VERIFICATION_BYPASS_PLEA")
    if secrecy_hit:
        raw_triggered_ids.add("BEC_SECRECY_CONFIDENTIALITY_FRAMING")
    if urgency_hit:
        raw_triggered_ids.add("BEC_COERCIVE_URGENCY_PRESSURE")
    if reply_to_rule_triggered:
        raw_triggered_ids.add("BEC_REPLY_TO_DIVERGENCE_CONTEXT")
    if thread_spoof_triggered:
        raw_triggered_ids.add("BEC_THREAD_PREFIX_SPOOFING")

    def _others(rid: str) -> list[str]:
        return sorted(x for x in raw_triggered_ids if x != rid)

    rule_evaluations: list[dict[str, Any]] = []

    # Rule 1: BEC_EXEC_TITLE_EXTERNAL_DOMAIN
    r1_all_supp = _others("BEC_EXEC_TITLE_EXTERNAL_DOMAIN")
    # Correlated header observations (Reply-To/Lookalike/Thread-Prefix) do not corroborate without an actionable ask
    r1_supp = [
        sid for sid in r1_all_supp
        if has_actionable_bec_ask
        and sid not in {"BEC_THREAD_PREFIX_SPOOFING"}
    ]
    r1_corr = bool(r1_supp and has_actionable_bec_ask)
    r1_sev = (
        RISK_LEVEL_HIGH if (exec_external_hit and r1_corr)
        else (RISK_LEVEL_LOW if exec_external_hit else RISK_LEVEL_NONE)
    )
    r1_ev = (
        [f"Display='{_truncate_snippet(from_disp, 60)}'; from_domain={from_dom}"]
        if exec_external_hit else []
    )
    rule_evaluations.append(_make_rule_record(
        "BEC_EXEC_TITLE_EXTERNAL_DOMAIN",
        "executive_impersonation",
        "header",
        triggered=exec_external_hit,
        severity=r1_sev,
        explanation=(
            exec_reason if exec_external_hit else
            "No executive impersonation from an unassociated freemail or untrusted external domain was corroborated."
        ),
        matched_evidence=r1_ev,
        corroboration_required=True,
        corroborated=r1_corr if exec_external_hit else False,
        supporting_rule_ids=r1_supp if exec_external_hit else [],
        corroboration_note=(
            "Executive title claims alone never trigger; requires freemail origin or actionable social-engineering corroboration."
        ),
    ))

    # Rule 2: BEC_LOOKALIKE_SENDER_DOMAIN
    r2_all_supp = _others("BEC_LOOKALIKE_SENDER_DOMAIN")
    r2_supp = [
        sid for sid in r2_all_supp
        if has_actionable_bec_ask
        and (sid != "BEC_EXEC_TITLE_EXTERNAL_DOMAIN" or has_strong_content_lure)
    ]
    r2_corr = bool(r2_supp and has_actionable_bec_ask)
    r2_ev = [d for d in (from_look_detail if from_lookalike else "", reply_look_detail if reply_lookalike else "") if d]
    r2_kind_all = f"{from_look_kind} {reply_look_kind}"
    r2_sev = (
        RISK_LEVEL_HIGH if (lookalike_hit and (r2_corr or "mixed_script_homograph" in r2_kind_all or ("configured_trusted_org" in r2_kind_all and has_actionable_bec_ask)))
        else (RISK_LEVEL_MEDIUM if lookalike_hit else RISK_LEVEL_NONE)
    )
    rule_evaluations.append(_make_rule_record(
        "BEC_LOOKALIKE_SENDER_DOMAIN",
        "lookalike_sender_domain",
        "header",
        triggered=lookalike_hit,
        severity=r2_sev,
        explanation=(
            "; ".join(r2_ev) if lookalike_hit else
            "Sender and Reply-To domains did not trigger homograph or trusted-organization lookalike checks."
        ),
        matched_evidence=r2_ev if lookalike_hit else [],
        corroboration_required=False,
        corroborated=r2_corr if lookalike_hit else False,
        supporting_rule_ids=r2_supp if lookalike_hit else [],
        corroboration_note="Single-script IDN and unconfigured recipient domains are excluded unless mixed-script homograph or corroborated by BEC lures.",
    ))

    # Rule 3: BEC_GIFT_CARD_PURCHASE_SCAM
    r3_supp = _others("BEC_GIFT_CARD_PURCHASE_SCAM")
    r3_corr = bool(r3_supp)
    r3_sev = (
        RISK_LEVEL_HIGH if (gift_card_hit and r3_corr)
        else (RISK_LEVEL_MEDIUM if gift_card_hit else RISK_LEVEL_NONE)
    )
    r3_ev = (gc_entities[:1] + gc_acquire[:1] + gc_share[:1]) if gift_card_hit else []
    rule_evaluations.append(_make_rule_record(
        "BEC_GIFT_CARD_PURCHASE_SCAM",
        "gift_card_scam",
        "subject_body",
        triggered=gift_card_hit,
        severity=r3_sev,
        explanation=(
            "Message combines gift-card purchase/acquisition instructions with requests to share card codes, PINs, or photographs."
            if gift_card_hit else
            "No co-occurring gift-card purchase and code-sharing request detected (passive employee rewards excluded)."
        ),
        matched_evidence=r3_ev,
        corroboration_required=True,
        corroborated=r3_corr if gift_card_hit else False,
        supporting_rule_ids=r3_supp if gift_card_hit else [],
        corroboration_note="Requires gift-card entity + purchase/acquisition + code/photo transmission verbs.",
    ))

    # Rule 4: BEC_PAYMENT_DIVERSION_REQUEST
    r4_supp = _others("BEC_PAYMENT_DIVERSION_REQUEST")
    r4_corr = bool(r4_supp)
    r4_sev = (
        RISK_LEVEL_HIGH if (payment_div_hit and r4_corr)
        else (RISK_LEVEL_MEDIUM if payment_div_hit else RISK_LEVEL_NONE)
    )
    r4_ev = (pay_inst[:1] + pay_mut[:2]) if payment_div_hit else []
    rule_evaluations.append(_make_rule_record(
        "BEC_PAYMENT_DIVERSION_REQUEST",
        "payment_diversion",
        "subject_body",
        triggered=payment_div_hit,
        severity=r4_sev,
        explanation=(
            "Message combines financial settlement terms with a directive to alter bank/beneficiary details, redirect an invoice, or urgently release a transfer."
            if payment_div_hit else
            "No payment-detail mutation, beneficiary change, or invoice redirection directive detected."
        ),
        matched_evidence=r4_ev,
        corroboration_required=True,
        corroborated=r4_corr if payment_div_hit else False,
        supporting_rule_ids=r4_supp if payment_div_hit else [],
        corroboration_note="Routine invoice reminders without beneficiary mutation or redirection do not trigger.",
    ))

    # Rule 5: BEC_VERIFICATION_BYPASS_PLEA
    r5_supp = _others("BEC_VERIFICATION_BYPASS_PLEA")
    r5_corr = bool(set(r5_supp) & (PRIMARY_LURE_RULE_IDS | {"BEC_REPLY_TO_DIVERGENCE_CONTEXT"}))
    r5_sev = (
        RISK_LEVEL_MEDIUM if (bypass_hit and r5_corr)
        else (RISK_LEVEL_LOW if bypass_hit else RISK_LEVEL_NONE)
    )
    rule_evaluations.append(_make_rule_record(
        "BEC_VERIFICATION_BYPASS_PLEA",
        "verification_bypass",
        "subject_body",
        triggered=bypass_hit,
        severity=r5_sev,
        explanation=(
            "Message requests avoiding phone confirmation or bypassing standard approval/verification workflows."
            if bypass_hit else
            "No procedural verification-bypass or callback-avoidance plea detected alongside actionable context."
        ),
        matched_evidence=bypass_hits if bypass_hit else [],
        corroboration_required=True,
        corroborated=r5_corr if bypass_hit else False,
        supporting_rule_ids=r5_supp if bypass_hit else [],
        corroboration_note="Corroborating modifier only; standalone meeting availability excuses never classify as BEC.",
    ))

    # Rule 6: BEC_SECRECY_CONFIDENTIALITY_FRAMING
    r6_supp = _others("BEC_SECRECY_CONFIDENTIALITY_FRAMING")
    r6_corr = bool(set(r6_supp) & (PRIMARY_LURE_RULE_IDS | {"BEC_REPLY_TO_DIVERGENCE_CONTEXT"}))
    r6_sev = (
        RISK_LEVEL_MEDIUM if (secrecy_hit and r6_corr)
        else (RISK_LEVEL_LOW if secrecy_hit else RISK_LEVEL_NONE)
    )
    rule_evaluations.append(_make_rule_record(
        "BEC_SECRECY_CONFIDENTIALITY_FRAMING",
        "secrecy_framing",
        "subject_body",
        triggered=secrecy_hit,
        severity=r6_sev,
        explanation=(
            "Message uses active secrecy or compartmentalization instructions outside trailing legal disclaimer footers."
            if secrecy_hit else
            "No non-boilerplate secrecy or concealment instructions detected."
        ),
        matched_evidence=secrecy_hits if secrecy_hit else [],
        corroboration_required=True,
        corroborated=r6_corr if secrecy_hit else False,
        supporting_rule_ids=r6_supp if secrecy_hit else [],
        corroboration_note="Corroborating modifier only; trailing legal confidentiality notices are excluded from secrecy matching.",
    ))

    # Rule 7: BEC_COERCIVE_URGENCY_PRESSURE
    r7_supp = _others("BEC_COERCIVE_URGENCY_PRESSURE")
    r7_corr = bool(set(r7_supp) & (PRIMARY_LURE_RULE_IDS | {"BEC_REPLY_TO_DIVERGENCE_CONTEXT"}))
    r7_sev = (
        RISK_LEVEL_LOW if urgency_hit else RISK_LEVEL_NONE
    )
    r7_ev = (urg_deadline[:1] + urg_pressure[:2]) if urgency_hit else []
    rule_evaluations.append(_make_rule_record(
        "BEC_COERCIVE_URGENCY_PRESSURE",
        "coercive_urgency",
        "subject_body",
        triggered=urgency_hit,
        severity=r7_sev,
        explanation=(
            "Message pairs strict time deadlines with coercive pressure, availability probes, or urgent financial task framing."
            if urgency_hit else
            "No paired coercive deadline + financial/availability pressure detected (standalone urgency keywords ignored)."
        ),
        matched_evidence=r7_ev,
        corroboration_required=True,
        corroborated=r7_corr if urgency_hit else False,
        supporting_rule_ids=r7_supp if urgency_hit else [],
        corroboration_note="Modifier-only signal; operational alerts and bare 'urgent' wording never trigger BEC.",
    ))

    # Rule 8: BEC_REPLY_TO_DIVERGENCE_CONTEXT
    # Correlated header rules alone (exec title, lookalike, thread-prefix) or bare non-freemail urgency
    # do not corroborate Reply-To divergence without an actionable social-engineering/content lure.
    r8_all_supp = _others("BEC_REPLY_TO_DIVERGENCE_CONTEXT")
    r8_supp = [
        sid for sid in r8_all_supp
        if (
            sid not in {
                "BEC_THREAD_PREFIX_SPOOFING",
                "BEC_COERCIVE_URGENCY_PRESSURE",
                "BEC_EXEC_TITLE_EXTERNAL_DOMAIN",
                "BEC_LOOKALIKE_SENDER_DOMAIN",
            }
            or has_strong_content_lure
            or (reply_is_freemail and has_actionable_bec_ask)
        )
    ]
    r8_corr = bool(r8_supp)
    if reply_to_rule_triggered:
        if r8_corr and (
            bool(set(r8_supp) & (PRIMARY_LURE_RULE_IDS | {"BEC_SECRECY_CONFIDENTIALITY_FRAMING", "BEC_VERIFICATION_BYPASS_PLEA"}))
            or (reply_is_freemail and has_actionable_bec_ask)
        ):
            r8_sev = RISK_LEVEL_HIGH
        elif r8_corr:
            r8_sev = RISK_LEVEL_MEDIUM
        else:
            # Header-only or standalone Reply-To divergence remains purely informational
            r8_sev = RISK_LEVEL_LOW
    else:
        r8_sev = RISK_LEVEL_NONE

    r8_ev = (
        [f"From org={from_org}; Reply-To org={reply_org} (freemail={reply_is_freemail})"]
        if reply_to_rule_triggered else []
    )
    rule_evaluations.append(_make_rule_record(
        "BEC_REPLY_TO_DIVERGENCE_CONTEXT",
        "reply_to_divergence",
        "header",
        triggered=reply_to_rule_triggered,
        severity=r8_sev,
        explanation=(
            f"Reply-To organizational domain ('{reply_org}') diverges from Header From domain ('{from_org}')."
            if reply_to_rule_triggered else
            (
                "Reply-To divergence aligns with mailing-list/automated-sender flow and no BEC lures are present."
                if reply_to_benign_pattern else
                "Reply-To domain aligns with sender domain or no Reply-To header is present."
            )
        ),
        matched_evidence=r8_ev,
        corroboration_required=False,
        corroborated=r8_corr if reply_to_rule_triggered else False,
        supporting_rule_ids=r8_supp if reply_to_rule_triggered else [],
        corroboration_note="Standalone Reply-To divergence is informational only and never escalated by weak thread-prefix clues.",
    ))

    # Rule 9: BEC_THREAD_PREFIX_SPOOFING
    r9_supp = [sid for sid in _others("BEC_THREAD_PREFIX_SPOOFING") if sid != "BEC_REPLY_TO_DIVERGENCE_CONTEXT" or has_lure_or_modifier]
    r9_corr = bool(set(r9_supp) & PRIMARY_LURE_RULE_IDS)
    r9_sev = RISK_LEVEL_LOW if thread_spoof_triggered else RISK_LEVEL_NONE
    rule_evaluations.append(_make_rule_record(
        "BEC_THREAD_PREFIX_SPOOFING",
        "thread_prefix_spoofing",
        "header_subject",
        triggered=thread_spoof_triggered,
        severity=r9_sev,
        explanation=(
            f"Subject begins with reply/forward prefix while In-Reply-To and References headers are absent, alongside {', '.join(r9_supp)}."
            if thread_spoof_triggered else
            "No corroborated unthreaded Re:/Fwd: pretext spoofing detected."
        ),
        matched_evidence=[f"Subject: {_truncate_snippet(subject)} (no In-Reply-To/References)"] if thread_spoof_triggered else [],
        corroboration_required=True,
        corroborated=r9_corr if thread_spoof_triggered else False,
        supporting_rule_ids=r9_supp if thread_spoof_triggered else [],
        corroboration_note="Weak contextual signal only; never triggered solely by Reply-To divergence.",
    ))

    triggered_rules = [r for r in rule_evaluations if r["triggered"]]

    # 10. Determine Overall Categorical bec_risk_level with Independent Evidence Families
    primary_hits = [r for r in triggered_rules if r["rule_id"] in PRIMARY_LURE_RULE_IDS]
    reply_hit = next((r for r in triggered_rules if r["rule_id"] == "BEC_REPLY_TO_DIVERGENCE_CONTEXT"), None)

    corroborated_groups: list[dict[str, Any]] = []
    for r in triggered_rules:
        if r["corroboration"]["corroborated"]:
            corroborated_groups.append({
                "rule_id": r["rule_id"],
                "category": r["category"],
                "severity": r["severity"],
                "supporting_rule_ids": r["corroboration"]["supporting_rule_ids"],
                "summary": r["explanation"],
            })

    strong_financial_or_lookalike = {
        "BEC_GIFT_CARD_PURCHASE_SCAM",
        "BEC_PAYMENT_DIVERSION_REQUEST",
        "BEC_LOOKALIKE_SENDER_DOMAIN",
    }
    primary_ids = {r["rule_id"] for r in primary_hits}
    modifier_ids = {r["rule_id"] for r in triggered_rules if r["rule_id"] in MODIFIER_RULE_IDS}
    strong_modifier_ids = modifier_ids & {"BEC_VERIFICATION_BYPASS_PLEA", "BEC_SECRECY_CONFIDENTIALITY_FRAMING"}
    weak_modifier_ids = modifier_ids & {"BEC_COERCIVE_URGENCY_PRESSURE", "BEC_THREAD_PREFIX_SPOOFING"}
    content_lure_ids = primary_ids & {"BEC_GIFT_CARD_PURCHASE_SCAM", "BEC_PAYMENT_DIVERSION_REQUEST"}

    # Tier determination ensures weak/correlated header-only cues cannot produce HIGH escalation
    if (
        (len(content_lure_ids) >= 1 and (len(modifier_ids) >= 1 or exec_external_hit or lookalike_hit or reply_hit is not None or len(content_lure_ids) >= 2))
        or (lookalike_hit and has_actionable_bec_ask)
        or (exec_external_hit and bool(strong_modifier_ids or (from_is_freemail and urgency_hit)))
        or (reply_hit is not None and bool(strong_modifier_ids))
        or (reply_hit is not None and (reply_is_freemail or multi_identity_div) and bool(has_actionable_bec_ask))
    ):
        bec_risk_level = RISK_LEVEL_HIGH
    elif (
        bool(primary_ids & strong_financial_or_lookalike)
        or (reply_hit is not None and reply_is_freemail and bool(weak_modifier_ids - {"BEC_THREAD_PREFIX_SPOOFING"}))
    ):
        bec_risk_level = RISK_LEVEL_MEDIUM
    elif (
        exec_external_hit
        or (reply_hit is not None and has_actionable_bec_ask)
    ):
        bec_risk_level = RISK_LEVEL_LOW
    else:
        # Standalone non-freemail Reply-To divergence, benign IDN/recipient domain similarity,
        # standalone weak modifier/thread cues, or benign prose -> NONE
        bec_risk_level = RISK_LEVEL_NONE

    escalation_recommended = bec_risk_level in (RISK_LEVEL_MEDIUM, RISK_LEVEL_HIGH)

    # Only report actionable/corroborated categories in detected_patterns when bec_risk_level != 'none'
    detected_patterns = sorted({
        r["category"]
        for r in triggered_rules
        if bec_risk_level != RISK_LEVEL_NONE or r["corroboration"]["corroborated"]
    })

    return {
        "analysis_status": "completed",
        "analyzer_version": BEC_ANALYZER_VERSION,
        "bec_risk_level": bec_risk_level,
        "detected_patterns": detected_patterns,
        "rule_evaluations": rule_evaluations,
        "triggered_rules": triggered_rules,
        "corroborated_evidence": corroborated_groups,
        "identity_observations": {
            "from_display_name": _truncate_snippet(from_disp, 80) if from_disp else "",
            "from_domain": from_dom,
            "from_org_domain": from_org,
            "from_is_freemail": from_is_freemail,
            "from_claims_executive_title": from_claims_exec,
            "reply_to_domain": reply_dom,
            "reply_to_org_domain": reply_org,
            "reply_to_is_freemail": reply_is_freemail,
            "reply_to_differs_from_sender": reply_to_differs,
            "reply_to_benign_pattern": reply_to_benign_pattern,
            "return_path_domain": rp_dom,
            "return_path_org_domain": rp_org,
            "return_path_differs_from_sender": return_path_differs,
            "recipient_domains": recipient_domains,
            "configured_trusted_org_domains": trusted_org_domains,
            "idn_punycode_present": idn_punycode_present,
            "untrusted_recipient_domain_similarity": untrusted_recipient_similarity,
            "thread_headers_present": thread_headers_present,
            "multi_identity_divergence": multi_identity_div,
        },
        "contextual_modifiers": {
            "verification_bypass_present": bypass_hit,
            "secrecy_framing_present": secrecy_hit,
            "coercive_urgency_present": urgency_hit,
            "thread_prefix_without_references": fake_thread_prefix,
            "reply_to_divergence_present": reply_to_differs,
            "boilerplate_footer_stripped": footer_stripped,
            "text_truncated": text_truncated,
            "benign_mail_flow_hints": benign_flow_hints,
        },
        "escalation_recommended": escalation_recommended,
        "limitations": limitations,
    }
