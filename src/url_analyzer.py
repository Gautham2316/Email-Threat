"""
src/url_analyzer.py
===================
Module 3: URL Threat Analysis Engine
SIH 2026 — AI-Powered Email Threat Detection Platform

Analyzes URLs extracted from suspicious emails using static, heuristic,
lexical, and structural feature extraction.

CRITICAL SECURITY GUARANTEES:
1. Zero Network Access: Never opens, fetches, crawls, or resolves DNS for
   any submitted URL.
2. Non-Destructive: Preserves the original raw URL as forensic evidence.
3. Safe Defanging: Converts active links to safe representations
   (e.g., hxxps://example[.]com) to prevent accidental clicking.
4. Bounded & Explainable Scoring: Heuristic risk scores are strictly bounded
   in [0, 100] with detailed evidence for every triggered indicator.
5. No False Claims: Threat intelligence reputation status is explicitly
   reported as 'not_checked' rather than falsely declaring URLs 'safe'.

AUTHOR: SIH 2026 Team
VERSION: 1.0.0
"""

from __future__ import annotations

import html
import ipaddress
import re
import unicodedata
import urllib.parse
from datetime import datetime, timezone
from typing import Any

import tldextract as _tldextract

try:
    from src.routing_analyzer import classify_ip_address
except ImportError:
    from routing_analyzer import classify_ip_address

ANALYZER_VERSION: str = "1.0.0"

# ---------------------------------------------------------------------------
# Offline PSL extractor using bundled snapshot (zero network, no caching)
# ---------------------------------------------------------------------------
_TLD_EXTRACT = _tldextract.TLDExtract(
    cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True
)

# ---------------------------------------------------------------------------
# Known URL shortener services (local documented list)
# ---------------------------------------------------------------------------
SHORTENER_DOMAINS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "mcaf.ee", "rebrand.ly", "tiny.cc", "clck.ru",
    "cutt.ly", "shorturl.at", "qr.ae", "rb.gy", "v.gd", "soo.gd",
    "trib.al", "s.id", "t.ly", "lnkd.in", "bc.vc", "linktr.ee"
})

# ---------------------------------------------------------------------------
# High-profile brands targeted in email phishing campaigns
# Maps brand keyword -> legitimate primary organizational domain
# ---------------------------------------------------------------------------
TARGETED_BRANDS: dict[str, str] = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "office365": "office.com",
    "outlook": "live.com",
    "google": "google.com",
    "gmail": "google.com",
    "apple": "apple.com",
    "icloud": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "citibank": "citi.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "usps": "usps.com",
    "adobe": "adobe.com",
    "dropbox": "dropbox.com",
    "docusign": "docusign.com",
    "sbi": "onlinesbi.sbi",
    "hdfc": "hdfcbank.com",
    "icici": "icicibank.com",
}

# ---------------------------------------------------------------------------
# Phishing action keywords frequently observed in malicious URLs
# ---------------------------------------------------------------------------
PHISHING_KEYWORDS: frozenset[str] = frozenset({
    "login", "signin", "sign-in", "log-in", "verify", "verification",
    "authenticate", "authentication", "security", "secure", "account",
    "update", "banking", "confirm", "confirmation", "password", "credential",
    "wallet", "restore", "unlock", "suspended", "re-activate", "alert",
    "notice", "validate", "invoice", "payment", "billing"
})

# ---------------------------------------------------------------------------
# Dangerous/suspicious payload file extensions in URL paths
# ---------------------------------------------------------------------------
SUSPICIOUS_PAYLOAD_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".hta",
    ".ps1", ".apk", ".iso", ".img", ".vhd", ".zip", ".rar", ".7z",
    ".tar", ".gz", ".msi", ".dll", ".jar", ".wsf", ".cpl"
})

# ---------------------------------------------------------------------------
# High-abuse Top-Level Domains (TLDs) commonly seen in disposable phishing
# ---------------------------------------------------------------------------
HIGH_RISK_TLDS: frozenset[str] = frozenset({
    "xyz", "top", "click", "buzz", "club", "work", "icu", "tk",
    "ml", "ga", "cf", "gq", "loan", "men", "stream", "download",
    "racing", "win", "bid", "vip", "kim", "party"
})

# ---------------------------------------------------------------------------
# Dangerous executable or local URI schemes
# ---------------------------------------------------------------------------
DANGEROUS_SCHEMES: frozenset[str] = frozenset({
    "javascript", "data", "file", "vbscript", "about", "blob"
})

# ---------------------------------------------------------------------------
# Third-party mobile attribution / deep-link redirect infrastructure
# (Distinct from direct first-party ownership and generic spam URL shorteners.)
# ---------------------------------------------------------------------------
THIRD_PARTY_LINK_MANAGEMENT_DOMAINS: frozenset[str] = frozenset({
    "onelink.me",
    "app.link",
    "page.link",
})

# ---------------------------------------------------------------------------
# Regulated institutional suffixes that may not be split in bundled PSL snapshots
# (Excludes open commercial suffixes such as co.in, net.in, org.in, com.au.)
# ---------------------------------------------------------------------------
INSTITUTIONAL_REGISTRABLE_SUFFIXES: frozenset[str] = frozenset({
    "bank.in", "fin.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in",
    "mil.in",
    "bank.uk", "gov.uk", "ac.uk", "nhs.uk", "police.uk", "mod.uk",
    "gov.au", "edu.au", "gov.sg", "edu.sg",
})

# ---------------------------------------------------------------------------
# Evidence-based first-party brand ownership & authorized corporate domains
# (Excludes multi-tenant cloud/CDN storage domains where third parties host content.
# Matching an ownership family does NOT verify cryptographic authenticity.)
# ---------------------------------------------------------------------------
BRAND_OWNED_DOMAINS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.co.uk", "paypalobjects.com"}),
    "microsoft": frozenset({"microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoftonline.com"}),
    "office365": frozenset({"office.com", "office365.com", "microsoft.com", "microsoftonline.com"}),
    "outlook": frozenset({"live.com", "outlook.com", "office.com", "microsoft.com"}),
    "google": frozenset({"google.com", "google.co.in", "google.co.uk", "youtube.com", "withgoogle.com"}),
    "gmail": frozenset({"google.com", "gmail.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "icloud": frozenset({"apple.com", "icloud.com"}),
    "amazon": frozenset({"amazon.com", "amazon.in", "amazon.co.uk"}),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "fb.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com", "whatsapp.net"}),
    "chase": frozenset({"chase.com", "jpmorganchase.com", "jpmorgan.com"}),
    "bankofamerica": frozenset({"bankofamerica.com", "bofa.com", "bac-assets.com"}),
    "wellsfargo": frozenset({"wellsfargo.com", "wf.com"}),
    "citibank": frozenset({"citi.com", "citibank.com", "citigroup.com"}),
    "dhl": frozenset({"dhl.com", "dhl.de"}),
    "fedex": frozenset({"fedex.com"}),
    "usps": frozenset({"usps.com"}),
    "adobe": frozenset({"adobe.com", "adobedc.net"}),
    "dropbox": frozenset({"dropbox.com", "dropboxstatic.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "sbi": frozenset({"onlinesbi.sbi", "sbi.co.in", "sbi.bank.in", "sbicard.com", "statebankofindia.com"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.bank.in", "hdfc.com", "hdfcsec.com"}),
    "icici": frozenset({"icicibank.com", "icicibank.co.in", "icici.bank.in", "icicidirect.com", "icicicareers.com", "iciciprulife.com"}),
}

# Legitimate passive/CDN/font/static third-party resource infrastructure
# (Exempts brand checks ONLY in genuinely passive_resource contexts; never clears payload/credential threats.)
LEGITIMATE_INFRASTRUCTURE_HOSTS: frozenset[str] = frozenset({
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "ajax.googleapis.com",
    "maps.googleapis.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "use.typekit.net",
    "cdn-apple.com",
    "mzstatic.com",
})

# Multi-tenant cloud/CDN/storage hosting platforms where arbitrary external customers host pages/links.
# Passive assets remain benign, but clickable navigation_link URLs remain subject to full brand/phishing scrutiny.
MULTI_TENANT_CLOUD_DOMAINS: frozenset[str] = frozenset({
    "cloudfront.net",
    "amazonaws.com",
    "googleapis.com",
    "googleusercontent.com",
    "azure.com",
    "windows.net",
    "fastly.net",
    "akamaihd.net",
    "akamaized.net",
    "dropboxusercontent.com",
})

LEGITIMATE_INFRASTRUCTURE_ORG_DOMAINS: frozenset[str] = frozenset({
    "gstatic.com",
    "ggpht.com",
    "ytimg.com",
    "typekit.net",
    "fbcdn.net",
    "cdninstagram.com",
    "cdn-apple.com",
    "mzstatic.com",
    "media-amazon.com",
    "ssl-images-amazon.com",
    "nflximg.net",
    "nflxext.com",
    "msecnd.net",
})

PASSIVE_RESOURCE_EXTENSIONS: frozenset[str] = frozenset({
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
})

_BRAND_IMPERSONATION_COMPOUND_SUFFIXES: tuple[str, ...] = (
    "login", "logon", "signin", "verify", "verification", "secure",
    "security", "account", "accounts", "update", "support", "bank",
    "banking", "portal", "pay", "payment", "auth", "mail", "online",
    "direct", "service", "services", "restore", "alert", "helpdesk",
)


# ===========================================================================
# SECTION B — HELPER FUNCTIONS (DEFANGING, IP PARSING, DOMAIN DECOMPOSITION)
# ===========================================================================

def defang_url(raw_url: str) -> str:
    """
    Convert a live URL into a defanged representation safe for terminal
    reports, logs, and user interfaces (e.g., hxxps://example[.]com).

    Parameters
    ----------
    raw_url : str
        The URL to defang.

    Returns
    -------
    str
        Defanged string. Original evidence is unchanged elsewhere.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return ""

    s = raw_url.strip()
    # Defang common schemes
    s = re.sub(r"^https://", "hxxps://", s, flags=re.IGNORECASE)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.IGNORECASE)
    s = re.sub(r"^ftp://", "fxp://", s, flags=re.IGNORECASE)

    try:
        parts = urllib.parse.urlsplit(s)
        if parts.netloc:
            # Defang authority (dots, @, colons in IP)
            defanged_netloc = parts.netloc.replace(".", "[.]").replace("@", "[@]")
            return urllib.parse.urlunsplit(
                (parts.scheme, defanged_netloc, parts.path, parts.query, parts.fragment)
            )
        # If no netloc (e.g. malformed or path-only), defang dots safely
        return s.replace(".", "[.]").replace("@", "[@]")
    except Exception:
        return s.replace(".", "[.]").replace("@", "[@]")


def _extract_ip_info(hostname: str | None) -> tuple[bool, dict[str, Any] | None]:
    """
    Determine if a hostname is an IPv4 or IPv6 address literal and classify its
    RFC scope using the shared offline routing_analyzer.classify_ip_address helper.
    """
    if not hostname:
        return False, None

    clean_host = hostname.strip().strip("[]").strip()

    # Standard IPv4 / IPv6 parsing via shared authoritative RFC classifier
    classified = classify_ip_address(clean_host)
    if classified is not None:
        return True, classified

    # Check for integer/dword representation (e.g., 2130706433 or 3325256728)
    if clean_host.isdigit():
        try:
            val = int(clean_host)
            if 0 <= val <= 0xFFFFFFFF:
                ip_str = str(ipaddress.IPv4Address(val))
                classified_int = classify_ip_address(ip_str)
                if classified_int is not None:
                    classified_int["obfuscated_integer"] = val
                    return True, classified_int
        except Exception:
            pass

    return False, None


def _check_punycode_and_homograph(
    hostname: str | None,
) -> tuple[bool, bool, str | None, str | None]:
    """
    Check if a hostname uses Punycode (IDN) or contains homograph characters.

    Returns
    -------
    tuple of (is_punycode, is_homograph, decoded_idna, details)
    """
    if not hostname:
        return False, False, None, None

    h = hostname.lower().strip()
    is_punycode = "xn--" in h
    decoded: str | None = None
    is_homograph = False
    details: str | None = None

    if is_punycode:
        try:
            decoded = h.encode("ascii").decode("idna")
            # Check if decoded contains non-Latin characters mixed with Latin
            scripts = set()
            for ch in decoded:
                if ch in ".-_":
                    continue
                try:
                    name = unicodedata.name(ch, "")
                    script = name.split()[0] if name else "UNKNOWN"
                    scripts.add(script)
                except Exception:
                    pass
            # If characters from Cyrillic, Greek, Hebrew, Arabic, etc., are present
            suspicious_scripts = {"CYRILLIC", "GREEK", "HEBREW", "ARABIC"}
            if any(s in scripts for s in suspicious_scripts):
                is_homograph = True
                details = f"Decoded IDNA domain '{decoded}' contains mixed {scripts} characters"
        except Exception as exc:
            details = f"Punycode decode error: {exc}"
    else:
        # Check raw non-ASCII unicode in hostname
        non_ascii = [ch for ch in h if ord(ch) > 127]
        if non_ascii:
            is_homograph = True
            details = f"Hostname contains non-ASCII characters: {''.join(set(non_ascii))}"

    return is_punycode, is_homograph, decoded, details


def _extract_domain_parts(
    hostname: str | None,
) -> tuple[str, str, str, str]:
    """
    Extract (subdomain, domain, suffix, org_domain) using PSL-aware rules
    and regulated institutional second-level suffixes (e.g., bank.in, gov.in).
    """
    if not hostname:
        return "", "", "", ""

    h = hostname.lower().strip().rstrip(".")
    ext = _TLD_EXTRACT(h)
    sub = ext.subdomain
    dom = ext.domain
    suf = ext.suffix

    # Handle institutional two-level registries not yet listed as public suffixes in snapshot
    if dom and suf and f"{dom}.{suf}" in INSTITUTIONAL_REGISTRABLE_SUFFIXES and sub:
        sub_labels = [lbl for lbl in sub.split(".") if lbl]
        if sub_labels:
            suf = f"{dom}.{suf}"
            dom = sub_labels[-1]
            sub = ".".join(sub_labels[:-1])
    elif dom in ("example", "test", "invalid") and not suf and sub:
        sub_labels = [lbl for lbl in sub.split(".") if lbl]
        if sub_labels:
            suf = dom
            dom = sub_labels[-1]
            sub = ".".join(sub_labels[:-1])

    org_domain = f"{dom}.{suf}" if (dom and suf) else h
    return sub, dom, suf, org_domain


def _normalize_leetspeak(s: str) -> str:
    """
    Normalize common leetspeak substitutions (e.g. paypa1 -> paypal, micr0s0ft -> microsoft).
    """
    table = str.maketrans({"1": "l", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
    return s.translate(table)


def _match_brand_token(label: str, brand: str) -> tuple[bool, bool]:
    """
    Match a targeted brand against DNS/hyphen label tokens rather than raw substrings.
    Returns (matched, is_leetspeak_spoof).
    Prevents false positives like 'chase' in 'purchase' or 'google' in 'googleapis'.
    """
    if not label or not brand:
        return False, False
    tokens = [t for t in re.split(r"[.\-_]+", label.lower()) if t]
    suffix_alt = "|".join(_BRAND_IMPERSONATION_COMPOUND_SUFFIXES)
    prefix_re = re.compile(rf"^(?:my|the|go|e|i)?{re.escape(brand)}(?:{suffix_alt}|$)$")
    suffix_re = re.compile(rf"^(?:{suffix_alt}){re.escape(brand)}$")

    for tok in tokens:
        if tok == brand:
            return True, False
        leet = _normalize_leetspeak(tok)
        if leet == brand and leet != tok:
            return True, True
        if len(brand) >= 4:
            if prefix_re.match(tok) or suffix_re.match(tok):
                return True, False
            if leet != tok and (prefix_re.match(leet) or suffix_re.match(leet)):
                return True, True
    return False, False


def _domain_matches_brand_family(org_domain: str, domain_name: str, brand: str) -> bool:
    """Return True only when org_domain belongs to the brand's documented ownership family."""
    if not org_domain:
        return False
    owned = BRAND_OWNED_DOMAINS.get(brand)
    if owned and org_domain in owned:
        return True
    canonical = TARGETED_BRANDS.get(brand)
    if canonical and org_domain == canonical:
        return True
    return False


_HOSTNAME_SUSPICIOUS_TOKENS: frozenset[str] = frozenset({
    "login", "logon", "signin", "sign-in", "log-in", "verify", "verification",
    "authenticate", "auth", "password", "passwd", "passcode", "otp", "credential",
    "credentials", "cvv", "kyc", "reactivate", "unlock", "restore",
})


def _has_suspicious_hostname_cues(
    hostname: str | None,
    subdomain: str,
    domain_name: str,
    tld_suffix: str,
    org_domain: str,
) -> bool:
    """
    Detect whether a hostname itself contains unowned brand tokens or credential/auth cues.
    Used so a static asset path (e.g., .css/.png) never neutralizes a suspicious hostname.
    """
    if not hostname:
        return False
    h_low = hostname.lower().rstrip(".")
    tokens = [t for t in re.split(r"[^a-z0-9]+", h_low) if t]
    if any(t in _HOSTNAME_SUSPICIOUS_TOKENS for t in tokens):
        return True
    if any(kw in h_low for kw in ("sign-in", "log-in")):
        return True

    if h_low in LEGITIMATE_INFRASTRUCTURE_HOSTS:
        return False

    for brand in TARGETED_BRANDS:
        if _domain_matches_brand_family(org_domain, domain_name, brand):
            continue
        if tld_suffix in INSTITUTIONAL_REGISTRABLE_SUFFIXES and domain_name == brand:
            continue
        if subdomain:
            matched_sub, _ = _match_brand_token(subdomain, brand)
            if matched_sub:
                return True
        if domain_name:
            matched_dom, _ = _match_brand_token(domain_name, brand)
            if matched_dom:
                return True
    return False


def _sender_family_brands(sender_org_domain: str) -> set[str]:
    """Return targeted brands whose documented corporate ownership includes sender_org_domain."""
    if not sender_org_domain:
        return set()
    s_org = sender_org_domain.lower().strip()
    matched: set[str] = set()
    for b, owned in BRAND_OWNED_DOMAINS.items():
        if s_org in owned:
            matched.add(b)
    for b, canonical in TARGETED_BRANDS.items():
        if s_org == canonical:
            matched.add(b)
    return matched


_BENIGN_FIRST_PARTY_PORTAL_KEYWORDS: frozenset[str] = frozenset({
    "login", "signin", "sign-in", "log-in", "account", "banking",
    "payment", "billing", "invoice",
})

_DANGEROUS_DECODED_PAYLOAD_RE = re.compile(
    r"(?:"
    r"\x00|%00|\.\./|\.\.\\|/\.\.|\\\.\.|"
    r"<\s*script|</\s*script|javascript:|vbscript:|data:|"
    r"on(?:error|load|click|mouseover)\s*=|<\s*svg|<\s*iframe|alert\s*\(|"
    r"https?://|ftp://|//"
    r")",
    re.IGNORECASE,
)
_CLEAN_RELATIVE_ROUTE_RE = re.compile(r"^[a-z0-9_./~:@=&+?,\-\s]+$", re.IGNORECASE)
_WEB_ASSET_EXTENSIONS: frozenset[str] = frozenset({
    "html", "htm", "xhtml", "php", "asp", "aspx", "jsp", "do", "action", "json", "xml",
})


def _inspect_double_percent_encoding(
    original_url: str,
    raw_path: str,
    raw_query: str,
    raw_fragment: str,
    domain_relationship: str,
    org_domain: str,
    has_credentials: bool,
    is_homograph: bool,
    raw_scheme: str,
) -> tuple[bool, str | None]:
    """
    Context-aware check for nested percent-encoding (`%25`).

    Preserves detection for `%25` in path/authority/fragment, traversal, null bytes,
    script/XSS payloads, external/cross-origin redirects, suspicious credential-lure
    routes, or triple+ obfuscation while avoiding false positives on benign nested
    relative application route parameters inside first-party/trusted HTTPS queries.
    """
    if "%25" not in (original_url or "").lower():
        return False, None

    path_low = (raw_path or "").lower()
    frag_low = (raw_fragment or "").lower()
    query_str = raw_query or ""
    if "%25" in path_low or "%25" in frag_low or "%25" not in query_str.lower():
        return True, "%25"

    trusted_context = (
        domain_relationship in (
            "known_brand_domain",
            "institutional_registry_domain",
            "legitimate_third_party_infrastructure",
        )
        and raw_scheme == "https"
        and not has_credentials
        and not is_homograph
    )

    for seg in query_str.split("&"):
        if "%25" not in seg.lower():
            continue
        raw_key, _, raw_val = seg.partition("=")
        for part_label, raw_part in (("key", raw_key), ("value", raw_val)):
            if "%25" not in raw_part.lower():
                continue
            decoded = raw_part
            for _ in range(2):
                next_dec = urllib.parse.unquote(decoded)
                if next_dec == decoded:
                    break
                decoded = next_dec

            dec_low = decoded.lower()
            if re.search(r"%[0-9a-f]{2}", dec_low):
                return True, f"%25 (triple+ encoding in query {part_label} '{raw_key}')"
            if _DANGEROUS_DECODED_PAYLOAD_RE.search(decoded):
                return True, f"%25 (malicious/redirect payload in query {part_label} '{raw_key}')"
            if any(dec_low.endswith(ext) or f"{ext}?" in dec_low for ext in SUSPICIOUS_PAYLOAD_EXTENSIONS):
                return True, f"%25 (payload extension in query {part_label} '{raw_key}')"

            dec_tokens = {t for t in re.split(r"[^a-z0-9]+", dec_low) if t}
            if dec_tokens & (_HOSTNAME_SUSPICIOUS_TOKENS | PHISHING_KEYWORDS):
                return True, f"%25 (suspicious credential keyword in query '{raw_key}')"
            if any(kw in dec_low for kw in ("sign-in", "log-in", "re-activate")):
                return True, f"%25 (credential-lure token in query '{raw_key}')"

            host_like = re.match(r"^(?:[a-z0-9-]+\.)+([a-z]{2,})(?:[/:?#]|$)", dec_low.lstrip("/"))
            if host_like and host_like.group(1) not in _WEB_ASSET_EXTENSIONS:
                target_host = dec_low.lstrip("/").split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
                target_org = _extract_domain_parts(target_host)[3]
                if target_org and target_org != org_domain:
                    return True, f"%25 (cross-origin target '{target_host}' in query '{raw_key}')"

            if not trusted_context or not _CLEAN_RELATIVE_ROUTE_RE.match(decoded):
                return True, "%25"

    return False, None


def _extract_verified_sender_context(
    sender_domain: str | None,
    analysis_context: dict[str, Any] | None,
) -> tuple[bool, str | None, list[str]]:
    """
    Determine whether visible From `sender_domain` is cryptographically authenticated.
    Returns (is_authenticated, verified_org_domain, evidence_tags).

    SECURITY INVARIANTS:
    - Never infers authentication from visible From domain, display name, HTTPS,
      redirect domain ownership, or URL query parameters.
    - Requires explicit `auth_result` (or `auth_evidence`) establishing either:
      1. DMARC `pass` with aligned domain verification, OR
      2. DKIM `pass` with an aligned verified signing domain (`d=`).
    """
    if not analysis_context or not isinstance(analysis_context, dict):
        return False, None, []

    from_host = (sender_domain or "").strip().lower().rstrip(".")
    _, _, _, from_org = _extract_domain_parts(from_host) if from_host else ("", "", "", "")
    if not from_org:
        return False, None, []

    auth_data = analysis_context.get("auth_result")
    if not isinstance(auth_data, dict):
        auth_data = analysis_context.get("auth_evidence") if isinstance(analysis_context.get("auth_evidence"), dict) else None
    if not isinstance(auth_data, dict):
        return False, None, []

    dmarc_info = auth_data.get("dmarc") if isinstance(auth_data.get("dmarc"), dict) else {}
    dmarc_res = str(dmarc_info.get("result") or dmarc_info.get("status") or "").strip().lower()
    if dmarc_res == "fail":
        return False, None, []

    evidence_tags: list[str] = []

    # Path A: DMARC PASS with verified domain alignment
    if dmarc_res == "pass":
        domain_checked = str(dmarc_info.get("domain_checked") or "").strip().lower().rstrip(".")
        domain_checked_org = _extract_domain_parts(domain_checked)[3] if domain_checked else ""
        if domain_checked_org and domain_checked_org != from_org:
            return False, None, []

        dmarc_align = dmarc_info.get("alignment")
        if isinstance(dmarc_align, dict):
            dkim_aln = dmarc_align.get("dkim") if isinstance(dmarc_align.get("dkim"), dict) else {}
            spf_aln = dmarc_align.get("spf") if isinstance(dmarc_align.get("spf"), dict) else {}
            dkim_aln_ok = str(dkim_aln.get("result") or "").strip().lower() == "pass"
            dkim_d_dom = str(dkim_aln.get("dkim_d_domain") or "").strip().lower().rstrip(".")
            if dkim_aln_ok and dkim_d_dom:
                dkim_d_org = _extract_domain_parts(dkim_d_dom)[3]
                if dkim_d_org != from_org:
                    dkim_aln_ok = False
            spf_aln_ok = str(spf_aln.get("result") or "").strip().lower() == "pass"
            if dkim_aln_ok or spf_aln_ok:
                evidence_tags.append("dmarc_aligned_pass")

    # Path B: DKIM PASS where verified signing domain (d=) aligns organizationally with From
    dkim_info = auth_data.get("dkim") if isinstance(auth_data.get("dkim"), dict) else {}
    dkim_res = str(dkim_info.get("overall_result") or dkim_info.get("status") or "").strip().lower()
    if dkim_res == "pass":
        sigs = dkim_info.get("signatures")
        if isinstance(sigs, list) and sigs:
            has_explicit_sig_results = any(isinstance(s, dict) and s.get("result") is not None for s in sigs)
            for sig in sigs:
                if not isinstance(sig, dict):
                    continue
                sig_res_raw = sig.get("result")
                if has_explicit_sig_results:
                    if str(sig_res_raw or "").strip().lower() != "pass":
                        continue
                elif sig_res_raw is not None and str(sig_res_raw).strip().lower() != "pass":
                    continue
                sig_d = str(sig.get("domain") or sig.get("d") or "").strip().lower().rstrip(".")
                if not sig_d:
                    continue
                sig_org = _extract_domain_parts(sig_d)[3]
                if sig_org == from_org or sig_d == from_host:
                    evidence_tags.append("dkim_aligned_pass")
                    break

    if evidence_tags:
        return True, from_org, evidence_tags
    return False, None, []


def _classify_domain_relationship(
    hostname: str | None,
    subdomain: str,
    domain_name: str,
    tld_suffix: str,
    org_domain: str,
    sender_org_domain: str = "",
    resource_context: str = "navigation_link",
    has_suspicious_host: bool = False,
) -> tuple[str, str | None, str]:
    """
    Classify the URL domain relationship and optional sender-domain alignment.
    Alignment with sender is descriptive only and NEVER treated as cryptographic authentication.
    Distinguishes dedicated static resource CDNs from multi-tenant cloud navigation targets
    and third-party app-attribution/redirect domains.
    Returns (relationship, brand_domain_matched, sender_alignment).
    """
    if not hostname or not org_domain:
        return "unknown_relationship", None, "not_applicable"

    sender_alignment = "not_provided"
    if sender_org_domain:
        sender_alignment = "aligned_with_sender" if org_domain == sender_org_domain else "different_from_sender"

    h_low = hostname.lower().rstrip(".")
    if org_domain in THIRD_PARTY_LINK_MANAGEMENT_DOMAINS:
        return "third_party_redirect_domain", org_domain, sender_alignment

    if h_low in LEGITIMATE_INFRASTRUCTURE_HOSTS:
        if resource_context == "passive_resource" and not has_suspicious_host:
            return "legitimate_third_party_infrastructure", org_domain, sender_alignment
        return "third_party_infrastructure_navigation", org_domain, sender_alignment

    if org_domain in MULTI_TENANT_CLOUD_DOMAINS:
        if resource_context == "passive_resource" and not has_suspicious_host:
            return "legitimate_third_party_infrastructure", org_domain, sender_alignment
        return "multi_tenant_cloud_hosting", org_domain, sender_alignment

    if org_domain in LEGITIMATE_INFRASTRUCTURE_ORG_DOMAINS and resource_context == "passive_resource" and not has_suspicious_host:
        return "legitimate_third_party_infrastructure", org_domain, sender_alignment

    for brand, owned in BRAND_OWNED_DOMAINS.items():
        if org_domain in owned:
            return "known_brand_domain", org_domain, sender_alignment

    if tld_suffix in INSTITUTIONAL_REGISTRABLE_SUFFIXES:
        return "institutional_registry_domain", org_domain, sender_alignment

    return "neutral_external_domain", None, sender_alignment


def _classify_resource_context(
    hostname: str | None,
    org_domain: str,
    raw_path: str,
    raw_query: str,
    source_metadata: dict[str, Any] | None = None,
    has_credentials: bool = False,
    has_suspicious_host: bool = False,
) -> str:
    """
    Distinguish passive third-party assets (fonts, CSS, images) from clickable navigation links
    and direct payload downloads. Never classifies URLs with embedded credentials or suspicious
    hostname cues as passive resources solely due to a static file extension.
    """
    path_low = (raw_path or "").lower()
    query_low = (raw_query or "").lower()
    h_low = (hostname or "").lower().rstrip(".")

    for ext in SUSPICIOUS_PAYLOAD_EXTENSIONS:
        if path_low.endswith(ext) or f"{ext}?" in f"{path_low}?{query_low}":
            return "payload_download"

    if has_credentials or has_suspicious_host:
        return "navigation_link"

    if any(path_low.endswith(ext) for ext in PASSIVE_RESOURCE_EXTENSIONS) and not any(
        kw in f"{path_low}?{query_low}" for kw in ("login", "signin", "verify", "auth", "password", "otp")
    ):
        return "passive_resource"

    if h_low in LEGITIMATE_INFRASTRUCTURE_HOSTS:
        # Font CSS/asset fetches unless pointing at suspicious login/verify/download routes
        if not any(kw in path_low for kw in ("login", "signin", "verify", "auth", "password")):
            return "passive_resource"

    if source_metadata and isinstance(source_metadata, dict):
        found_in = source_metadata.get("found_in")
        tag_ctx = str(source_metadata.get("resource_context") or source_metadata.get("tag") or "").lower()
        if tag_ctx in ("img", "style", "font", "css", "link_stylesheet", "passive_resource"):
            return "passive_resource"
        if tag_ctx in ("pixel", "tracking", "analytics"):
            return "tracking_or_analytics"
        if isinstance(found_in, str) and found_in.lower() in ("css", "img", "font", "stylesheet"):
            return "passive_resource"

    if any(tok in path_low for tok in ("/pixel", "/beacon", "/open.", "/track/", "/assets/", "/static/")) and not any(
        kw in path_low for kw in ("login", "verify", "signin", "account", "password")
    ):
        return "tracking_or_analytics" if ("pixel" in path_low or "beacon" in path_low or "track" in path_low) else "passive_resource"

    return "navigation_link"



# ===========================================================================
# SECTION C — SINGLE URL FEATURE EXTRACTION AND HEURISTIC SCORING
# ===========================================================================

def _sanitize_normalized_url(scheme: str, netloc: str, path: str, query: str, fragment: str) -> str:
    """
    Build normalized URL with password/credentials redacted for safe logging.
    """
    if "@" in netloc:
        userinfo, _, hostpart = netloc.rpartition("@")
        if ":" in userinfo:
            user, _, _ = userinfo.partition(":")
            netloc = f"{user}:***@{hostpart}"
        else:
            netloc = f"{userinfo}@{hostpart}"
    return urllib.parse.urlunsplit((scheme, netloc, path, query, fragment))


def _analyze_single_url(
    raw_url: Any,
    source_metadata: dict[str, Any] | None = None,
    analysis_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Perform deep static feature extraction and heuristic threat analysis
    on a single URL. Makes ZERO network requests.
    """
    # 1. Base validation of input type
    if not isinstance(raw_url, str):
        return {
            "original_url": str(raw_url) if raw_url is not None else "",
            "normalized_url": None,
            "defanged_url": "",
            "scheme": None,
            "hostname": None,
            "port": None,
            "path": None,
            "query": None,
            "fragment": None,
            "is_ip_literal": False,
            "ip_literal": None,
            "is_shortener": False,
            "is_punycode": False,
            "has_credentials": False,
            "indicators": [],
            "warnings": [f"Invalid input type: expected str, got {type(raw_url).__name__}"],
            "heuristic_risk_score": 0,
            "risk_level": "none",
            "analysis_status": "error",
            "threat_intel": {
                "reputation_checked": False,
                "verdict": "not_checked",
                "reason": "External reputation lookup is not performed in local heuristic mode.",
            },
        }

    original_url = raw_url.strip()
    if not original_url:
        return {
            "original_url": "",
            "normalized_url": None,
            "defanged_url": "",
            "scheme": None,
            "hostname": None,
            "port": None,
            "path": None,
            "query": None,
            "fragment": None,
            "is_ip_literal": False,
            "ip_literal": None,
            "is_shortener": False,
            "is_punycode": False,
            "has_credentials": False,
            "indicators": [],
            "warnings": ["Empty URL string provided"],
            "heuristic_risk_score": 0,
            "risk_level": "none",
            "analysis_status": "malformed",
            "threat_intel": {
                "reputation_checked": False,
                "verdict": "not_checked",
                "reason": "External reputation lookup is not performed in local heuristic mode.",
            },
        }

    defanged = defang_url(original_url)
    indicators: list[dict[str, Any]] = []
    warnings: list[str] = []
    analysis_status = "analyzed"

    # 2. Syntax parsing via urllib.parse.urlsplit
    try:
        parsed = urllib.parse.urlsplit(original_url)
    except Exception as exc:
        indicators.append({
            "id": "MALFORMED_URL_SYNTAX",
            "title": "Malformed URL Syntax",
            "description": f"URL failed standard RFC 3986 parsing: {exc}",
            "severity": "medium",
            "score_contribution": 25,
            "evidence": original_url[:100],
        })
        return {
            "original_url": original_url,
            "normalized_url": None,
            "defanged_url": defanged,
            "scheme": None,
            "hostname": None,
            "port": None,
            "path": None,
            "query": None,
            "fragment": None,
            "is_ip_literal": False,
            "ip_literal": None,
            "is_shortener": False,
            "is_punycode": False,
            "has_credentials": False,
            "indicators": indicators,
            "warnings": [f"Parsing error: {exc}"],
            "heuristic_risk_score": 25,
            "risk_level": "low",
            "analysis_status": "malformed",
            "threat_intel": {
                "reputation_checked": False,
                "verdict": "not_checked",
                "reason": "External reputation lookup is not performed in local heuristic mode.",
            },
        }

    raw_scheme = parsed.scheme.lower() if parsed.scheme else ""
    raw_netloc = parsed.netloc
    raw_path = parsed.path or ""
    raw_query = parsed.query or ""
    raw_fragment = parsed.fragment or ""

    # Port extraction (safe against malformed port numbers)
    port: int | None = None
    try:
        port = parsed.port
    except ValueError:
        warnings.append(f"Invalid non-numeric port in URL netloc: {raw_netloc!r}")
        indicators.append({
            "id": "INVALID_PORT_SPECIFICATION",
            "title": "Invalid Port Specification",
            "description": "URL contains an invalid or non-numeric port value in authority.",
            "severity": "low",
            "score_contribution": 10,
            "evidence": raw_netloc,
        })

    # Hostname extraction
    hostname: str | None = None
    try:
        hostname = parsed.hostname.lower() if parsed.hostname else None
    except Exception:
        hostname = None

    # Check for missing scheme / missing host
    if not raw_scheme:
        warnings.append("URL is missing a scheme (e.g., http:// or https://)")
        analysis_status = "malformed"
        indicators.append({
            "id": "MISSING_URL_SCHEME",
            "title": "Missing URL Scheme",
            "description": "URL does not specify an explicit protocol scheme.",
            "severity": "low",
            "score_contribution": 5,
            "evidence": original_url[:50],
        })

    # Dangerous URI schemes (javascript:, data:, file:, etc.)
    if raw_scheme in DANGEROUS_SCHEMES:
        analysis_status = "unsupported_scheme"
        indicators.append({
            "id": "DANGEROUS_URI_SCHEME",
            "title": "Dangerous Executable URI Scheme",
            "description": f"URL uses dangerous or executable scheme '{raw_scheme}:' capable of payload execution.",
            "severity": "critical",
            "score_contribution": 50,
            "evidence": f"{raw_scheme}:...",
        })

    # Check embedded credentials early (username/password in URL authority)
    has_credentials = bool(parsed.username or parsed.password or ("@" in raw_netloc))

    # Precompute domain structure & resource context for context-aware checks
    subdomain, domain_name, tld_suffix, org_domain = _extract_domain_parts(hostname)
    raw_sender_domain = (
        str(analysis_context["sender_domain"]).strip()
        if isinstance(analysis_context, dict) and analysis_context.get("sender_domain")
        else ""
    )
    sender_org = ""
    if raw_sender_domain:
        _, _, _, sender_org = _extract_domain_parts(raw_sender_domain)
    sender_authenticated, verified_sender_org, auth_alignment_evidence = _extract_verified_sender_context(
        raw_sender_domain, analysis_context
    )
    has_suspicious_host = _has_suspicious_hostname_cues(
        hostname=hostname,
        subdomain=subdomain,
        domain_name=domain_name,
        tld_suffix=tld_suffix,
        org_domain=org_domain,
    )
    resource_context = _classify_resource_context(
        hostname=hostname,
        org_domain=org_domain,
        raw_path=raw_path,
        raw_query=raw_query,
        source_metadata=source_metadata,
        has_credentials=has_credentials,
        has_suspicious_host=has_suspicious_host,
    )
    domain_relationship, matched_brand_dom, sender_alignment = _classify_domain_relationship(
        hostname=hostname,
        subdomain=subdomain,
        domain_name=domain_name,
        tld_suffix=tld_suffix,
        org_domain=org_domain,
        sender_org_domain=sender_org,
        resource_context=resource_context,
        has_suspicious_host=has_suspicious_host,
    )

    # Insecure plain HTTP scheme
    if raw_scheme == "http":
        http_pts = 2 if resource_context == "passive_resource" else 5
        http_note = (
            "Passive asset URL uses unencrypted HTTP instead of HTTPS. (HTTP alone is not proof of malice)."
            if resource_context == "passive_resource"
            else "URL uses unencrypted HTTP instead of HTTPS. (HTTP alone is not proof of malice)."
        )
        indicators.append({
            "id": "INSECURE_HTTP_SCHEME",
            "title": "Insecure Plaintext HTTP Scheme",
            "description": http_note,
            "severity": "low",
            "score_contribution": http_pts,
            "evidence": "http://",
        })

    if has_credentials:
        indicators.append({
            "id": "EMBEDDED_CREDENTIALS",
            "title": "Embedded Authority Credentials",
            "description": "URL contains embedded username or credentials before '@' in authority, a common phishing spoofing trick.",
            "severity": "high",
            "score_contribution": 30,
            "evidence": raw_netloc.split("@")[0] if "@" in raw_netloc else "userinfo",
        })

    # Normalized URL (with credentials masked)
    normalized_url = _sanitize_normalized_url(raw_scheme, raw_netloc, raw_path, raw_query, raw_fragment)

    # 3. IP address literal detection & shared RFC scope classification
    is_ip_literal, ip_info = _extract_ip_info(hostname)
    if is_ip_literal and ip_info:
        ip_addr = str(ip_info.get("ip", ""))
        ip_scope = str(ip_info.get("ip_type_label") or "").lower()
        if ip_scope == "public" and ip_info.get("is_global"):
            indicators.append({
                "id": "IP_HOST_GLOBAL",
                "title": "Global IP Address Hostname",
                "description": (
                    f"Hostname is a globally routable public IP literal ({ip_addr}; classification: public) "
                    "rather than a registered domain name."
                ),
                "severity": "high",
                "score_contribution": 35,
                "evidence": f"{ip_addr} (public)",
            })
        elif ip_scope == "documentation":
            indicators.append({
                "id": "IP_HOST_DOCUMENTATION",
                "title": "RFC Documentation / TEST-NET IP Address Hostname",
                "description": (
                    f"Hostname points to a non-routable RFC documentation IP address ({ip_addr}; classification: documentation), "
                    "not an ordinary private network or globally routable public host (ineligible for public GeoIP)."
                ),
                "severity": "medium",
                "score_contribution": 25,
                "evidence": f"{ip_addr} (documentation)",
            })
        elif ip_scope in ("private", "loopback", "link_local"):
            scope_title = {"private": "Private", "loopback": "Loopback", "link_local": "Link-Local"}[ip_scope]
            indicators.append({
                "id": "IP_HOST_LOCAL_PRIVATE",
                "title": f"{scope_title} IP Address Hostname",
                "description": (
                    f"Hostname points to a non-routable {ip_scope.replace('_', '-')} IP address "
                    f"({ip_addr}; classification: {ip_scope}, ineligible for public GeoIP)."
                ),
                "severity": "medium",
                "score_contribution": 25,
                "evidence": f"{ip_addr} ({ip_scope})",
            })
        elif ip_scope in ("reserved", "multicast", "unspecified", "non_global"):
            scope_title = ip_scope.replace("_", " ").title()
            indicators.append({
                "id": f"IP_HOST_{ip_scope.upper()}",
                "title": f"Non-Routable {scope_title} IP Address Hostname",
                "description": (
                    f"Hostname points to a non-routable special-purpose IP address "
                    f"({ip_addr}; classification: {ip_scope}, ineligible for public GeoIP)."
                ),
                "severity": "medium",
                "score_contribution": 25,
                "evidence": f"{ip_addr} ({ip_scope})",
            })
        if "obfuscated_integer" in ip_info:
            indicators.append({
                "id": "OBFUSCATED_INTEGER_IP",
                "title": "Obfuscated Integer/Dword IP Address",
                "description": "IP address is encoded as a decimal integer to evade simple IP string filters.",
                "severity": "high",
                "score_contribution": 30,
                "evidence": str(ip_info["obfuscated_integer"]),
            })

    # 4. Punycode & IDN Homograph detection
    is_punycode, is_homograph, decoded_idna, idn_details = _check_punycode_and_homograph(hostname)
    if is_punycode:
        indicators.append({
            "id": "PUNYCODE_IDN_DOMAIN",
            "title": "Punycode (IDN) Encoded Domain",
            "description": "Domain uses Punycode internationalized encoding (xn--).",
            "severity": "medium",
            "score_contribution": 25,
            "evidence": f"Punycode: {hostname} -> Decoded: {decoded_idna}",
        })
    if is_homograph:
        indicators.append({
            "id": "HOMOGRAPH_ATTACK_SUSPECTED",
            "title": "Suspected Homograph or Mixed-Script Characters",
            "description": idn_details or "Domain contains mixed non-Latin or confusable character scripts.",
            "severity": "high",
            "score_contribution": 35,
            "evidence": idn_details or str(hostname),
        })

    # 5. Domain decomposition & Subdomain hierarchy analysis
    if hostname:
        # Check known URL shorteners
        is_shortener = (org_domain in SHORTENER_DOMAINS) or (hostname in SHORTENER_DOMAINS)
        if is_shortener:
            indicators.append({
                "id": "URL_SHORTENER_DETECTED",
                "title": "Known URL Shortener Service",
                "description": f"URL uses shortening service '{org_domain}', masking destination and preventing pre-click inspection.",
                "severity": "medium",
                "score_contribution": 20,
                "evidence": org_domain,
            })
    else:
        is_shortener = False

    # Check if corroborating phishing keywords / credentials / dangerous patterns exist
    combined_text_for_brand = f"{hostname or ''} {raw_path} {raw_query}".lower()
    brand_corr_tokens = [t for t in re.split(r"[^a-z0-9]+", combined_text_for_brand) if t]
    has_brand_corroboration = bool(
        has_credentials
        or is_homograph
        or any(kw in combined_text_for_brand for kw in PHISHING_KEYWORDS)
        or any(t in _HOSTNAME_SUSPICIOUS_TOKENS for t in brand_corr_tokens)
    )

    # Track third-party attribution/redirect services (e.g., onelink.me) distinctly from spoofing.
    # SECURITY: NEVER accept From header alignment alone to suppress brand checks;
    # require cryptographic DKIM (aligned d=) or DMARC aligned PASS (`sender_authenticated`).
    sender_brands = _sender_family_brands(verified_sender_org or "") if sender_authenticated else set()
    if domain_relationship == "third_party_redirect_domain":
        redirect_has_credential_lure = (
            any(t in _HOSTNAME_SUSPICIOUS_TOKENS for t in brand_corr_tokens)
            or any(kw in combined_text_for_brand for kw in ("sign-in", "log-in", "re-activate", "suspended", "wallet", "unlock"))
        )
        sub_matches_sender_brand = bool(
            sender_authenticated
            and subdomain
            and sender_brands
            and any(_match_brand_token(subdomain, b)[0] and not _match_brand_token(subdomain, b)[1] for b in sender_brands)
        )
        sender_dom_label = (verified_sender_org or "").split(".", 1)[0] if sender_authenticated else ""
        sub_prefixes_sender_brand = bool(
            sender_authenticated
            and subdomain
            and len(sender_dom_label) >= 4
            and subdomain.lower().startswith(sender_dom_label)
        )
        sub_clean_for_sender = bool(
            sender_authenticated
            and subdomain
            and not has_credentials
            and not is_homograph
            and not redirect_has_credential_lure
            and raw_scheme == "https"
            and resource_context != "payload_download"
            and (sub_matches_sender_brand or sub_prefixes_sender_brand)
        )
        indicators.append({
            "id": "THIRD_PARTY_REDIRECT_DOMAIN",
            "title": (
                f"Third-Party App/Link Redirector ({org_domain})"
                if sub_clean_for_sender
                else f"Third-Party Redirect Service ({org_domain})"
            ),
            "description": (
                (
                    f"URL routes via third-party mobile deep-link/redirect service '{org_domain}' "
                    f"aligned with cryptographically authenticated sender '{verified_sender_org}' "
                    f"({', '.join(auth_alignment_evidence)}), without credential-harvesting cues."
                )
                if sub_clean_for_sender
                else (
                    f"URL routes via third-party redirect/attribution platform '{org_domain}' "
                    "without verified sender authentication or masks final destination offline."
                )
            ),
            "severity": "low",
            "score_contribution": 5,
            "evidence": f"{hostname} ({org_domain})",
        })
        skip_brand_checks_for_redirect = sub_clean_for_sender
    else:
        skip_brand_checks_for_redirect = False

    # Exempt brand spoofing checks ONLY for verified first-party brand domains,
    # clean sender-aligned mobile attribution links, or passive static-library CDN fetches.
    h_low_check = (hostname or "").lower().rstrip(".")
    skip_brand_checks = (
        domain_relationship == "known_brand_domain"
        or skip_brand_checks_for_redirect
        or (
            not has_suspicious_host
            and not has_credentials
            and domain_relationship == "legitimate_third_party_infrastructure"
            and resource_context == "passive_resource"
            and (h_low_check in LEGITIMATE_INFRASTRUCTURE_HOSTS or org_domain in LEGITIMATE_INFRASTRUCTURE_ORG_DOMAINS)
        )
    )

    # Subdomain depth & context-aware brand spoofing analysis
    if subdomain:
        sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
        sub_depth = len(sub_labels)
        if sub_depth >= 4:
            indicators.append({
                "id": "EXCESSIVE_SUBDOMAIN_DEPTH",
                "title": "Excessive Subdomain Depth",
                "description": f"Hostname contains {sub_depth} subdomain levels, common in automated phishing kit infrastructure.",
                "severity": "medium",
                "score_contribution": 15,
                "evidence": f"{subdomain} ({sub_depth} levels)",
            })

        if not skip_brand_checks:
            for brand, legitimate_org in TARGETED_BRANDS.items():
                if _domain_matches_brand_family(org_domain, domain_name, brand):
                    continue
                # If domain itself already legitimately carries the brand entity under an institutional suffix
                # (e.g. icici.bank.in), do not treat the registered entity label as subdomain spoofing.
                if tld_suffix in INSTITUTIONAL_REGISTRABLE_SUFFIXES and domain_name == brand:
                    continue
                matched, is_leet = _match_brand_token(subdomain, brand)
                if matched:
                    is_corroborated_spoof = bool(is_leet or has_brand_corroboration or raw_scheme == "http")
                    sev = "high" if is_corroborated_spoof else "medium"
                    pts = 35 if is_corroborated_spoof else 22
                    domain_relationship = "suspicious_brand_impersonation"
                    indicators.append({
                        "id": "BRAND_SPOOFING_IN_SUBDOMAIN",
                        "title": f"Targeted Brand Name in Subdomain ({brand.title()})",
                        "description": (
                            f"Subdomain contains brand token '{brand}' while organizational domain is '{org_domain}' "
                            f"(outside known brand domains such as '{legitimate_org}')."
                        ),
                        "severity": sev,
                        "score_contribution": pts,
                        "evidence": f"Subdomain: {subdomain} | Org domain: {org_domain}",
                    })
                    break

        # Check for fake TLD strings in subdomain (e.g. paypal.com.attacker.com)
        pseudo_tld_match = re.search(r"\b(com|net|org|gov|edu|co)\b", subdomain.lower())
        if pseudo_tld_match and not any(i["id"] == "BRAND_SPOOFING_IN_SUBDOMAIN" for i in indicators):
            indicators.append({
                "id": "PSEUDO_TLD_IN_SUBDOMAIN",
                "title": "Deceptive TLD Sequence in Subdomain",
                "description": f"Subdomain contains pseudo-TLD component '{pseudo_tld_match.group(0)}' mimicking a top-level domain.",
                "severity": "medium",
                "score_contribution": 20,
                "evidence": subdomain,
            })

    # Brand name mismatch in registered domain (e.g. login-paypal-security.com or paypal.co.in)
    if domain_name and not skip_brand_checks:
        for brand, legitimate_org in TARGETED_BRANDS.items():
            if _domain_matches_brand_family(org_domain, domain_name, brand):
                continue
            if tld_suffix in INSTITUTIONAL_REGISTRABLE_SUFFIXES and domain_name == brand:
                continue
            matched, is_leet = _match_brand_token(domain_name, brand)
            if matched:
                if not any(i["id"] == "BRAND_SPOOFING_IN_SUBDOMAIN" and brand in i["evidence"].lower() for i in indicators):
                    is_corroborated_spoof = bool(is_leet or has_brand_corroboration)
                    sev = "high" if is_corroborated_spoof else "medium"
                    pts = 30 if is_corroborated_spoof else 20
                    domain_relationship = "suspicious_brand_impersonation"
                    indicators.append({
                        "id": "BRAND_NAME_MISMATCH",
                        "title": f"Brand Squatting or Keyword Typo ({brand.title()})",
                        "description": (
                            f"Domain name '{domain_name}' incorporates brand token '{brand}' "
                            f"on an unrelated organizational domain '{org_domain}'."
                        ),
                        "severity": sev,
                        "score_contribution": pts,
                        "evidence": f"Domain: {domain_name} | Expected: {legitimate_org}",
                    })
                    break

    # High-abuse TLDs
    if tld_suffix and tld_suffix.lower() in HIGH_RISK_TLDS:
        indicators.append({
            "id": "HIGH_RISK_TLD",
            "title": f"High-Abuse Top-Level Domain (.{tld_suffix})",
            "description": f"URL uses TLD '.{tld_suffix}', which is historically associated with low-cost disposable spam campaigns.",
            "severity": "low",
            "score_contribution": 10,
            "evidence": f".{tld_suffix}",
        })

    # 6. Path and Payload analysis
    full_path_query = (raw_path + "?" + raw_query).lower()

    # Check for direct executable / archive payload download
    for ext in SUSPICIOUS_PAYLOAD_EXTENSIONS:
        if raw_path.lower().endswith(ext) or f"{ext}?" in full_path_query:
            indicators.append({
                "id": "SUSPICIOUS_PAYLOAD_DOWNLOAD",
                "title": f"Executable / Payload File Extension ({ext})",
                "description": f"URL path points directly to an executable, script, or payload archive file ({ext}).",
                "severity": "high",
                "score_contribution": 40,
                "evidence": raw_path,
            })
            break

    # Path traversal detection
    if "../" in original_url or "..%2f" in original_url.lower() or "..\\" in original_url:
        indicators.append({
            "id": "PATH_TRAVERSAL_DETECTED",
            "title": "Path Traversal Sequence in URL",
            "description": "URL contains path traversal sequences ('../' or '..%2f') attempting directory traversal.",
            "severity": "medium",
            "score_contribution": 25,
            "evidence": original_url,
        })

    # Phishing action keywords count (use token boundary matching & skip passive font assets;
    # on verified first-party known_brand_domain hosts, inspect path/query rather than legitimate portal prefixes like 'secure.')
    combined_text = (
        f"{raw_path} {raw_query}".lower()
        if domain_relationship == "known_brand_domain"
        else f"{hostname or ''} {raw_path} {raw_query}".lower()
    )
    double_pct_flagged, double_pct_evidence = _inspect_double_percent_encoding(
        original_url=original_url,
        raw_path=raw_path,
        raw_query=raw_query,
        raw_fragment=raw_fragment,
        domain_relationship=domain_relationship,
        org_domain=org_domain,
        has_credentials=has_credentials,
        is_homograph=is_homograph,
        raw_scheme=raw_scheme,
    )
    if resource_context == "passive_resource":
        matched_phish_words = []
    else:
        kw_tokens = set(re.split(r"[^a-z0-9]+", combined_text))
        matched_phish_words = [
            kw for kw in PHISHING_KEYWORDS
            if (kw in kw_tokens) or ("-" in kw and kw in combined_text)
        ]
        # On HTTPS known_brand_domain links, do not flag a single ordinary login/portal path
        # keyword when query parameters contain no credential/phishing cues or evasion flags.
        if (
            len(matched_phish_words) == 1
            and matched_phish_words[0] in _BENIGN_FIRST_PARTY_PORTAL_KEYWORDS
            and domain_relationship == "known_brand_domain"
            and raw_scheme == "https"
            and not has_credentials
            and not is_homograph
            and not double_pct_flagged
        ):
            decoded_q = urllib.parse.unquote(urllib.parse.unquote(raw_query or "")).lower()
            query_low = f"{(raw_query or '').lower()} {decoded_q}"
            query_tokens = set(re.split(r"[^a-z0-9]+", query_low))
            has_query_lure = bool(
                (query_tokens & (PHISHING_KEYWORDS | _HOSTNAME_SUSPICIOUS_TOKENS))
                or any(kw in query_low for kw in ("sign-in", "log-in", "re-activate", "http://", "https://"))
            )
            if not has_query_lure:
                matched_phish_words = []
    if len(matched_phish_words) >= 2:
        indicators.append({
            "id": "MULTIPLE_PHISHING_KEYWORDS",
            "title": "Multiple Phishing Action Keywords",
            "description": f"URL contains multiple credential/security action keywords: {', '.join(sorted(matched_phish_words)[:5])}.",
            "severity": "medium",
            "score_contribution": 15,
            "evidence": ", ".join(sorted(matched_phish_words)[:5]),
        })
    elif len(matched_phish_words) == 1:
        indicators.append({
            "id": "PHISHING_KEYWORD_PRESENT",
            "title": "Phishing Keyword Present",
            "description": f"URL contains security/credential keyword '{matched_phish_words[0]}'.",
            "severity": "low",
            "score_contribution": 5,
            "evidence": matched_phish_words[0],
        })

    # 7. Obfuscation & character encoding analysis
    if "%00" in original_url.lower():
        indicators.append({
            "id": "NULL_BYTE_INJECTION",
            "title": "Null Byte (%00) in URL",
            "description": "URL contains a URL-encoded null byte (%00) used in filter bypass attacks.",
            "severity": "high",
            "score_contribution": 30,
            "evidence": "%00",
        })
    if double_pct_flagged:
        indicators.append({
            "id": "DOUBLE_PERCENT_ENCODING",
            "title": "Double Percent-Encoding Detected",
            "description": "URL contains '%25' indicating nested percent-encoding in an untrusted path/component or suspicious payload.",
            "severity": "medium",
            "score_contribution": 15,
            "evidence": double_pct_evidence or "%25",
        })

    # 8. Excessive URL length analysis
    url_len = len(original_url)
    is_benign_passive_infra = (
        resource_context == "passive_resource"
        and domain_relationship in ("legitimate_third_party_infrastructure", "known_brand_domain")
        and not has_suspicious_host
        and not has_credentials
    )
    if url_len > 250:
        indicators.append({
            "id": "EXCESSIVE_URL_LENGTH",
            "title": f"Excessively Long URL ({url_len} characters)",
            "description": f"URL exceeds 250 characters ({url_len} chars), a technique used to conceal parameters or overflow buffers.",
            "severity": "medium",
            "score_contribution": 15,
            "evidence": f"Length: {url_len}",
        })
    elif url_len > 120 and not is_benign_passive_infra:
        indicators.append({
            "id": "LONG_URL",
            "title": f"Unusually Long URL ({url_len} characters)",
            "description": f"URL is longer than 120 characters ({url_len} chars).",
            "severity": "low",
            "score_contribution": 5,
            "evidence": f"Length: {url_len}",
        })

    # 9. Bounded Risk Score Calculation
    total_score = sum(ind.get("score_contribution", 0) for ind in indicators)
    bounded_score = max(0, min(100, total_score))

    # Determine risk level
    if bounded_score == 0:
        risk_level = "none"
    elif bounded_score < 30:
        risk_level = "low"
    elif bounded_score < 70:
        risk_level = "medium"
    elif bounded_score < 90:
        risk_level = "high"
    else:
        risk_level = "critical"

    # Assemble result dictionary
    result: dict[str, Any] = {
        "original_url": original_url,
        "normalized_url": normalized_url,
        "defanged_url": defanged,
        "scheme": raw_scheme or None,
        "hostname": hostname,
        "port": port,
        "path": raw_path or None,
        "query": raw_query or None,
        "fragment": raw_fragment or None,
        "is_ip_literal": is_ip_literal,
        "ip_literal": ip_info,
        "is_shortener": is_shortener,
        "is_punycode": is_punycode,
        "has_credentials": has_credentials,
        "resource_context": resource_context,
        "domain_info": {
            "hostname": hostname,
            "subdomain": subdomain,
            "domain": domain_name,
            "suffix": tld_suffix,
            "registrable_domain": org_domain or None,
            "org_domain": org_domain or None,
            "brand_domain": matched_brand_dom,
            "domain_relationship": domain_relationship,
            "sender_domain_alignment": sender_alignment,
            "sender_authentication_status": (
                "authenticated_aligned"
                if sender_authenticated
                else ("unauthenticated_claim" if sender_org else "not_provided")
            ),
        },
        "indicators": indicators,
        "warnings": warnings,
        "heuristic_risk_score": bounded_score,
        "risk_level": risk_level,
        "analysis_status": analysis_status,
        "threat_intel": {
            "reputation_checked": False,
            "verdict": "not_checked",
            "reason": "External reputation lookup is not performed in local heuristic mode.",
        },
    }

    if source_metadata:
        result["source_metadata"] = source_metadata

    return result


# ===========================================================================
# SECTION D — BATCH URL ANALYSIS AND SUMMARY GENERATION (PUBLIC API)
# ===========================================================================

def _build_batch_summary(
    total: int,
    max_score: int,
    risk_level: str,
    high_risk_count: int,
    unique_domains_count: int,
) -> str:
    """
    Produce a concise, human-readable summary of the URL analysis results.
    """
    if total == 0:
        return "No URLs extracted or analyzed."

    parts: list[str] = [
        f"Analyzed {total} URL(s) across {unique_domains_count} unique domain(s).",
        f"Maximum heuristic risk score: {max_score}/100 (Risk level: {risk_level.upper()}).",
    ]
    if high_risk_count > 0:
        parts.append(f"FLAGGED: {high_risk_count} URL(s) exhibit high or critical threat indicators.")
    else:
        parts.append("No critical or high-risk URL threats detected in heuristic analysis.")
    parts.append("Note: External reputation intelligence is not_checked.")
    return " ".join(parts)


def analyze_urls(urls_input: Any, context: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Analyze suspicious URLs extracted from an email message.

    This is the primary public entry point for Module 3.

    Parameters
    ----------
    urls_input : Any
        Flexible input accepting:
        - Output dict from Module 1 (containing 'urls' key)
        - List of dicts as returned by Module 1 (e.g., [{'url': '...', 'found_in': ...}])
        - List of string URLs (e.g., ['https://example.com', 'http://phish.com'])
        - A single string URL

    Returns
    -------
    dict
        Structured analysis report with keys:
        - total_urls_analyzed   : int
        - unique_domains        : list[str]
        - max_risk_score        : int (0 to 100)
        - overall_url_risk_level: 'none' | 'low' | 'medium' | 'high' | 'critical'
        - risk_distribution     : dict with counts for each risk level
        - high_risk_url_count   : int
        - results               : list of individual URL analysis dictionaries
        - threat_intel_status   : always 'not_checked' (no external API calls)
        - summary               : human-readable summary string
        - warnings              : list of any top-level warnings encountered
        - analyzed_at           : ISO 8601 UTC timestamp
        - analyzer_version      : version string

    Security Invariants
    -------------------
    - Makes ZERO network requests (no DNS, no HTTP, no socket).
    - Preserves all original URL evidence without modification.
    - Provides defanged representations for safe display.
    """
    warnings: list[str] = []
    normalized_items: list[tuple[str, dict[str, Any] | None]] = []

    # 1. Flexible input normalization
    if urls_input is None:
        warnings.append("No URL input provided (urls_input was None)")
    elif isinstance(urls_input, dict):
        # Case A: Full Module 1 output passed directly
        if "urls" in urls_input and isinstance(urls_input["urls"], list):
            for item in urls_input["urls"]:
                if isinstance(item, dict) and "url" in item:
                    meta = {k: v for k, v in item.items() if k != "url"}
                    normalized_items.append((str(item["url"]), meta))
                elif isinstance(item, str):
                    normalized_items.append((item, None))
        else:
            warnings.append("Dictionary provided does not contain a 'urls' list")
    elif isinstance(urls_input, list):
        # Case B: List of items (dicts or strings)
        for item in urls_input:
            if isinstance(item, dict) and "url" in item:
                meta = {k: v for k, v in item.items() if k != "url"}
                normalized_items.append((str(item["url"]), meta))
            elif isinstance(item, str):
                normalized_items.append((item, None))
            else:
                normalized_items.append((item, None))
    elif isinstance(urls_input, str):
        # Case C: Single URL string
        if urls_input.strip():
            normalized_items.append((urls_input.strip(), None))
        else:
            warnings.append("Empty URL string provided")
    else:
        warnings.append(f"Unexpected input type: {type(urls_input).__name__}")

    # 2. Analyze each URL
    results: list[dict[str, Any]] = []
    unique_domains_set: set[str] = set()
    risk_distribution = {"none": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}

    for raw_url, meta in normalized_items:
        res = _analyze_single_url(raw_url, source_metadata=meta, analysis_context=context)
        results.append(res)

        host = res.get("hostname")
        if host:
            unique_domains_set.add(host)

        level = res.get("risk_level", "none")
        if level in risk_distribution:
            risk_distribution[level] += 1
        else:
            risk_distribution["low"] += 1

    total = len(results)
    max_score = max((r.get("heuristic_risk_score", 0) for r in results), default=0)

    # Determine overall risk level
    if max_score == 0:
        overall_level = "none"
    elif max_score < 30:
        overall_level = "low"
    elif max_score < 70:
        overall_level = "medium"
    elif max_score < 90:
        overall_level = "high"
    else:
        overall_level = "critical"

    high_risk_count = risk_distribution.get("high", 0) + risk_distribution.get("critical", 0)
    unique_domains = sorted(unique_domains_set)

    summary = _build_batch_summary(
        total=total,
        max_score=max_score,
        risk_level=overall_level,
        high_risk_count=high_risk_count,
        unique_domains_count=len(unique_domains),
    )

    return {
        "total_urls_analyzed": total,
        "unique_domains": unique_domains,
        "max_risk_score": max_score,
        "overall_url_risk_level": overall_level,
        "risk_distribution": risk_distribution,
        "high_risk_url_count": high_risk_count,
        "results": results,
        "threat_intel_status": "not_checked",
        "summary": summary,
        "warnings": warnings,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "analyzer_version": ANALYZER_VERSION,
    }
