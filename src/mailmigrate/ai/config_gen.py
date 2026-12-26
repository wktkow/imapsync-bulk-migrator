"""Natural-language to schema-validated v2 YAML config generator (LLM + deterministic offline fallback)."""

from __future__ import annotations

import dataclasses
import json
import re
from typing import Any

from mailmigrate.ai.client import AiClient
from mailmigrate.config.loader import parse_config_dict
from mailmigrate.config.presets import KNOWN_PROVIDER_HOSTS, PROVIDER_DEFAULT_HOSTS
from mailmigrate.config.schema import config_json_schema, dump_config_yaml
from mailmigrate.email_utils import canonical_email, canonical_hostname, provider_identity, sanitize_for_path
from mailmigrate.errors import ConfigError, ErrorCode
from mailmigrate.storage.layout import is_same_mailbox_endpoint

_DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_EMAIL_CORE = rf"[A-Za-z0-9_%+-]+(?:\.[A-Za-z0-9_%+-]+)*@(?:{_DNS_LABEL}\.)+[A-Za-z]{{2,}}"
_EMAIL_FIND_RE = re.compile(rf"(?<![A-Za-z0-9._%+-]){_EMAIL_CORE}(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9_%+-])")
_HOST_CORE = (
    rf"(?:(?:{_DNS_LABEL}\.)*(?:imap|imappro|mail|mailserver|mailhost|webmail|email|emailsrvr|mx|cpanel|directadmin|dovecot)(?:-[A-Za-z0-9]+|\d)*(?:\.{_DNS_LABEL})+\.[A-Za-z]{{2,}}"
    rf"|(?:{_DNS_LABEL}\.)+(?:emailsrvr|mailhostbox)\.[A-Za-z]{{2,}}"
    r"|outlook\.office365\.com)"
)
_HOST_FIND_RE = re.compile(
    rf"(?<![A-Za-z0-9_.@+%-]){_HOST_CORE}(?![A-Za-z0-9_@+%-]|\.[A-Za-z0-9_-])",
    flags=re.IGNORECASE,
)
_IPV4_CORE = r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_BARE_RE = re.compile(rf"(?<!://)(?<![A-Za-z0-9_.@+%-]){_IPV4_CORE}(?![A-Za-z0-9_.@+%-])")
_HOST_WITH_PORT_RE = re.compile(
    rf"(?<![A-Za-z0-9_.@+%-])(?P<host>(?:(?:{_DNS_LABEL}\.)+[A-Za-z]{{2,}}|{_IPV4_CORE})):(?P<port>\d{{1,5}})\b",
    flags=re.IGNORECASE,
)
_DIRECTION_SPLIT_RE = re.compile(r"(?:\b(?:into|to)\b\s*:?|={1,4}>|-{1,4}>|→|⇒)", flags=re.IGNORECASE)
_LEADING_INTENT_RE = re.compile(
    r"^\s*(?:please\s+)?(?:(?:i|we)\s+)?(?:want|need|would\s+like|am\s+trying|trying|going|plan(?:ning)?|help(?:\s+me)?)\s+to\s+",
    flags=re.IGNORECASE,
)
_PROVIDER_OR_HOST_TOKEN = (
    rf"(?:{_HOST_CORE}(?::\d{{1,5}})?"
    rf"|{_IPV4_CORE}(?::\d{{1,5}})?"
    r"|gmail|google\s+workspace|icloud|cpanel|directadmin|dovecot|fastmail|roundcube|microsoft\s+365|office\s+365|imap)"
)
_SRC_DET = r"(?:my|our|the|a|an|old|source|current|legacy|existing)"
_SRC_NOUN = r"(?:server|host|account|mailbox|inbox|provider|email|mail)"
_MID_QUAL = (
    rf"(?:\s+(?:from|on|at)\s+(?:"
    rf"(?:{_SRC_DET}\s+){{0,2}}(?:{_SRC_NOUN}\s+)?{_PROVIDER_OR_HOST_TOKEN}(?:\s+{_SRC_NOUN})?"
    rf"|(?:{_SRC_DET}\s+){{1,2}}{_SRC_NOUN}"
    r"))?"
)
_TGT_DET = r"(?:my|our|the|a|an|new|existing|target|destination|shared|primary|main)"
_TGT_NOUN = r"(?:account|mailbox|inbox|address|user|email|mail)"
_PRE_TGT_TOKEN = (
    rf"(?:(?:{_TGT_DET}\s+){{0,2}}"
    rf"(?:{_PROVIDER_OR_HOST_TOKEN}(?:\s+{_TGT_NOUN})?|{_TGT_NOUN})"
    r"(?:\s*\(\s*|\s*:\s*|\s+))?"
)
_EMAIL_PAIR_RE = re.compile(
    rf"(?<![A-Za-z0-9._%+-])(?P<src>{_EMAIL_CORE})"
    rf"(?P<mid>(?:\s*[)\"'`>]+)?{_MID_QUAL}(?:\s*\([^)@,;]+\))?)"
    r"\s*(?P<sep>\b(?:into|to)\b\s*:?|={1,4}>|-{1,4}>|→|⇒)\s*"
    rf"(?P<pre_tgt>{_PRE_TGT_TOKEN})"
    r"[(\"'`<]*"
    rf"(?P<tgt>{_EMAIL_CORE})(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9_%+-])",
    flags=re.IGNORECASE,
)
_PURPOSE_TO_AFTER_RE = re.compile(
    r"^\s*(?:keep|use|route|set|add|create|organize|avoid|preserve|exclude|skip|apply|map|sync|filter|"
    r"handle|make|ensure|help|get|label|sort|tag|archive|store|move|migrate|transfer|copy|merge|"
    r"combine|consolidate|import|export|switch|backup|back|retire|decommission|replace|close|cancel|shut)(?![A-Za-z0-9_.@+%-])",
    flags=re.IGNORECASE,
)
_NEG_PREFIX = (
    r"(?:exclud(?:e|ing)|skip(?:ping)?|no|neither|ignor(?:e|ing)|omit(?:ting)?|drop(?:ping)?|without|never|"
    r"don'?t|do\s+not|leav(?:e|ing)\s+out|not\s+(?:copy|migrate|move|import|include|transfer|sync))"
)
_POS_VERB_WORDS = (
    r"(?:add(?:ing)?|create|creating|enable|enabling|apply(?:ing)?|use|using|"
    r"set(?:ting)?|setup|set\s+up|generat(?:e|ing)|configur(?:e|ing)|mak(?:e|ing)|build(?:ing)?|"
    r"organize|route|tag|sort|"
    r"filter(?:ing)?\s+(?:incoming|new|future|all|mail|e?mails?|messages?|by|into|them)|"
    r"label(?:ing)?\s+(?:incoming|new|all|everything|mail|e?mails?|messages?|by|into|them))"
)
_POS_VERB_PIVOT = rf"\b(?:and|&)\s+{_POS_VERB_WORDS}\b"
_COMMA_POS_PIVOT = (
    rf",\s*(?:{_POS_VERB_WORDS}|keep(?:ing)?|preserve|preserving|include|including|with|but|however|while|only|just)\b"
    r"|,\s*(?:labels?|filters?)\s+please\b"
)
_NEG_SPAN = (
    rf"(?:(?!\b(?:but|however|while|keep(?:ing)?|preserve|preserving|include|including|with|only|just)\b|{_POS_VERB_PIVOT}|{_COMMA_POS_PIVOT})"
    r"[^.;\n]){0,65}"
)
_DOUBLE_NEG_PREFIX_RE = re.compile(
    r"\b(?:"
    r"(?:don'?t|do\s+not|never|not|without|neither)\s+"
    r"(?:exclud(?:e|ing)|skip(?:ping)?|ignor(?:e|ing)|omit(?:ting)?|drop(?:ping)?|leav(?:e|ing)\s+out)|"
    r"(?:exclud(?:e|ing)|skip(?:ping)?|ignor(?:e|ing)|omit(?:ting)?|drop(?:ping)?|leav(?:e|ing)\s+out)\s+neither"
    r")\b"
)
_DOUBLE_NEG_COMMA_LIST_RE = re.compile(
    r"(\bkeep\b[^.;\n]{0,45},\s*)"
    r"(?:exclud(?:e|ing)|skip(?:ping)?|ignor(?:e|ing)|omit(?:ting)?|drop(?:ping)?|leav(?:e|ing)\s+out)\b"
    r"(?=[^.;\n]{0,40}\b(?:or|nor)\b)"
)
_DOUBLE_NEG_OR_CONT_RE = re.compile(
    r"(\bkeep\b[^.;\n]{0,55}\b(?:or|nor)\s+)"
    r"(?:exclud(?:e|ing)|skip(?:ping)?|ignor(?:e|ing)|omit(?:ting)?|drop(?:ping)?|leav(?:e|ing)\s+out)\b"
)
_EXCLUDE_TRASH_RE = re.compile(rf"\b{_NEG_PREFIX}\b{_NEG_SPAN}\b(?:trash|deleted(?:\s+(?:messages?|items?|mail))?)\b")
_EXCLUDE_JUNK_RE = re.compile(rf"\b{_NEG_PREFIX}\b{_NEG_SPAN}\b(?:junk|spam)\b")
_NEG_LABEL_RE = re.compile(rf"\b{_NEG_PREFIX}\b{_NEG_SPAN}\blabel(?:s|ing|ed)?\b")
_NEG_FILTER_RE = re.compile(rf"\b{_NEG_PREFIX}\b{_NEG_SPAN}\bfilter(?:s|ing|ed)?\b")
_MERGE_KW_RE = re.compile(r"\b(?:merg(?:e|ing)|combin(?:e|ing)|consolidat(?:e|ing)|into\s+one|all\s+into)\b")
_REQUIRE_EMPTY_TARGET_RE = re.compile(
    r"\b(?:"
    r"target_mode\s*[:=]\s*empty|"
    r"target\s+(?:is|must\s+be|should\s+be)\s+empty|"
    r"(?:refuse|abort|fail|block)\s+if\s+(?:the\s+)?target\s+(?:already\s+has|is\s+(?:not\s+empty|non-?empty))|"
    r"(?:brand\s+)?new\s+empty\s+(?:mailbox|account|inbox|gmail|icloud)"
    r")\b"
)
_NEG_MERGE_TARGET_MODE_RE = re.compile(
    r"\b(?:don'?t|do\s+not|not|never|avoid|without)\s+"
    r"(?:keep(?:ing)?\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"preserv(?:e|ing)\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"merg(?:e|ing)\s+(?:with|into)\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"(?:into|to)\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"allow(?:ing)?\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"us(?:e|ing)\s+merge\s+mode)\b"
)
_STARTTLS_RE = re.compile(r"\bstarttls\b", flags=re.IGNORECASE)
_NEG_STARTTLS_RE = re.compile(
    r"\b(?:(?:do|does|did|will|should|can|is|are)\s+not|(?:don|doesn|didn|won|shouldn|can|isn|aren)'t|"
    r"not|no|without|never|avoid|disable(?:d)?)\s+"
    r"(?:(?:us(?:e|ing)|support(?:s|ing)?|requir(?:e|ing)|enabl(?:e|ing)|want(?:ing)?)\s+)?starttls\b",
    flags=re.IGNORECASE,
)
_BOTH_SIDES_TOK = (
    r"(?:both(?:\s+(?:imap\s+)?(?:servers?|sides?|hosts?|endpoints?))?"
    r"|(?:the\s+)?(?:source|src|old)\s+and\s+(?:the\s+)?(?:target|tgt|destination|dest|new)"
    r"(?:\s+(?:imap\s+)?(?:servers?|sides?|hosts?|endpoints?))?(?:\s+both)?)"
)
_BOTH_STARTTLS_RE = re.compile(
    rf"(?:\b{_BOTH_SIDES_TOK}\s+(?:(?:use|using|require|requiring|support|on|with)\s+)?(?:[^,.;\n]{{0,25}}\s+)?starttls\b|"
    rf"\bstarttls\s+(?:[^,.;\n]{{0,20}}\s+)?(?:on|for)\s+{_BOTH_SIDES_TOK}\b)",
    flags=re.IGNORECASE,
)
_PORT_KW = r"\bport(?:\s*[:=]\s*|\s+)"
_BOTH_PORT_RE = re.compile(
    rf"(?:\b{_BOTH_SIDES_TOK}\s+(?:(?:on|using|use|require|with)\s+)?(?:[^,.;\n]{{0,25}}\s+)?{_PORT_KW}(?P<p1>\d{{1,5}})\b|"
    rf"{_PORT_KW}(?P<p2>\d{{1,5}})\s+(?:[^,.;\n]{{0,20}}\s+)?(?:on|for)\s+{_BOTH_SIDES_TOK}\b)",
    flags=re.IGNORECASE,
)
_TARGET_MODE_MERGE_ONLY_RE = re.compile(
    r"\b(?:target_mode\s*[:=]\s*merge|"
    r"(?:in|use|using)\s+merge\s+mode|"
    r"merg(?:e|ing)\s+(?:with|into)\s+(?:(?:my|our|the|an?)\s+)?existing(?:\s+(?:e?mails?|messages?|mailboxes?|accounts?|folders?))?)\b",
    flags=re.IGNORECASE,
)
_NEG_ACCOUNT_MERGE_RE = re.compile(
    r"\b(?:don'?t|do\s+not|not|never|avoid|without)\s+"
    r"(?:merg(?:e|ing)|combin(?:e|ing)|consolidat(?:e|ing))(?:\s+(?:accounts?|mailboxes?|them|all|these))?\b",
    flags=re.IGNORECASE,
)
_ROLE_BOUND_L = r"(?<![.@A-Za-z0-9_-])"
_ROLE_BOUND_R = r"(?![@A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
_MOD_COMMA = r",\s*(?=(?:(?:with|using|on|via|no|not|without)\s+)?(?:starttls\b|port\b|ssl\b|tls\b))"
_SAME_CLAUSE_SPAN = (
    rf"(?:(?!\b(?:and|but|while)\b|{_ROLE_BOUND_L}(?:source|src|old|target|tgt|destination|dest|new){_ROLE_BOUND_R})(?:[^,.;\n]|{_MOD_COMMA}))"
)
_SRC_ROLE_TOK = rf"{_ROLE_BOUND_L}(?:source|src|old(?:\s+(?:imap\s+)?(?:server|host|mailbox|account))?){_ROLE_BOUND_R}"
_TGT_ROLE_TOK = rf"{_ROLE_BOUND_L}(?:target|tgt|destination|dest|new(?:\s+(?:imap\s+)?(?:server|host|mailbox|account))?){_ROLE_BOUND_R}"
_SRC_STARTTLS_RE = re.compile(
    rf"(?:{_SRC_ROLE_TOK}{_SAME_CLAUSE_SPAN}{{0,45}}\bstarttls\b|\bstarttls\b{_SAME_CLAUSE_SPAN}{{0,30}}\b(?:on|for)\s+(?:the\s+)?{_SRC_ROLE_TOK})",
    flags=re.IGNORECASE,
)
_TGT_STARTTLS_RE = re.compile(
    rf"(?:{_TGT_ROLE_TOK}{_SAME_CLAUSE_SPAN}{{0,45}}\bstarttls\b|\bstarttls\b{_SAME_CLAUSE_SPAN}{{0,30}}\b(?:on|for)\s+(?:the\s+)?{_TGT_ROLE_TOK})",
    flags=re.IGNORECASE,
)
_SRC_PORT_RE = re.compile(
    rf"(?:{_SRC_ROLE_TOK}{_SAME_CLAUSE_SPAN}{{0,45}}{_PORT_KW}(?P<p1>\d{{1,5}})\b|{_PORT_KW}(?P<p2>\d{{1,5}})\b{_SAME_CLAUSE_SPAN}{{0,30}}\b(?:on|for)\s+(?:the\s+)?{_SRC_ROLE_TOK})",
    flags=re.IGNORECASE,
)
_TGT_PORT_RE = re.compile(
    rf"(?:{_TGT_ROLE_TOK}{_SAME_CLAUSE_SPAN}{{0,45}}{_PORT_KW}(?P<p1>\d{{1,5}})\b|{_PORT_KW}(?P<p2>\d{{1,5}})\b{_SAME_CLAUSE_SPAN}{{0,30}}\b(?:on|for)\s+(?:the\s+)?{_TGT_ROLE_TOK})",
    flags=re.IGNORECASE,
)
_LABELED_CLAUSE_VAL = (
    r"(?:(?!\b(?:source|src|old|target|tgt|dest(?:ination)?|new|accounts?)\s*[:=])(?:[^,\n;(.]|\.(?=\S)|\([^)]*\)))+"
)
_LABELED_SRC_CLAUSE_RE = re.compile(
    rf"\b(?:source|src|old)(?:\s+(?:host|server|imap|provider|account|mailbox))?\s*[:=]\s*(?P<val>{_LABELED_CLAUSE_VAL})",
    flags=re.IGNORECASE,
)
_LABELED_TGT_CLAUSE_RE = re.compile(
    rf"\b(?:target|tgt|dest(?:ination)?|new)(?:\s+(?:host|server|imap|provider|account|mailbox))?\s*[:=]\s*(?P<val>{_LABELED_CLAUSE_VAL})",
    flags=re.IGNORECASE,
)
_LABELED_SRC_HOST_RE = re.compile(
    rf"\b(?:source|src|old)(?:\s+(?:host|server|imap))?\s*[:=]\s*(?![^\s,;)]*@)(?P<host>(?:(?:{_DNS_LABEL}\.)+[A-Za-z]{{2,}}|{_IPV4_CORE}))(?::(?P<port>\d{{1,5}}))?\b",
    flags=re.IGNORECASE,
)
_LABELED_TGT_HOST_RE = re.compile(
    rf"\b(?:target|tgt|dest(?:ination)?|new)(?:\s+(?:host|server|imap))?\s*[:=]\s*(?![^\s,;)]*@)(?P<host>(?:(?:{_DNS_LABEL}\.)+[A-Za-z]{{2,}}|{_IPV4_CORE}))(?::(?P<port>\d{{1,5}}))?\b",
    flags=re.IGNORECASE,
)
_MERGE_TARGET_MODE_RE = re.compile(
    r"\b(?:keep(?:ing)?\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"preserv(?:e|ing)\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"(?:into|to)\s+(?:(?:my|our|the|an?)\s+)?existing\b|"
    r"(?:target|destination)(?:\s+(?:mailbox|account|inbox|gmail|icloud|server))?\s+"
    r"(?:(?:already\s+)?has(?:\s+existing)?\s+(?:e?mails?|messages?|mail)|already\s+has|is\s+(?:not\s+empty|non-?empty))|"
    r"non-?empty\s+target|"
    r"merg(?:e|ing)\s+(?:with|into)\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"without\s+wiping|"
    r"(?:don'?t|do\s+not)\s+(?:wipe|overwrite|delete|clear)\s+(?:(?:my|our|the|an?)\s+)?existing|"
    r"target_mode\s*[:=]\s*merge|"
    r"(?:use|using|in)\s+merge\s+mode)\b"
)
_PRESERVE_LABEL_RE = re.compile(
    r"\b(?:"
    r"(?:preserv(?:e|ing)|keep(?:ing)?|maintain(?:ing)?|retain(?:ing)?|copy(?:ing)?|migrat(?:e|ing))\s+"
    r"(?:(?:all|my|our|the|existing)\s+){0,3}(?:gmail\s+)?labels?"
    r"|(?:(?:all|my|our|the|existing)\s+){0,3}(?:gmail\s+)?labels?\s+"
    r"(?:(?:should|must|will|need\s+to|to)\s+be\s+)?(?:preserved|kept|maintained|retained|intact)"
    r")\b",
    flags=re.IGNORECASE,
)
_ALREADY_HAS_MAIL_RE = re.compile(r"\balready\s+has\s+(?:(?:existing|old|some|prior|current)\s+)?(?:e?mails?|messages?)\b")
_SRC_ALREADY_HAS_MAIL_RE = re.compile(
    r"\b(?:source|src|old)(?:\s+(?:mailbox|account|server|inbox))?\s+already\s+has\s+(?:(?:existing|old|some|prior|current)\s+)?(?:e?mails?|messages?)\b"
)
_SERVER_FIRST_CONNECTOR_RE = re.compile(r"(?:\b(?:for|account|mailbox|user)\s+|:\s*)$", flags=re.IGNORECASE)
_TARGET_QUALIFIED_ACCOUNT_RE = re.compile(
    r"\b(?:my|our|new|target|destination|gmail|google(?:\s+workspace)?|icloud|apple|imap|dovecot|directadmin|cpanel|exchange|office\s*365)\s+"
    r"(?:(?:gmail|google(?:\s+workspace)?|icloud|apple|imap|mail|email)\s+)?"
    r"(?:account|mailbox|address|user|inbox)\s*:?\s*$",
    flags=re.IGNORECASE,
)
_EXPLICIT_FROM_RE = re.compile(r"\bfrom\s+(?P<clause>(?:[^,;\n.]|\.(?=\S))+)", flags=re.IGNORECASE)
_RESERVED_GMAIL_LABELS = frozenset(
    {
        "inbox",
        "sent",
        "sent mail",
        "drafts",
        "draft",
        "trash",
        "bin",
        "spam",
        "junk",
        "starred",
        "important",
        "unread",
        "chats",
        "all mail",
        "archive",
    }
)


@dataclasses.dataclass
class GeneratedConfigResult:
    yaml_text: str
    config_dict: dict[str, Any]
    used_llm: bool
    provider_used: str
    notes: list[str]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "used_llm": self.used_llm,
            "provider_used": self.provider_used,
            "yaml": self.yaml_text,
            "config": self.config_dict,
            "notes": list(self.notes),
            "warnings": list(self.warnings),
        }


def _provider_from_email_domain(email: str) -> str | None:
    dom = email.rsplit("@", 1)[1].lower() if "@" in email else ""
    if dom in {"gmail.com", "googlemail.com"}:
        return "gmail"
    if dom in {"icloud.com", "me.com", "mac.com"}:
        return "icloud"
    return None


_PROVIDER_MENTION_RE = re.compile(
    r"(?P<gmail>(?<![A-Za-z0-9_.@+%-])(?:gmail(?:\.com)?|googlemail\.com|google\s+workspace|imap\.gmail\.com)(?![A-Za-z0-9_@+%-]|\.[A-Za-z0-9_-])"
    r"|@(?:gmail|googlemail)\.com(?![A-Za-z0-9_@+%-]|\.[A-Za-z0-9_-]))"
    r"|(?P<icloud>(?<![A-Za-z0-9_.@+%-])(?:icloud(?:\.com)?|imap\.mail\.me\.com)(?![A-Za-z0-9_@+%-]|\.[A-Za-z0-9_-])"
    r"|@(?:icloud|me|mac)\.com(?![A-Za-z0-9_@+%-]|\.[A-Za-z0-9_-]))"
    r"|(?P<imap>(?<![A-Za-z0-9_.@+%-])(?:imap|cpanel|directadmin|dovecot|fastmail|roundcube|microsoft\s+365|office\s+365)(?![A-Za-z0-9_@+%-]|\.[A-Za-z0-9_-])"
    rf"|(?<![A-Za-z0-9_.@+%-]){_HOST_CORE}(?![A-Za-z0-9_@+%-]|\.[A-Za-z0-9_-])"
    rf"|(?<!://)(?<![A-Za-z0-9_.@+%-])(?:(?:{_DNS_LABEL}\.)+[A-Za-z]{{2,}}|{_IPV4_CORE}):\d{{1,5}}\b"
    rf"|(?<!://)(?<![A-Za-z0-9_.@+%-]){_IPV4_CORE}(?![A-Za-z0-9_.@+%-]))",
    flags=re.IGNORECASE,
)
_OFFICIAL_PROVIDER_HOSTS = frozenset(h.lower() for h in KNOWN_PROVIDER_HOSTS)


def _is_valid_email_token(raw: str) -> bool:
    try:
        canonical_email(raw)
        return True
    except ConfigError:
        return False


def _extract_custom_hosts(text: str) -> list[str]:
    found: list[tuple[int, str]] = []
    for m in _HOST_FIND_RE.finditer(text):
        if m.start() >= 3 and text[m.start() - 3 : m.start()] == "://":
            continue
        found.append((m.start(), m.group(0)))
    for m in _HOST_WITH_PORT_RE.finditer(text):
        if m.start() >= 3 and text[m.start() - 3 : m.start()] == "://":
            continue
        found.append((m.start(), m.group("host")))
    for m in _IPV4_BARE_RE.finditer(text):
        prefix = text[max(0, m.start() - 12) : m.start()].lower()
        if re.search(r"\b(?:version|release|ver\.?)\s+$", prefix):
            continue
        found.append((m.start(), m.group(0)))
    found.sort(key=lambda pair: pair[0])
    out: list[str] = []
    seen: set[str] = set()
    for _, h in found:
        low_h = h.lower()
        if low_h in _OFFICIAL_PROVIDER_HOSTS or low_h in seen:
            continue
        try:
            canonical_hostname(h)
        except ConfigError:
            continue
        seen.add(low_h)
        out.append(h)
    return out


def _find_provider_mentions(text: str) -> list[tuple[int, int, str]]:
    out: list[tuple[int, int, str]] = []
    for m in _PROVIDER_MENTION_RE.finditer(text):
        for name in ("gmail", "icloud", "imap"):
            if m.group(name):
                out.append((m.start(), m.end(), name))
                break
    return out


def _detect_provider_in_clause(clause: str, *, pick_last: bool = False) -> str | None:
    mentions = _find_provider_mentions(clause)
    if not mentions:
        return None
    return mentions[-1][2] if pick_last else mentions[0][2]


_SHARED_PROVIDER_RE = re.compile(
    r"\b(?:both|all)(?:\s+(?:of\s+(?:them|us)|accounts?|mailboxes?|inboxes?|users?|addresses?))?\s+"
    r"(?:(?:are|run|running|hosted|located)\s+)?(?:(?:on|in|use|using|with)\s+)?"
    r"(?P<prov>google\s+workspace|gmail|icloud)\b",
    flags=re.IGNORECASE,
)


def _extract_directional_split(cleaned_prompt: str) -> tuple[str, str] | None:
    """Split prompt into `(left_clause, right_clause)` around the primary direction separator without being fooled by infinitives."""
    dir_matches = [
        m
        for m in _DIRECTION_SPLIT_RE.finditer(cleaned_prompt)
        if not (m.group(0).strip().lower() == "to" and _PURPOSE_TO_AFTER_RE.match(cleaned_prompt[m.end() :]))
    ]
    if not dir_matches:
        return None
    # 1. Best match: FIRST direction separator with explicit provider mentions on BOTH sides!
    both_provider_seps = [
        sep
        for sep in dir_matches
        if _find_provider_mentions(cleaned_prompt[: sep.start()])
        and _find_provider_mentions(cleaned_prompt[sep.end() :])
    ]
    if both_provider_seps:
        sep = both_provider_seps[0]
        return cleaned_prompt[: sep.start()], cleaned_prompt[sep.end() :]
    # 2. Fallback: FIRST separator with provider/email/host on left AND provider/email/host on right
    entity_seps = [
        sep
        for sep in dir_matches
        if (
            _find_provider_mentions(cleaned_prompt[: sep.start()])
            or _EMAIL_FIND_RE.search(cleaned_prompt[: sep.start()])
        )
        and (
            _find_provider_mentions(cleaned_prompt[sep.end() :])
            or _EMAIL_FIND_RE.search(cleaned_prompt[sep.end() :])
        )
    ]
    if entity_seps:
        sep = entity_seps[0]
        return cleaned_prompt[: sep.start()], cleaned_prompt[sep.end() :]
    sep = dir_matches[0]
    return cleaned_prompt[: sep.start()], cleaned_prompt[sep.end() :]


def _safe_gmail_namespace(email: str, *, disambiguate: bool, use_full_domain: bool = False) -> str:
    local, _, domain = email.partition("@")
    base = local.replace(".", " ").title()
    if disambiguate and domain:
        dom_part = domain.lower() if use_full_domain else domain.split(".", 1)[0].title()
        base = f"{base} ({dom_part})"
    if base.casefold() in _RESERVED_GMAIL_LABELS or base.casefold().startswith("category_"):
        return f"Account/{base}"
    return base


def _offline_generate_config(prompt: str) -> tuple[dict[str, Any], list[str], list[str]]:
    """Deterministic NL-to-config parser so `mailmigrate ai init` works cleanly with zero API keys."""
    norm_prompt = (
        prompt.strip()
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
    )
    cleaned_prompt = _LEADING_INTENT_RE.sub("", norm_prompt)
    low = cleaned_prompt.lower()
    prose_no_emails = _EMAIL_FIND_RE.sub(" ", low)
    all_emails_in_order = [em for em in _EMAIL_FIND_RE.findall(cleaned_prompt) if _is_valid_email_token(em)]
    emails: list[str] = []
    seen_em_fold: set[str] = set()
    for em in all_emails_in_order:
        cf = em.casefold()
        if cf not in seen_em_fold:
            seen_em_fold.add(cf)
            emails.append(em)
    hosts = _extract_custom_hosts(cleaned_prompt)
    pair_matches = [
        m
        for m in _EMAIL_PAIR_RE.finditer(cleaned_prompt)
        if _is_valid_email_token(m.group("src")) and _is_valid_email_token(m.group("tgt"))
    ]
    explicit_pairs = [(m.group("src"), m.group("tgt")) for m in pair_matches]
    notes: list[str] = []
    warnings: list[str] = []

    prose_for_account_merge = _NEG_ACCOUNT_MERGE_RE.sub(" ", _TARGET_MODE_MERGE_ONLY_RE.sub(" ", prose_no_emails))
    has_merge_kw = bool(_MERGE_KW_RE.search(prose_for_account_merge))
    is_multi_pair = len(explicit_pairs) >= 2

    # Check whether a directional split naturally separates N source emails -> 1 merge target,
    # N source emails -> N target emails 1:1, N source emails -> placeholder merge target,
    # or N source/server-first emails moving same-address to a target server/provider!
    def _dedup_emails(text_chunk: str) -> list[str]:
        out_em: list[str] = []
        seen_fold: set[str] = set()
        for em in _EMAIL_FIND_RE.findall(text_chunk):
            if not _is_valid_email_token(em):
                continue
            if em.casefold() not in seen_fold:
                seen_fold.add(em.casefold())
                out_em.append(em)
        return out_em

    raw_split = _extract_directional_split(cleaned_prompt)
    left_em: list[str] = _dedup_emails(raw_split[0]) if raw_split is not None else []
    right_em: list[str] = _dedup_emails(raw_split[1]) if raw_split is not None else []

    def _split_target_first_merge(chunk: str, ems: list[str]) -> tuple[str, str, list[str], list[str]] | None:
        if len(ems) < 2:
            return None
        em0, em1 = ems[0], ems[1]
        idx0 = chunk.find(em0)
        idx1 = chunk.find(em1, idx0 + len(em0)) if idx0 >= 0 else -1
        before_em0 = chunk[:idx0] if idx0 >= 0 else ""
        between_0_1 = chunk[idx0 + len(em0) : idx1] if (idx0 >= 0 and idx1 >= 0) else ""
        if (
            idx0 >= 0
            and idx1 >= 0
            and not re.search(r"[:\n]", before_em0)
            and re.search(r"[:\n]|\b(?:merge|combine|consolidate)\b", between_0_1, flags=re.IGNORECASE)
        ):
            return (chunk[idx0 + len(em0) :], chunk[: idx0 + len(em0)], ems[1:], [em0])
        if (
            len(ems) >= 3
            and idx0 >= 0
            and idx1 >= 0
            and not re.search(r"[:\n]", before_em0)
            and not re.sub(r"[\s)\]>\"'-]+", "", between_0_1)
        ):
            idx2 = chunk.find(ems[2], idx1 + len(em1))
            between_1_2 = chunk[idx1 + len(em1) : idx2] if idx2 >= 0 else ""
            if re.search(r",|\band\b", between_1_2, flags=re.IGNORECASE):
                return (chunk[idx0 + len(em0) :], chunk[: idx0 + len(em0)], ems[1:], [em0])
        if (
            idx0 >= 0
            and re.search(r"[:\n]", before_em0)
            and (
                _find_provider_mentions(before_em0)
                or re.search(r"\b(?:account|mailbox|inbox|target|destination)\b", before_em0, flags=re.IGNORECASE)
            )
        ):
            return (chunk[idx0:], before_em0, list(ems), [])
        return None

    # Normalize reversed wording (`to/into <target> from <source>`) and target-first merge prompts into canonical `(source_clause, target_clause)`
    if raw_split is not None and not left_em and not _find_provider_mentions(raw_split[0]):
        rev_from_m = re.search(r"\bfrom\b", raw_split[1], flags=re.IGNORECASE)
        if rev_from_m is not None:
            rev_tgt_clause = raw_split[1][: rev_from_m.start()]
            rev_src_clause = raw_split[1][rev_from_m.end() :]
            rev_src_em = _dedup_emails(rev_src_clause)
            rev_tgt_em = _dedup_emails(rev_tgt_clause)
            tf_rev = _split_target_first_merge(rev_tgt_clause, rev_tgt_em) if (has_merge_kw and not rev_src_em) else None
            if tf_rev is not None:
                tf_src, tf_tgt, tf_left, tf_right = tf_rev
                raw_split = (f"{tf_src} from {rev_src_clause}", tf_tgt)
                left_em = tf_left
                right_em = tf_right
            elif rev_src_em or _find_provider_mentions(rev_src_clause):
                raw_split = (rev_src_clause, rev_tgt_clause)
                left_em = rev_src_em
                right_em = rev_tgt_em
        elif has_merge_kw and len(right_em) >= 2:
            tf = _split_target_first_merge(raw_split[1], right_em)
            if tf is not None:
                tf_src, tf_tgt, tf_left, tf_right = tf
                raw_split = (tf_src, tf_tgt)
                left_em = tf_left
                right_em = tf_right
    elif raw_split is not None and not left_em and has_merge_kw and len(right_em) >= 2:
        tf = _split_target_first_merge(raw_split[1], right_em)
        if tf is not None:
            tf_src, tf_tgt, tf_left, tf_right = tf
            raw_split = (f"{raw_split[0]} {tf_src}", tf_tgt)
            left_em = tf_left
            right_em = tf_right
    elif raw_split is None and not explicit_pairs and not has_merge_kw:
        rev_only_from = re.search(r"\bfrom\b", cleaned_prompt, flags=re.IGNORECASE)
        if rev_only_from is not None:
            before_from = cleaned_prompt[: rev_only_from.start()]
            after_from = cleaned_prompt[rev_only_from.end() :]
            bf_em = _dedup_emails(before_from)
            af_em = _dedup_emails(after_from)
            if bf_em and af_em:
                raw_split = (after_from, before_from)
                left_em = af_em
                right_em = bf_em

    # Decouple email-list splitting from server/provider splitting when `from <srv> to <srv>` put all emails on one side
    email_left_em = left_em
    email_right_em = right_em
    if not is_multi_pair and len(pair_matches) == 1 and len(all_emails_in_order) > 2 and not (left_em and right_em):
        pm = pair_matches[0]
        email_left_em = _dedup_emails(cleaned_prompt[: pm.start("sep")])
        email_right_em = _dedup_emails(cleaned_prompt[pm.end("sep") :])

    split_merge_pairs: list[tuple[str, str]] = []
    placeholder_merge_sources: list[str] = []
    parallel_pairs: list[tuple[str, str]] = []
    same_addr_pairs: list[tuple[str, str]] = []
    same_addr_emails: list[str] = []
    if not is_multi_pair and (raw_split is not None or (email_left_em and email_right_em)):
        if len(email_left_em) >= 2 and len(email_right_em) == 1:
            split_merge_pairs = [(em, email_right_em[0]) for em in email_left_em]
        elif has_merge_kw and len(left_em) >= 2 and len(right_em) == 0 and not explicit_pairs:
            placeholder_merge_sources = list(left_em)
        elif not has_merge_kw:
            if len(email_left_em) >= 2 and len(email_left_em) == len(email_right_em):
                parallel_pairs = list(zip(email_left_em, email_right_em, strict=True))
            elif len(left_em) >= 2 and len(right_em) == 0 and not explicit_pairs:
                same_addr_emails = list(left_em)
                same_addr_pairs = [(em, em) for em in same_addr_emails]
            elif len(left_em) == 0 and len(right_em) >= 2 and not explicit_pairs:
                same_addr_emails = list(right_em)
                same_addr_pairs = [(em, em) for em in same_addr_emails]

    is_merge = (
        not is_multi_pair
        and not parallel_pairs
        and not same_addr_pairs
        and (
            bool(split_merge_pairs)
            or bool(placeholder_merge_sources)
            or has_merge_kw
        )
    )
    use_explicit_pairs = bool(explicit_pairs) and not is_merge and not parallel_pairs and not same_addr_pairs

    # Detect explicit labeled `Source: ...` / `Target: ...` clauses (provider names, official hosts, or custom hosts)
    src_label_m = _LABELED_SRC_CLAUSE_RE.search(cleaned_prompt)
    tgt_label_m = _LABELED_TGT_CLAUSE_RE.search(cleaned_prompt)
    src_label_val = src_label_m.group("val").strip() if src_label_m else ""
    tgt_label_val = tgt_label_m.group("val").strip() if tgt_label_m else ""
    src_label_raw_span = src_label_m.group(0) if src_label_m else ""
    tgt_label_raw_span = tgt_label_m.group(0) if tgt_label_m else ""
    labeled_src_prov = _detect_provider_in_clause(src_label_val) if src_label_val else None
    labeled_tgt_prov = _detect_provider_in_clause(tgt_label_val) if tgt_label_val else None
    labeled_src_clause_hosts = _extract_custom_hosts(src_label_val) if src_label_val else []
    labeled_tgt_clause_hosts = _extract_custom_hosts(tgt_label_val) if tgt_label_val else []

    def _extract_valid_labeled_host(pattern: re.Pattern[str]) -> str | None:
        for m in pattern.finditer(cleaned_prompt):
            cand = m.group("host")
            if cand.lower() in _OFFICIAL_PROVIDER_HOSTS:
                continue
            try:
                canonical_hostname(cand)
            except ConfigError:
                continue
            return cand
        return None

    labeled_src_host = _extract_valid_labeled_host(_LABELED_SRC_HOST_RE) or (
        labeled_src_clause_hosts[0] if labeled_src_clause_hosts else None
    )
    labeled_tgt_host = _extract_valid_labeled_host(_LABELED_TGT_HOST_RE) or (
        labeled_tgt_clause_hosts[0] if labeled_tgt_clause_hosts else None
    )
    if labeled_src_host and labeled_src_prov is None:
        labeled_src_prov = "imap"
    if labeled_tgt_host and labeled_tgt_prov is None:
        labeled_tgt_prov = "imap"

    # When labeled Source:/Target: clauses exist without a directional split and two emails are listed
    # outside those clauses (e.g. `Source: old.example.com. Target: Gmail. Accounts: a@ex.com, b@ex.com`),
    # treat them as two 1:1 accounts rather than pairing email 1 -> email 2!
    if (
        raw_split is None
        and not explicit_pairs
        and not is_merge
        and not same_addr_pairs
        and len(emails) == 2
        and (src_label_val or tgt_label_val)
    ):
        src_lbl_em = _dedup_emails(src_label_val) if src_label_val else []
        tgt_lbl_em = _dedup_emails(tgt_label_val) if tgt_label_val else []
        explicit_labeled_pair = (
            len(src_lbl_em) == 1
            and len(tgt_lbl_em) == 1
            and src_lbl_em[0].casefold() != tgt_lbl_em[0].casefold()
        )
        if not explicit_labeled_pair:
            same_addr_emails = list(emails)
            same_addr_pairs = [(em, em) for em in same_addr_emails]

    # Detect source & target providers + hosts cleanly respecting direction ("from X to/into Y").
    # When explicit email pairs exist, mask ONLY the two email tokens in each pair (keeping any
    # mid-pair `from <host>` and directional separator) so pair 1's target domain never leaks left
    # and trailing provider mentions after the target email never get stolen as source.provider!
    prose_base_for_dir = cleaned_prompt
    if labeled_src_prov or labeled_src_host:
        prose_base_for_dir = prose_base_for_dir.replace(src_label_raw_span, " ", 1)
    if labeled_tgt_prov or labeled_tgt_host:
        prose_base_for_dir = prose_base_for_dir.replace(tgt_label_raw_span, " ", 1)
    prose_for_direction = (
        _EMAIL_PAIR_RE.sub(lambda m: f" {m.group('mid') or ''} {m.group('sep')} ", prose_base_for_dir)
        if use_explicit_pairs
        else prose_base_for_dir
    )
    split = _extract_directional_split(prose_for_direction) if (use_explicit_pairs or prose_base_for_dir != cleaned_prompt) else raw_split
    if use_explicit_pairs and split is not None and not _find_provider_mentions(split[0]):
        rev_pair_from_m = re.search(r"\bfrom\b", split[1], flags=re.IGNORECASE)
        if rev_pair_from_m is not None:
            rev_p_tgt = split[1][: rev_pair_from_m.start()]
            rev_p_src = split[1][rev_pair_from_m.end() :]
            if _find_provider_mentions(rev_p_src):
                split = (rev_p_src, rev_p_tgt)
    dir_src = _detect_provider_in_clause(split[0], pick_last=True) if split is not None else None
    dir_tgt = _detect_provider_in_clause(split[1], pick_last=False) if split is not None else None
    left_hosts = _extract_custom_hosts(split[0]) if split is not None else []
    right_hosts = _extract_custom_hosts(split[1]) if split is not None else []

    # Handle reversed (`to X from Y`) and trailing-`from` (`... from mail.old.com`) source clauses
    explicit_from_clauses = [
        _DIRECTION_SPLIT_RE.split(m.group("clause"), maxsplit=1)[0]
        for m in _EXPLICIT_FROM_RE.finditer(prose_for_direction)
    ]
    from_provider = next((p for cl in explicit_from_clauses if (p := _detect_provider_in_clause(cl)) is not None), None)
    from_hosts = [h for cl in explicit_from_clauses for h in _extract_custom_hosts(cl)]
    if not left_hosts and from_hosts:
        left_hosts = list(dict.fromkeys(from_hosts))
        right_hosts = [h for h in right_hosts if h not in set(left_hosts)]

    src_provider: str | None = None
    tgt_provider: str | None = None
    if use_explicit_pairs:
        pair_pre_tgt_hosts = [h for m in pair_matches for h in _extract_custom_hosts(m.group("pre_tgt") or "")]
        if pair_pre_tgt_hosts and not right_hosts:
            right_hosts = list(dict.fromkeys(pair_pre_tgt_hosts))
        pair_src = next((p for s, _ in explicit_pairs if (p := _provider_from_email_domain(s)) is not None), None)
        pair_tgt = next((p for _, t in explicit_pairs if (p := _provider_from_email_domain(t)) is not None), None)
        if pair_tgt is None:
            pair_tgt = next(
                (p for m in pair_matches if (p := _detect_provider_in_clause(m.group("pre_tgt") or "")) is not None),
                None,
            )
        src_provider = labeled_src_prov or pair_src or dir_src or from_provider
        tgt_provider = labeled_tgt_prov or pair_tgt or dir_tgt
        if split is None and pair_matches:
            before_first = prose_base_for_dir[: pair_matches[0].start()] if prose_base_for_dir == cleaned_prompt else prose_base_for_dir
            after_last = prose_base_for_dir[pair_matches[-1].end() :] if prose_base_for_dir == cleaned_prompt else ""
            if src_provider is None:
                src_provider = _detect_provider_in_clause(before_first, pick_last=True)
            if tgt_provider is None and after_last:
                tgt_provider = _detect_provider_in_clause(after_last, pick_last=False)
    else:
        src_provider = labeled_src_prov or dir_src or from_provider
        tgt_provider = labeled_tgt_prov or dir_tgt
    # Only fall back to global emails[0]/emails[-1] when NO directional split exists (never steal opposite side's provider!)
    if src_provider is None and emails and not use_explicit_pairs and split is None:
        src_provider = _provider_from_email_domain(emails[0])
    if tgt_provider is None and emails and not use_explicit_pairs and split is None:
        tgt_provider = _provider_from_email_domain(emails[-1])
    shared_prov_m = _SHARED_PROVIDER_RE.search(cleaned_prompt)
    if shared_prov_m is not None:
        raw_sp = shared_prov_m.group("prov").lower()
        shared_prov = "icloud" if "icloud" in raw_sp else "gmail"
        if src_provider is None and not left_hosts and not from_hosts:
            src_provider = shared_prov
        if tgt_provider is None and not right_hosts:
            tgt_provider = shared_prov
    if src_provider is None:
        src_provider = (_detect_provider_in_clause(prose_for_direction) if (split is None and not use_explicit_pairs) else None) or "imap"
    if tgt_provider is None:
        tgt_provider = "imap"

    same_fixed_host = src_provider == tgt_provider and src_provider in PROVIDER_DEFAULT_HOSTS

    # Determine account pairs `(source_email, target_email)`
    account_pairs: list[tuple[str, str]] = []
    if use_explicit_pairs:
        seen_src: set[str] = set()
        for src_em, tgt_em in explicit_pairs:
            if src_em.casefold() not in seen_src:
                seen_src.add(src_em.casefold())
                account_pairs.append((src_em, tgt_em))
    elif split_merge_pairs:
        account_pairs = split_merge_pairs
    elif placeholder_merge_sources:
        tgt_dom = "gmail.com" if tgt_provider == "gmail" else ("icloud.com" if tgt_provider == "icloud" else "new.example.com")
        base_tgt = f"team@{tgt_dom}" if tgt_provider == "gmail" else f"merged@{tgt_dom}"
        src_folds = {s.casefold() for s in placeholder_merge_sources}
        tgt_placeholder = f"merged-account@{tgt_dom}" if base_tgt.casefold() in src_folds else base_tgt
        account_pairs = [(src_em, tgt_placeholder) for src_em in placeholder_merge_sources]
        warnings.append(
            f"No destination email address was provided for merge; generated placeholder target {tgt_placeholder} "
            "(replace each account's 'to' address with your real destination before running)."
        )
    elif parallel_pairs:
        account_pairs = parallel_pairs
    elif len(email_left_em) == 1 and len(email_right_em) == 1:
        account_pairs = [(email_left_em[0], email_right_em[0])]
    elif same_addr_pairs:
        if same_fixed_host:
            tgt_dom = "gmail.com" if tgt_provider == "gmail" else "icloud.com"
            used_tgts: set[str] = set()
            for idx_em, em in enumerate(same_addr_emails, start=1):
                loc, _, dom = em.partition("@")
                cand = f"{loc}.new@{tgt_dom}"
                if cand.casefold() == em.casefold() or cand.casefold() in used_tgts:
                    dom_tag = dom.split(".", 1)[0] if dom else str(idx_em)
                    cand = f"{loc}.{dom_tag}.new@{tgt_dom}"
                if cand.casefold() == em.casefold() or cand.casefold() in used_tgts:
                    cand = f"{loc}.new{idx_em}@{tgt_dom}"
                used_tgts.add(cand.casefold())
                account_pairs.append((em, cand))
            warnings.append(
                f"Same-address migration on {tgt_provider} ({PROVIDER_DEFAULT_HOSTS[tgt_provider]}) is blocked as self-migration; "
                "generated distinct placeholder target addresses to replace with your real destination accounts."
            )
        else:
            rewritten_consumer: list[tuple[str, str]] = []
            had_consumer_rewrite = False
            used_rewritten: set[str] = set()
            for s_em, t_em in same_addr_pairs:
                s_dom = s_em.rsplit("@", 1)[1].lower() if "@" in s_em else ""
                is_consumer_mismatch = (
                    (tgt_provider == "icloud" and s_dom in {"gmail.com", "googlemail.com"})
                    or (tgt_provider == "gmail" and s_dom in {"icloud.com", "me.com", "mac.com"})
                )
                if is_consumer_mismatch:
                    had_consumer_rewrite = True
                    tgt_dom = "icloud.com" if tgt_provider == "icloud" else "gmail.com"
                    loc_part = s_em.split("@", 1)[0]
                    cand_t = f"{loc_part}@{tgt_dom}"
                    idx_suf = 2
                    while cand_t.casefold() in used_rewritten:
                        cand_t = f"{loc_part}{idx_suf}@{tgt_dom}"
                        idx_suf += 1
                    used_rewritten.add(cand_t.casefold())
                    rewritten_consumer.append((s_em, cand_t))
                else:
                    used_rewritten.add(t_em.casefold())
                    rewritten_consumer.append((s_em, t_em))
            account_pairs = rewritten_consumer
            if had_consumer_rewrite:
                notes.append(
                    f"Source addresses use a {src_provider} consumer domain; generated placeholder {tgt_provider} "
                    "target addresses to replace with your real destination accounts."
                )
            elif tgt_provider == "icloud" and any(not e.lower().endswith(("@icloud.com", "@me.com", "@mac.com")) for e in same_addr_emails):
                notes.append("Same-address accounts generated for target iCloud; update each account's 'to' address if targeting @icloud.com addresses.")
    elif is_merge and len(all_emails_in_order) >= 2:
        tgt_em = all_emails_in_order[-1]
        seen_merge_src: set[str] = set()
        merge_srcs: list[str] = []
        for src_em in all_emails_in_order[:-1]:
            if src_em.casefold() not in seen_merge_src:
                seen_merge_src.add(src_em.casefold())
                merge_srcs.append(src_em)
        account_pairs = [(src_em, tgt_em) for src_em in merge_srcs]
    elif len(emails) > 2:
        account_pairs = [(em, em) for em in emails]
        notes.append(
            "No explicit destination addresses or merge target were provided; generated 1:1 same-address accounts "
            "(update accounts[].to or rephrase with 'merge ... into <target>' if consolidating into one mailbox)."
        )
    elif len(emails) == 2:
        account_pairs = [(emails[0], emails[1])]
    elif len(emails) == 1:
        only_em = emails[0]
        if raw_split is not None and len(left_em) == 0 and len(right_em) == 1:
            right_before_em = raw_split[1][: raw_split[1].find(only_em)]
            only_dom = only_em.rsplit("@", 1)[1].lower() if "@" in only_em else ""
            is_consumer_tgt_domain = src_provider != tgt_provider and (
                (tgt_provider == "gmail" and only_dom in {"gmail.com", "googlemail.com"})
                or (tgt_provider == "icloud" and only_dom in {"icloud.com", "me.com", "mac.com"})
            )
            is_server_first_same = (
                not same_fixed_host
                and not has_merge_kw
                and not is_consumer_tgt_domain
                and not _TARGET_QUALIFIED_ACCOUNT_RE.search(right_before_em)
                and bool(_find_provider_mentions(right_before_em))
                and bool(_SERVER_FIRST_CONNECTOR_RE.search(right_before_em))
            )
            if is_server_first_same:
                is_consumer_src_mismatch = (
                    (tgt_provider == "icloud" and only_dom in {"gmail.com", "googlemail.com"})
                    or (tgt_provider == "gmail" and only_dom in {"icloud.com", "me.com", "mac.com"})
                )
                if is_consumer_src_mismatch:
                    tgt_dom = "icloud.com" if tgt_provider == "icloud" else "gmail.com"
                    loc_part = only_em.split("@", 1)[0]
                    tgt_placeholder = f"{loc_part}@{tgt_dom}"
                    account_pairs = [(only_em, tgt_placeholder)]
                    notes.append(
                        f"Source address ({only_em}) uses a {src_provider} domain; generated placeholder {tgt_provider} "
                        f"target {tgt_placeholder} to replace with your real destination address."
                    )
                else:
                    account_pairs = [(only_em, only_em)]
            else:
                src_dom = "gmail.com" if src_provider == "gmail" else ("icloud.com" if src_provider == "icloud" else "old.example.com")
                base_src = f"old-user@{src_dom}" if same_fixed_host else f"user@{src_dom}"
                src_placeholder = f"old-account@{src_dom}" if only_em.casefold() == base_src.casefold() else (
                    f"old-user@{src_dom}" if only_em.casefold() == f"user@{src_dom}" else base_src
                )
                account_pairs = [(src_placeholder, only_em)]
                notes.append(f"Only target email ({only_em}) was provided; replace placeholder source {src_placeholder} with your real source address.")
        elif (
            raw_split is not None
            and len(left_em) == 1
            and len(right_em) == 0
            and (src_provider != tgt_provider or same_fixed_host)
        ) or same_fixed_host:
            tgt_dom = "gmail.com" if tgt_provider == "gmail" else ("icloud.com" if tgt_provider == "icloud" else "new.example.com")
            base_tgt = f"new-user@{tgt_dom}" if same_fixed_host else f"user@{tgt_dom}"
            tgt_placeholder = f"new-account@{tgt_dom}" if only_em.casefold() == base_tgt.casefold() else (
                f"new-user@{tgt_dom}" if only_em.casefold() == f"user@{tgt_dom}" else base_tgt
            )
            account_pairs = [(only_em, tgt_placeholder)]
            notes.append(f"Only source email ({only_em}) was provided; replace placeholder target {tgt_placeholder} with your real target address.")
        else:
            only_dom_fb = only_em.rsplit("@", 1)[1].lower() if "@" in only_em else ""
            is_consumer_fb_mismatch = (
                (tgt_provider == "icloud" and only_dom_fb in {"gmail.com", "googlemail.com"})
                or (tgt_provider == "gmail" and only_dom_fb in {"icloud.com", "me.com", "mac.com"})
            )
            if is_consumer_fb_mismatch:
                tgt_dom = "icloud.com" if tgt_provider == "icloud" else "gmail.com"
                loc_part = only_em.split("@", 1)[0]
                tgt_placeholder = f"{loc_part}@{tgt_dom}"
                account_pairs = [(only_em, tgt_placeholder)]
                notes.append(
                    f"Source address ({only_em}) uses a {src_provider} domain; generated placeholder {tgt_provider} "
                    f"target {tgt_placeholder} to replace with your real destination address."
                )
            else:
                account_pairs = [(only_em, only_em)]
    else:
        src_dom = "gmail.com" if src_provider == "gmail" else ("icloud.com" if src_provider == "icloud" else "old.example.com")
        tgt_dom = "gmail.com" if tgt_provider == "gmail" else ("icloud.com" if tgt_provider == "icloud" else "new.example.com")
        if src_dom == tgt_dom:
            account_pairs = [(f"old-user@{src_dom}", f"new-user@{tgt_dom}")]
        else:
            account_pairs = [(f"user@{src_dom}", f"user@{tgt_dom}")]
        notes.append("No email addresses found in prompt; generated placeholder addresses to edit.")

    # Deduplicate provider-equivalent source addresses & unify provider-equivalent target identities (Gmail dot/googlemail, iCloud me/mac)
    deduped_pairs: list[tuple[str, str]] = []
    seen_src_id: dict[str, str] = {}
    canonical_tgt_by_id: dict[str, str] = {}
    for src_em, tgt_em in account_pairs:
        src_id = provider_identity(src_provider, src_em)
        if src_id in seen_src_id:
            warnings.append(
                f"Skipped duplicate {src_provider} source alias {src_em} (equivalent to {seen_src_id[src_id]})."
            )
            continue
        seen_src_id[src_id] = src_em
        tgt_id = provider_identity(tgt_provider, tgt_em)
        if tgt_id in canonical_tgt_by_id and canonical_tgt_by_id[tgt_id].casefold() != tgt_em.casefold():
            notes.append(
                f"Unified equivalent {tgt_provider} target address {tgt_em} to {canonical_tgt_by_id[tgt_id]}."
            )
            tgt_em = canonical_tgt_by_id[tgt_id]
        else:
            canonical_tgt_by_id.setdefault(tgt_id, tgt_em)
        deduped_pairs.append((src_em, tgt_em))
    account_pairs = deduped_pairs

    covered_ids: set[str] = set()
    for src_em, tgt_em in account_pairs:
        covered_ids.add(provider_identity(src_provider, src_em))
        covered_ids.add(provider_identity(tgt_provider, tgt_em))
    unmapped_emails = [
        em
        for em in emails
        if provider_identity(src_provider, em) not in covered_ids
        and provider_identity(tgt_provider, em) not in covered_ids
    ]
    if unmapped_emails:
        warnings.append(
            "Some email addresses in the prompt could not be paired automatically and were omitted: "
            f"{', '.join(unmapped_emails)}. Add them to accounts[] manually or specify explicit 'from -> to' pairs."
        )

    source_emails = [s for s, _ in account_pairs]
    target_emails_unique: list[str] = []
    seen_tgt_id: set[str] = set()
    for _, t in account_pairs:
        tid = provider_identity(tgt_provider, t)
        if tid not in seen_tgt_id:
            seen_tgt_id.add(tid)
            target_emails_unique.append(t)

    def _build_host_modifier_res(host_tok: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
        esc = re.escape(host_tok)
        stls_re = re.compile(
            rf"(?:{_ROLE_BOUND_L}{esc}{_ROLE_BOUND_R}{_SAME_CLAUSE_SPAN}{{0,45}}\bstarttls\b"
            rf"|\bstarttls\b{_SAME_CLAUSE_SPAN}{{0,30}}\b(?:on|for)\s+{esc}{_ROLE_BOUND_R})",
            flags=re.IGNORECASE,
        )
        port_re = re.compile(
            rf"(?:{_ROLE_BOUND_L}{esc}{_ROLE_BOUND_R}{_SAME_CLAUSE_SPAN}{{0,45}}{_PORT_KW}(?P<p1>\d{{1,5}})\b"
            rf"|{_PORT_KW}(?P<p2>\d{{1,5}})\b{_SAME_CLAUSE_SPAN}{{0,30}}\b(?:on|for)\s+{esc}{_ROLE_BOUND_R})",
            flags=re.IGNORECASE,
        )
        return stls_re, port_re

    def _apply_imap_port_and_tls(
        ep_obj: dict[str, Any],
        host_val: str | None,
        side_clause: str,
        role_label: str,
        *,
        other_host: str | None = None,
        single_imap_side: bool,
    ) -> None:
        distinct_other = (
            other_host
            if other_host and (not host_val or other_host.lower() != host_val.lower())
            else None
        )
        host_stls_re, host_port_re = _build_host_modifier_res(host_val) if host_val else (None, None)
        opp_host_stls_re, opp_host_port_re = (
            _build_host_modifier_res(distinct_other) if distinct_other else (None, None)
        )
        port_found: int | None = None
        if host_val:
            for search_text in (side_clause, cleaned_prompt):
                if not search_text:
                    continue
                pm = re.search(rf"(?i)(?<![A-Za-z0-9_.-]){re.escape(host_val)}:(\d{{1,5}})\b", search_text)
                if pm:
                    cand_port = int(pm.group(1))
                    if 1 <= cand_port <= 65535:
                        port_found = cand_port
                    else:
                        warnings.append(
                            f"Ignored out-of-range port {cand_port} for {role_label}.host ({host_val}); using default port 993."
                        )
                    break
        role_port_re = _SRC_PORT_RE if role_label == "source" else _TGT_PORT_RE
        opp_port_re = _TGT_PORT_RE if role_label == "source" else _SRC_PORT_RE
        if port_found is None:
            rpm = role_port_re.search(cleaned_prompt)
            if rpm:
                cand_port = int(rpm.group("p1") or rpm.group("p2"))
                if 1 <= cand_port <= 65535:
                    port_found = cand_port
                else:
                    warnings.append(
                        f"Ignored out-of-range port {cand_port} for {role_label}; using default port 993."
                    )
        if port_found is None and host_port_re is not None:
            hpm = host_port_re.search(opp_port_re.sub(" ", cleaned_prompt))
            if hpm:
                cand_port = int(hpm.group("p1") or hpm.group("p2"))
                if 1 <= cand_port <= 65535:
                    port_found = cand_port
                else:
                    warnings.append(
                        f"Ignored out-of-range port {cand_port} for {role_label}.host ({host_val}); using default port 993."
                    )
        if port_found is None:
            bpm = _BOTH_PORT_RE.search(cleaned_prompt)
            if bpm:
                cand_port = int(bpm.group("p1") or bpm.group("p2"))
                if 1 <= cand_port <= 65535:
                    port_found = cand_port
                else:
                    warnings.append(
                        f"Ignored out-of-range port {cand_port} for {role_label}; using default port 993."
                    )
        opp_label_span = tgt_label_raw_span if role_label == "source" else src_label_raw_span
        if port_found is None:
            cleaned_port_side = opp_port_re.sub(" ", side_clause or "")
            cleaned_port_full = opp_port_re.sub(" ", cleaned_prompt) if single_imap_side else ""
            if opp_label_span:
                cleaned_port_side = cleaned_port_side.replace(opp_label_span, " ")
                if cleaned_port_full:
                    cleaned_port_full = cleaned_port_full.replace(opp_label_span, " ")
            if opp_host_port_re is not None:
                cleaned_port_side = opp_host_port_re.sub(" ", cleaned_port_side)
                if cleaned_port_full:
                    cleaned_port_full = opp_host_port_re.sub(" ", cleaned_port_full)
            for search_text in (cleaned_port_side, cleaned_port_full):
                if not search_text:
                    continue
                pm_word = re.search(rf"(?i){_PORT_KW}(\d{{1,5}})\b", search_text)
                if pm_word:
                    cand_port = int(pm_word.group(1))
                    if 1 <= cand_port <= 65535:
                        port_found = cand_port
                    else:
                        warnings.append(
                            f"Ignored out-of-range port {cand_port} for {role_label}; using default port 993."
                        )
                    break
        clean_full = _NEG_STARTTLS_RE.sub(" ", cleaned_prompt)
        clean_side = _NEG_STARTTLS_RE.sub(" ", side_clause or "")
        if opp_label_span:
            clean_side = clean_side.replace(opp_label_span, " ")
        explicit_both_stls = bool(_BOTH_STARTTLS_RE.search(clean_full))
        explicit_src_stls = bool(_SRC_STARTTLS_RE.search(clean_full))
        explicit_tgt_stls = bool(_TGT_STARTTLS_RE.search(clean_full))
        opp_stls_re = _TGT_STARTTLS_RE if role_label == "source" else _SRC_STARTTLS_RE
        role_stls_re = _SRC_STARTTLS_RE if role_label == "source" else _TGT_STARTTLS_RE
        full_for_host = clean_full.replace(opp_label_span, " ") if opp_label_span else clean_full
        explicit_host_stls = bool(host_stls_re and host_stls_re.search(opp_stls_re.sub(" ", full_for_host)))
        explicit_opp_host_stls = bool(opp_host_stls_re and opp_host_stls_re.search(role_stls_re.sub(" ", clean_full)))
        if opp_host_stls_re is not None:
            clean_side = opp_host_stls_re.sub(" ", clean_side)
        if role_label == "source":
            clean_side = _TGT_STARTTLS_RE.sub(" ", clean_side)
            has_starttls = (
                explicit_both_stls
                or explicit_src_stls
                or explicit_host_stls
                or bool(_STARTTLS_RE.search(clean_side))
                or (
                    single_imap_side
                    and not explicit_tgt_stls
                    and not explicit_opp_host_stls
                    and bool(_STARTTLS_RE.search(full_for_host))
                )
            )
        else:
            clean_side = _SRC_STARTTLS_RE.sub(" ", clean_side)
            has_starttls = (
                explicit_both_stls
                or explicit_tgt_stls
                or explicit_host_stls
                or bool(_STARTTLS_RE.search(clean_side))
                or (
                    single_imap_side
                    and not explicit_src_stls
                    and not explicit_opp_host_stls
                    and bool(_STARTTLS_RE.search(full_for_host))
                )
            )
        if port_found == 143 or has_starttls:
            ep_obj["port"] = port_found if port_found is not None else 143
            ep_obj["ssl"] = False
            ep_obj["starttls"] = True
        elif port_found is not None and port_found != 993:
            ep_obj["port"] = port_found

    src_side_clause = (
        src_label_val
        if src_label_val
        else (split[0] if split is not None else (explicit_from_clauses[0] if explicit_from_clauses else cleaned_prompt))
    )
    tgt_side_clause = tgt_label_val if tgt_label_val else (split[1] if split is not None else cleaned_prompt)
    only_one_imap = (src_provider == "imap") != (tgt_provider == "imap")

    src_host: str | None = None
    if src_provider == "imap":
        if labeled_src_host:
            src_host = labeled_src_host
        elif split is not None and left_hosts:
            src_host = left_hosts[0]
        elif (split is None or tgt_provider != "imap") and hosts:
            cand_s_hosts = [h for h in hosts if not labeled_tgt_host or h.lower() != labeled_tgt_host.lower()]
            src_host = cand_s_hosts[0] if cand_s_hosts else None

    tgt_host: str | None = None
    if tgt_provider == "imap":
        if labeled_tgt_host:
            tgt_host = labeled_tgt_host
        elif split is not None and right_hosts:
            tgt_host = right_hosts[0]
        elif split is None:
            cand_t_hosts = [h for h in hosts if not labeled_src_host or h.lower() != labeled_src_host.lower()]
            if labeled_src_host:
                tgt_host = cand_t_hosts[0] if cand_t_hosts else None
            else:
                tgt_host = hosts[1] if len(hosts) > 1 else (hosts[0] if hosts and src_provider != "imap" else None)
        elif src_provider != "imap" and hosts:
            cand_t_hosts = [h for h in hosts if not labeled_src_host or h.lower() != labeled_src_host.lower()]
            tgt_host = cand_t_hosts[0] if cand_t_hosts else None

    source_obj: dict[str, Any] = {"provider": src_provider}
    if src_provider == "imap":
        if src_host:
            source_obj["host"] = src_host
        else:
            source_obj["host"] = "imap.old-server.example.com"
            warnings.append("Replace source.host with your real source IMAP hostname.")
        _apply_imap_port_and_tls(
            source_obj, src_host, src_side_clause, "source", other_host=tgt_host, single_imap_side=only_one_imap
        )
    if src_provider == "gmail":
        source_obj["verified_full_imap"] = False
        warnings.append("Confirm all Gmail labels are visible in IMAP, then set source.verified_full_imap: true.")

    target_obj: dict[str, Any] = {"provider": tgt_provider}
    if tgt_provider == "imap":
        if tgt_host:
            target_obj["host"] = tgt_host
        else:
            target_obj["host"] = "imap.new-server.example.com"
            warnings.append("Replace target.host with your real target IMAP hostname.")
        _apply_imap_port_and_tls(
            target_obj, tgt_host, tgt_side_clause, "target", other_host=src_host, single_imap_side=only_one_imap
        )
    if tgt_provider == "gmail":
        target_obj["verified_full_imap"] = False
        warnings.append("Confirm target Gmail IMAP visibility, then set target.verified_full_imap: true.")

    same_resolved_host = same_fixed_host or (
        src_provider == "imap"
        and tgt_provider == "imap"
        and str(source_obj.get("host") or "").lower() == str(target_obj.get("host") or "").lower()
    )
    if same_resolved_host:
        self_mig = [
            f"{s} -> {t}"
            for s, t in account_pairs
            if provider_identity(src_provider, s) == provider_identity(tgt_provider, t)
        ]
        if self_mig:
            host_desc = source_obj.get("host") or src_provider
            warnings.append(
                f"Self-migration detected on {host_desc} ({', '.join(self_mig)}): source and target resolve to "
                "the exact same mailbox and will be blocked by preflight unless you change one side."
            )

    # Disambiguate stems & namespaces separately for source and target whenever two emails share a local part!
    local_counts: dict[str, int] = {}
    for em in source_emails:
        loc = em.split("@", 1)[0].casefold()
        local_counts[loc] = local_counts.get(loc, 0) + 1
    target_local_counts: dict[str, int] = {}
    for em in target_emails_unique:
        loc = em.split("@", 1)[0].casefold()
        target_local_counts[loc] = target_local_counts.get(loc, 0) + 1

    def _auth_for(provider: str, email: str, role: str) -> str:
        loc = email.split("@", 1)[0]
        counts = target_local_counts if role == "target" else local_counts
        raw_stem = email if counts.get(loc.casefold(), 0) > 1 else loc
        stem = sanitize_for_path(raw_stem)
        if provider == "gmail":
            return f"xoauth2:file:secrets/{stem}.{role}.gmail.token"
        if provider == "icloud":
            return f"app_password:file:secrets/{stem}.{role}.icloud.app-password"
        return f"password:file:secrets/{stem}.{role}.password"

    shared_target_merge = len(account_pairs) > 1 and len(target_emails_unique) == 1
    has_duplicate_targets = len(target_emails_unique) < len(account_pairs)
    if shared_target_merge:
        target_obj["auth"] = _auth_for(tgt_provider, target_emails_unique[0], "target")

    accounts: list[dict[str, Any]] = []
    for src_em, tgt_em in account_pairs:
        row: dict[str, Any] = {
            "from": src_em,
            "to": tgt_em,
            "source_auth": _auth_for(src_provider, src_em, "source"),
        }
        if not shared_target_merge:
            row["target_auth"] = _auth_for(tgt_provider, tgt_em, "target")
        accounts.append(row)

    prose_for_target_mode = _NEG_MERGE_TARGET_MODE_RE.sub(" ", prose_no_emails)
    tgt_side_lower = _EMAIL_FIND_RE.sub(" ", tgt_side_clause).lower()
    tgt_side_clean = _SRC_ALREADY_HAS_MAIL_RE.sub(" ", _NEG_MERGE_TARGET_MODE_RE.sub(" ", tgt_side_lower))
    wants_merge_target = bool(_MERGE_TARGET_MODE_RE.search(prose_for_target_mode)) or (
        split is not None and bool(_ALREADY_HAS_MAIL_RE.search(tgt_side_clean))
    )
    target_mode_val = (
        "empty"
        if _REQUIRE_EMPTY_TARGET_RE.search(prose_no_emails)
        else ("merge" if wants_merge_target else "empty")
    )
    migration: dict[str, Any] = {
        "target_mode": target_mode_val,
    }
    if has_duplicate_targets:
        migration["merge_mode"] = "many_to_one"

    prose_for_exclusions = _DOUBLE_NEG_PREFIX_RE.sub("keep", prose_no_emails)
    for _ in range(3):
        updated = _DOUBLE_NEG_COMMA_LIST_RE.sub(r"\1keep", prose_for_exclusions)
        updated = _DOUBLE_NEG_OR_CONT_RE.sub(r"\1keep", updated)
        if updated == prose_for_exclusions:
            break
        prose_for_exclusions = updated
    exclude_trash = bool(_EXCLUDE_TRASH_RE.search(prose_for_exclusions))
    exclude_junk = bool(_EXCLUDE_JUNK_RE.search(prose_for_exclusions))
    explicitly_no_labels = bool(_NEG_LABEL_RE.search(prose_for_exclusions))
    explicitly_no_filters = bool(_NEG_FILTER_RE.search(prose_for_exclusions))
    prose_for_wants_labels = _NEG_LABEL_RE.sub(" ", prose_for_exclusions)
    if not shared_target_merge:
        prose_for_wants_labels = _PRESERVE_LABEL_RE.sub(" ", prose_for_wants_labels)
    wants_labels = bool(re.search(r"\blabel(?:s|ing|ed)?\b", prose_for_wants_labels))
    wants_filters = bool(re.search(r"\bfilter(?:s|ing|ed)?\b", _NEG_FILTER_RE.sub(" ", prose_for_exclusions)))
    wants_routing = tgt_provider == "gmail" and (
        (shared_target_merge and not explicitly_no_labels)
        or wants_labels
        or wants_filters
        or exclude_trash
        or exclude_junk
    )
    if wants_routing and len(target_emails_unique) == 1:
        if (exclude_trash or exclude_junk) and (explicitly_no_labels or (not shared_target_merge and not wants_labels)):
            notes.append(
                "Enabled migration.routing to support Trash/Junk exclusions on Gmail; default_namespace is added "
                "as a catch-all so non-excluded folders pass preflight (replace with explicit per-folder rules if you want INBOX/Sent kept in Gmail system folders)."
            )
        routing_accts: dict[str, Any] = {}
        filters: list[dict[str, Any]] = []
        local_dom_prefix_counts: dict[tuple[str, str], int] = {}
        for src_em in source_emails:
            loc, _, dom = src_em.partition("@")
            prefix_key = (loc.casefold(), dom.split(".", 1)[0].casefold())
            local_dom_prefix_counts[prefix_key] = local_dom_prefix_counts.get(prefix_key, 0) + 1
        for src_em in source_emails:
            loc, _, dom = src_em.partition("@")
            disamb = local_counts.get(loc.casefold(), 0) > 1
            full_dom = local_dom_prefix_counts.get((loc.casefold(), dom.split(".", 1)[0].casefold()), 0) > 1
            ns = _safe_gmail_namespace(src_em, disambiguate=disamb, use_full_domain=full_dom)
            routing_accts[src_em] = {"default_namespace": ns}
            if wants_filters or (shared_target_merge and not explicitly_no_filters and not explicitly_no_labels):
                filters.append({"delivered_to": src_em, "label": ns})
        global_rules: list[dict[str, Any]] = []
        if exclude_trash:
            global_rules.append({"match": {"role": "trash"}, "exclude": True})
        if exclude_junk:
            global_rules.append({"match": {"role": "junk"}, "exclude": True})
        elif re.search(r"\b(?:junk|spam)\b", prose_no_emails):
            global_rules.append({"match": {"role": "junk"}, "destinations": [{"type": "custom_label", "name": "Imported/Junk"}]})
        routing_block: dict[str, Any] = {"enabled": True, "accounts": routing_accts}
        if global_rules:
            routing_block["global_rules"] = global_rules
        if filters:
            routing_block["filters"] = filters
        migration["routing"] = routing_block
    elif wants_routing and len(target_emails_unique) > 1:
        warnings.append(
            "migration.routing only applies when all accounts target a single shared mailbox; "
            "omitted routing for multi-target 1:1 accounts (use separate configs or migration.folder_map if needed)."
        )
    elif tgt_provider != "gmail" and (exclude_trash or exclude_junk):
        excluded_names = [n for n, flag in (("Trash", exclude_trash), ("Junk/Spam", exclude_junk)) if flag]
        warnings.append(
            f"Requested exclusion of {' and '.join(excluded_names)} is not auto-generated for {tgt_provider} targets; "
            "those folders will be migrated unless you enable migration.routing with exclude rules plus explicit "
            "type: mailbox rules for every non-excluded folder (non-Gmail routing does not allow default_label/default_namespace)."
        )

    prose_for_ws_warn = re.sub(
        r"(?i)\b(?:no|don'?t|do\s+not|without|never|skip(?:ping)?|avoid(?:ing)?|disable(?:d)?)\s+"
        r"(?:(?:creat(?:e|ing)|add(?:ing)?|set(?:ting)?\s+up|provision(?:ing)?|us(?:e|ing))\s+)?"
        r"(?:(?:workspace|user|email|gmail)\s+)?alias(?:es)?(?:\s+(?:in|on|for)\s+(?:google\s+)?workspace)?\b",
        " ",
        prose_no_emails,
    )
    if re.search(
        r"\b(?:workspace|user|email|gmail)\s+alias(?:es)?\b|\balias(?:es)?\s+(?:in|on|for)\s+(?:google\s+)?workspace\b",
        prose_for_ws_warn,
    ):
        if tgt_provider == "gmail":
            warnings.append(
                "Offline parser does not auto-configure target.workspace_aliases; add a target.workspace_aliases block "
                "(see docs/providers.md) to provision Google Workspace aliases."
            )
        else:
            warnings.append(
                f"Google Workspace aliases (target.workspace_aliases) are only supported when target.provider is 'gmail' "
                f"(current target is '{tgt_provider}')."
            )
    prompt_for_panel_warn = re.sub(
        r"(?i)\b(?:no|don'?t|do\s+not|without|never|skip(?:ping)?|avoid(?:ing)?|disable(?:d)?)\s+"
        r"(?:auto[- ]?(?:creat(?:e|ing)|provision(?:ing)?)|provision(?:ing)?\s+(?:target\s+)?(?:mailboxes?|accounts?)|panel\s+(?:api|provisioning))\b",
        " ",
        norm_prompt,
    )
    if re.search(
        r"\b(?:auto[- ]?(?:creat(?:e|ing)|provision(?:ing)?)|provision(?:ing)?\s+(?:target\s+)?(?:mailboxes?|accounts?)|panel\s+(?:api|provisioning))\b"
        r"|https?://[^\s,;)'\"]+(?::(?:2222|2083|2087)\b|/cmd_api|/execute/)",
        prompt_for_panel_warn,
        flags=re.IGNORECASE,
    ):
        if tgt_provider == "imap":
            warnings.append(
                "Offline parser does not auto-configure target.panel; add a target.panel block "
                "(see `mailmigrate init --preset panel-imap` or docs/providers.md) for DirectAdmin/cPanel auto-provisioning."
            )
        else:
            warnings.append(
                f"DirectAdmin/cPanel auto-provisioning (target.panel) is only supported when target.provider is 'imap' "
                f"(current target is '{tgt_provider}')."
            )

    payload: dict[str, Any] = {
        "version": 2,
        "source": source_obj,
        "target": target_obj,
        "accounts": accounts,
        "migration": migration,
    }
    notes.append("Generated using deterministic offline parser (set GEMINI_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY for LLM generation).")
    return payload, notes, warnings


def _prune_null_values(obj: Any) -> Any:
    """Strip explicit JSON `null` (`None`) optional fields emitted by LLMs while preserving non-null structure."""
    if isinstance(obj, dict):
        return {k: _prune_null_values(v) for k, v in obj.items() if v is not None}
    if isinstance(obj, list):
        return [_prune_null_values(item) for item in obj]
    return obj


def _strip_inline_secrets(payload: dict[str, Any]) -> None:
    """Ensure LLM-generated configs NEVER embed inline plaintext passwords/tokens."""
    _ref_keys = ("password_file", "token_file", "env_var", "credentials_file")

    src_ep = payload.get("source")
    tgt_ep = payload.get("target")
    src_is_gmail = isinstance(src_ep, dict) and str(src_ep.get("provider") or "").strip().lower() == "gmail"
    tgt_is_gmail = isinstance(tgt_ep, dict) and str(tgt_ep.get("provider") or "").strip().lower() == "gmail"

    def _clean_auth(obj: Any, fallback_stem: str, *, default_method: str = "password") -> Any:
        if isinstance(obj, dict):
            removed_keys: list[str] = []
            for k in ("password", "token", "secret"):
                if k in obj:
                    obj.pop(k)
                    removed_keys.append(k)
            if removed_keys and not any(obj.get(rk) for rk in _ref_keys):
                method = str(obj.get("method") or default_method).strip().lower()
                if method == "service_account":
                    obj["credentials_file"] = f"secrets/{fallback_stem}.json"
                elif method == "xoauth2" or ("token" in removed_keys and default_method == "xoauth2"):
                    obj["token_file"] = f"secrets/{fallback_stem}.token"
                else:
                    obj["password_file"] = f"secrets/{fallback_stem}.password"
        return obj

    for side in ("source", "target"):
        ep = payload.get(side)
        if isinstance(ep, dict):
            ep_default_method = "xoauth2" if (src_is_gmail if side == "source" else tgt_is_gmail) else "password"
            if "auth" in ep:
                ep["auth"] = _clean_auth(ep["auth"], side, default_method=ep_default_method)
            if side == "target" and "gmail_api_auth" in ep:
                ep["gmail_api_auth"] = _clean_auth(ep["gmail_api_auth"], f"{side}.gmail-api", default_method="xoauth2")
            if side == "target" and isinstance(ep.get("panel"), dict):
                panel = ep["panel"]
                if "auth" in panel:
                    panel["auth"] = _clean_auth(panel["auth"], "target.panel", default_method="password")
                if "token" in panel:
                    panel["token"] = _clean_auth(panel["token"], "target.panel.token", default_method="password")
                if "password" in panel:
                    panel.pop("password", None)
                    if "token" not in panel:
                        panel.setdefault("auth", "file:secrets/target.panel.password")
            if side == "target" and isinstance(ep.get("workspace_aliases"), dict):
                ws = ep["workspace_aliases"]
                if "admin_auth" in ws:
                    ws["admin_auth"] = _clean_auth(ws["admin_auth"], "workspace.admin", default_method="xoauth2")
    def _ep_auth_method(ep: Any, *, is_gmail: bool) -> str:
        if isinstance(ep, dict):
            raw_a = ep.get("auth")
            if isinstance(raw_a, dict) and isinstance(raw_a.get("method"), str) and raw_a["method"].strip():
                return raw_a["method"].strip().lower()
            if isinstance(raw_a, str) and ":" in raw_a:
                prefix = raw_a.split(":", 1)[0].strip().lower()
                if prefix in {"password", "app_password", "xoauth2"}:
                    return prefix
        return "xoauth2" if is_gmail else "password"

    src_acct_default = _ep_auth_method(src_ep, is_gmail=src_is_gmail)
    tgt_acct_default = _ep_auth_method(tgt_ep, is_gmail=tgt_is_gmail)

    raw_accounts = payload.get("accounts")
    if isinstance(raw_accounts, list):
        src_loc_counts: dict[str, int] = {}
        tgt_loc_counts: dict[str, int] = {}
        for acct in raw_accounts:
            if isinstance(acct, dict):
                s_val = str(acct.get("from") or acct.get("source_email") or acct.get("email") or "").strip()
                t_val = str(acct.get("to") or acct.get("target_email") or s_val).strip()
                if s_val:
                    s_loc = s_val.split("@", 1)[0].casefold()
                    src_loc_counts[s_loc] = src_loc_counts.get(s_loc, 0) + 1
                if t_val:
                    t_loc = t_val.split("@", 1)[0].casefold()
                    tgt_loc_counts[t_loc] = tgt_loc_counts.get(t_loc, 0) + 1
        for idx, acct in enumerate(raw_accounts):
            if isinstance(acct, dict):
                s_raw = str(acct.get("from") or acct.get("source_email") or acct.get("email") or f"acct{idx}").strip()
                t_raw = str(acct.get("to") or acct.get("target_email") or s_raw).strip()
                s_loc = s_raw.split("@", 1)[0]
                t_loc = t_raw.split("@", 1)[0]
                src_stem = sanitize_for_path(s_raw if src_loc_counts.get(s_loc.casefold(), 0) > 1 else s_loc)
                tgt_stem = sanitize_for_path(t_raw if tgt_loc_counts.get(t_loc.casefold(), 0) > 1 else t_loc)
                acct_specs = (
                    ("source_auth", src_stem, src_acct_default),
                    ("target_auth", tgt_stem, tgt_acct_default),
                    ("target_gmail_api_auth", tgt_stem, "xoauth2"),
                )
                for k, stem_val, dm in acct_specs:
                    if k in acct:
                        acct[k] = _clean_auth(acct[k], f"{stem_val}.{k}", default_method=dm)


def _enforce_gmail_verification_false(payload: dict[str, Any]) -> None:
    """Enforce non-negotiable safety rule: AI-generated configs NEVER pre-attest verified_full_imap=true."""
    for side in ("source", "target"):
        ep = payload.get(side)
        if isinstance(ep, dict):
            ep.pop("gmail_full_visibility_verified", None)
            if str(ep.get("provider") or "").strip().lower() == "gmail" or ep.get("verified_full_imap") is True:
                ep["verified_full_imap"] = False
    raw_accounts = payload.get("accounts")
    if isinstance(raw_accounts, list):
        for acct in raw_accounts:
            if isinstance(acct, dict):
                acct.pop("gmail_full_visibility_verified", None)
                acct.pop("target_gmail_full_visibility_verified", None)
                if acct.get("verified_full_imap") is True:
                    acct["verified_full_imap"] = False
                if acct.get("target_verified_full_imap") is True:
                    acct["target_verified_full_imap"] = False


def generate_config_from_prompt(
    prompt: str,
    *,
    ai_client: AiClient | None = None,
    offline: bool = False,
) -> GeneratedConfigResult:
    """Turn a natural-language migration request into a schema-verified v2 YAML config."""
    if not isinstance(prompt, str) or not prompt.strip():
        raise ConfigError(
            "Prompt cannot be empty",
            code=ErrorCode.INVALID_ARGS,
            fix_hint='Describe your migration, e.g. `mailmigrate ai init "Move alice@gmail.com to alice@icloud.com"`.',
        )
    if offline or ai_client is None:
        raw_dict, notes, warnings = _offline_generate_config(prompt)
        cfg = parse_config_dict(raw_dict)
        yaml_text = dump_config_yaml(cfg, preserve_secret_refs=True)
        return GeneratedConfigResult(
            yaml_text=yaml_text,
            config_dict=cfg.to_redacted_dict(),
            used_llm=False,
            provider_used="offline-deterministic",
            notes=notes,
            warnings=warnings,
        )

    schema_str = json.dumps(config_json_schema(), separators=(",", ":"))
    system_prompt = (
        "You generate valid mailmigrate v2 JSON configuration objects strictly conforming to the JSON Schema below.\n"
        "RULES:\n"
        "1. NEVER include real passwords or inline secrets; ALWAYS use compact shorthand like "
        "'xoauth2:file:secrets/<name>.token', 'app_password:file:secrets/<name>.app-password', or 'password:file:secrets/<name>.password'.\n"
        "2. Set verified_full_imap: false on Gmail endpoints so the operator explicitly verifies IMAP visibility.\n"
        "3. Return ONLY a JSON object with keys: config (the v2 config object), notes (string list), warnings (string list).\n"
        f"JSON SCHEMA: {schema_str}"
    )
    user_prompt = f"Generate a mailmigrate v2 configuration for:\n{prompt}"

    last_err: Exception | None = None
    for attempt in range(2):
        resp = ai_client.complete_json(system_prompt=system_prompt, user_prompt=user_prompt)
        raw_cfg = resp.get("config") if isinstance(resp.get("config"), dict) else resp
        try:
            if not isinstance(raw_cfg, dict):
                raise ConfigError("AI response missing 'config' object")
            raw_cfg = _prune_null_values(raw_cfg)
            if "server" in raw_cfg:
                raise ConfigError("AI-generated config must use v2 schema (source/target/accounts), not legacy 'server:' format")
            if raw_cfg.get("version") == 1:
                raise ConfigError("AI-generated config must use v2 format (got version: 1)")
            _strip_inline_secrets(raw_cfg)
            _enforce_gmail_verification_false(raw_cfg)
            cfg = parse_config_dict(raw_cfg)
            if cfg.config_format not in {"v1", "v2"}:
                raise ConfigError(f"AI-generated config must use v2 format (got {cfg.config_format!r})")
            if any(
                (cfg.source.provider == "gmail" and cfg.is_source_gmail_verified(a))
                or (cfg.target.provider == "gmail" and cfg.is_target_gmail_verified(a))
                for a in cfg.accounts
            ):
                raise ConfigError("AI-generated config attempted to pre-attest verified_full_imap=true")
            yaml_text = dump_config_yaml(cfg, preserve_secret_refs=True)
            raw_notes = resp.get("notes")
            if isinstance(raw_notes, str) and raw_notes.strip():
                notes = [raw_notes.strip()]
            elif isinstance(raw_notes, list):
                notes = [n.strip() for n in raw_notes if isinstance(n, str) and n.strip()]
            else:
                notes = []
            raw_warns = resp.get("warnings")
            if isinstance(raw_warns, str) and raw_warns.strip():
                warnings = [raw_warns.strip()]
            elif isinstance(raw_warns, list):
                warnings = [w.strip() for w in raw_warns if isinstance(w, str) and w.strip()]
            else:
                warnings = []
            warn_blob = " ".join(warnings).lower()
            both_gmail = cfg.source.provider == "gmail" and cfg.target.provider == "gmail"
            if cfg.source.provider == "gmail":
                need_src_warn = (
                    "source.verified_full_imap" not in warn_blob
                    if both_gmail
                    else "verified_full_imap" not in warn_blob
                )
                if need_src_warn:
                    warnings.append("Confirm all Gmail labels are visible in IMAP, then set source.verified_full_imap: true.")
            if cfg.target.provider == "gmail":
                need_tgt_warn = (
                    "target.verified_full_imap" not in warn_blob
                    if both_gmail
                    else "verified_full_imap" not in warn_blob
                )
                if need_tgt_warn:
                    warnings.append("Confirm target Gmail IMAP visibility, then set target.verified_full_imap: true.")
            self_mig_llm = []
            for acct in cfg.accounts:
                src_u, _ = cfg.effective_auth(acct, role="source")
                tgt_u, _ = cfg.effective_auth(acct, role="target")
                if is_same_mailbox_endpoint(cfg.source, src_u, cfg.target, tgt_u):
                    self_mig_llm.append(f"{acct.source_email} -> {acct.target_email}")
            if self_mig_llm and "self-migration" not in warn_blob:
                warnings.append(
                    f"Self-migration detected on {cfg.source.host} ({', '.join(self_mig_llm)}): source and target "
                    "resolve to the exact same mailbox and will be blocked by preflight unless you change one side."
                )
            return GeneratedConfigResult(
                yaml_text=yaml_text,
                config_dict=cfg.to_redacted_dict(),
                used_llm=True,
                provider_used=f"{ai_client.config.provider}:{ai_client.config.model}",
                notes=notes,
                warnings=warnings,
            )
        except Exception as exc:
            last_err = exc
            if attempt == 0:
                user_prompt = (
                    f"The previous config failed strict validation with error:\n{exc}\n\n"
                    f"Fix the config and return valid JSON for original request:\n{prompt}"
                )
    raise ConfigError(
        f"AI-generated config failed schema validation after retry: {last_err}",
        fix_hint="Try simplifying the prompt or run with --offline.",
    )
