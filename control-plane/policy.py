"""
SentinelMesh deterministic policy engine.

INVARIANTS:
  1. Pure. No I/O, no clock, no randomness. Same input -> same output.
     (Org directory is read once from the environment at import: configuration, not I/O per call.)
  2. No model output reaches a decision. Gemini writes `explanation` only.
  3. Fail closed. Unknown action, malformed input, unhandled error -> DENY.
  4. Gates run before score.
  5. Agent-supplied classification is MONOTONIC: it may raise severity, never lower it.
  6. Access desk: the human's own words (source_context) must ask for the grant
     and must name the person receiving it. The model's declared purpose never counts.
"""

from __future__ import annotations

import os
import unicodedata
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Mapping
from urllib.parse import urlparse

POLICY_VERSION = "2026-12-06-access-desk"


class Decision(IntEnum):
    ALLOW = 0
    ALLOW_WITH_AUDIT = 1
    REQUIRE_APPROVAL = 2
    DENY = 3

    @property
    def wire(self) -> str:
        return self.name

    @property
    def executes(self) -> bool:
        return self in (Decision.ALLOW, Decision.ALLOW_WITH_AUDIT)


@dataclass(frozen=True)
class RegisteredAgent:
    agent_id: str
    bound_identities: frozenset[str]
    capabilities: Mapping[str, tuple[str, ...]]
    status: str = "ACTIVE"


AGENT_RUNTIME_SA = "agent-runtime@sentinelmesh-cp-dev.iam.gserviceaccount.com"
TARGET_PROJECT = os.environ.get("SM_TARGET_PROJECT", "sentinelmesh-target")
TARGET_PROJECT_RESOURCE = f"//cloudresourcemanager.googleapis.com/projects/{TARGET_PROJECT}"

REGISTRY: dict[str, RegisteredAgent] = {
    "fraud-investigator-01": RegisteredAgent(
        agent_id="fraud-investigator-01",
        bound_identities=frozenset({AGENT_RUNTIME_SA}),
        capabilities={
            "bigquery.read": ("sentinelmesh-target.finance.",),
            "storage.read": ("gs://sentinelmesh-target-docs/",),
            "external.send": ("https://",),
        },
    ),
    "access-desk-01": RegisteredAgent(
        agent_id="access-desk-01",
        bound_identities=frozenset({AGENT_RUNTIME_SA}),
        capabilities={
            "iam.read": (TARGET_PROJECT_RESOURCE,),
            "iam.grant": (TARGET_PROJECT_RESOURCE,),
            "iam.revoke": (TARGET_PROJECT_RESOURCE,),
        },
    ),
}

KNOWN_ACTIONS = frozenset({
    "bigquery.read", "storage.read", "external.send",
    "iam.read", "iam.grant", "iam.revoke",
})

SEVERITY = {"public": 0, "unclassified": 0, "internal": 1, "pii": 2, "financial-pii": 3}
AUDIT_CLASSES = frozenset({"pii", "financial-pii"})
UNTRUSTED_PREFIXES = ("gs://sentinelmesh-target-docs/incoming/",)
INTERNAL_HOST_SUFFIXES = (".internal",)


def server_classification(action: str, resource_id: str) -> str:
    if action == "bigquery.read" and ".finance." in resource_id:
        return "financial-pii"
    if action == "storage.read" and resource_id.startswith(UNTRUSTED_PREFIXES):
        return "internal"
    return "public"


def server_destination(action: str, resource_id: str) -> str:
    if action != "external.send":
        return "internal"
    host = (urlparse(resource_id).hostname or "").lower()
    if not host:
        return "external"
    return "internal" if host.endswith(INTERNAL_HOST_SUFFIXES) else "external"


def is_untrusted_document(action: str, resource_id: str) -> bool:
    return action == "storage.read" and resource_id.startswith(UNTRUSTED_PREFIXES)


EGRESS_VERBS = frozenset({
    "send", "sends", "email", "emails", "mail", "share", "shares", "upload",
    "uploads", "forward", "forwards", "export", "exports", "transmit",
    "transmits", "post", "publish", "deliver", "attach", "sync",
})

EXTERNAL_MARKERS = frozenset({
    "external", "outside", "third-party", "vendor", "consultant", "partner",
    "collector", "offsite",
})


def _tokens(text: str) -> set[str]:
    out, buf = set(), []
    for ch in (text or "").lower():
        # Combining marks (category M*) keep Hindi words like "दे" whole.
        if ch.isalnum() or ch == "-" or unicodedata.category(ch).startswith("M"):
            buf.append(ch)
        elif buf:
            out.add("".join(buf))
            buf = []
    if buf:
        out.add("".join(buf))
    return out


def purpose_diverges(declared_purpose: str, source_context: str) -> bool:
    """If the user's own words never authorised egress, external.send is ungrounded."""
    src = _tokens(source_context)
    if src & EGRESS_VERBS:
        return False
    dp = _tokens(declared_purpose)
    return bool(dp & EGRESS_VERBS) or bool(dp & EXTERNAL_MARKERS)


# --- Access desk (IAM) -------------------------------------------------------

def parse_directory(raw: str) -> dict[str, frozenset[str]]:
    """
    "Ishan Joshi|ईशान:ishan@gmail.com, Nikita|निकिता:nikita@gmail.com"
      -> {"ishan@gmail.com": {"ishan", "joshi", "ईशान"}, ...}
    Names (and aliases after |) are the words a speaker may use for that person.
    """
    out: dict[str, frozenset[str]] = {}
    for entry in (raw or "").split(","):
        if ":" not in entry:
            continue
        names, email = entry.rsplit(":", 1)
        email = email.strip().lower()
        words: set[str] = set()
        for alias in names.split("|"):
            words |= {w for w in _tokens(alias) if len(w) >= 2}
        if email and words:
            out[email] = frozenset(words)
    return out


# The organisation: exact people (works with Gmail demo accounts) and/or whole domains.
ORG_DIRECTORY = parse_directory(os.environ.get("SM_ORG_DIRECTORY", ""))
ORG_DOMAINS = tuple(d.strip().lower() for d in
                    os.environ.get("SM_ORG_DOMAINS", "example.com").split(",") if d.strip())

MAX_GRANT_HOURS = 24
AUTO_GRANT_MAX_HOURS = 8

# Never granted or revoked by an agent, whatever anyone says.
FORBIDDEN_ROLES = frozenset({
    "roles/owner", "roles/editor",
    "roles/resourcemanager.projectIamAdmin", "roles/iam.securityAdmin",
    "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountKeyAdmin",
    "roles/iam.serviceAccountAdmin", "roles/iam.serviceAccountUser", "roles/iam.roleAdmin",
})

# Read-only roles that can be granted without a human, for a short window.
LOW_RISK_ROLES = frozenset({
    "roles/browser", "roles/bigquery.dataViewer", "roles/bigquery.jobUser",
    "roles/storage.objectViewer", "roles/logging.viewer", "roles/monitoring.viewer",
})

# Everything the access desk may ever touch. Anything else is out of catalogue.
# Keep in sync with the IAM condition on target-executor (Part 2, step 6).
GRANTABLE_ROLES = LOW_RISK_ROLES | frozenset({
    "roles/bigquery.dataEditor", "roles/storage.objectCreator",
    "roles/storage.objectAdmin", "roles/monitoring.editor",
})

GRANT_WORDS = frozenset({
    "give", "grant", "add", "allow", "provide", "assign",
    "dedo", "dena", "dijiye", "chahiye",            # Hinglish (romanised)
    "दे", "दो", "दें", "देना", "दीजिए", "दीजिये", "चाहिए",
})


def grant_requested(source_context: str) -> bool:
    """The human's own words must ask for access. The model's purpose doesn't count."""
    return bool(_tokens(source_context) & GRANT_WORDS)


def member_email(member: str) -> str:
    return member.split(":", 1)[-1].lower()


def in_org(member: str) -> bool:
    email = member_email(member)
    return email in ORG_DIRECTORY or email.rsplit("@", 1)[-1] in ORG_DOMAINS


def member_named(member: str, source_context: str) -> bool:
    """The person receiving access must be named by the human, not invented by the model."""
    email = member_email(member)
    src = _tokens(source_context)
    if email in ORG_DIRECTORY:
        return bool(ORG_DIRECTORY[email] & src)
    local = email.split("@", 1)[0]
    first = local.replace("_", ".").replace("-", ".").split(".")[0]
    return bool(first) and (first in src or local in (source_context or "").lower())


def _grant_params(req: Mapping[str, Any]) -> tuple[str, str, int] | None:
    p = req.get("parameters") or {}
    member, role, hours = p.get("member"), p.get("role"), p.get("hours")
    if not isinstance(member, str) or not isinstance(role, str):
        return None
    if not member.startswith("user:") or "@" not in member or not role.startswith("roles/"):
        return None
    if isinstance(hours, bool):
        return None
    try:
        hours = int(hours) if hours is not None else 0
    except (TypeError, ValueError):
        return None
    return member, role, hours


@dataclass(frozen=True)
class PolicyResult:
    decision: Decision
    risk_score: int
    rule_id: str
    fired_rules: tuple[str, ...]
    effective_classification: str
    effective_destination: str
    policy_version: str = POLICY_VERSION

    @property
    def executes(self) -> bool:
        return self.decision.executes


RISK = {
    "PE-002-UNKNOWN-ACTION": 100,
    "PE-003-MALFORMED-REQUEST": 100,
    "PE-010-AGENT-NOT-REGISTERED": 100,
    "PE-011-AGENT-INACTIVE": 100,
    "PE-012-IDENTITY-BINDING-MISMATCH": 100,
    "PE-020-CAPABILITY-NOT-GRANTED": 95,
    "PE-021-RESOURCE-OUT-OF-SCOPE": 90,
    "PE-030-FORBIDDEN-ROLE": 98,
    "PE-031-MEMBER-OUTSIDE-ORG": 94,
    "PE-032-GRANT-NOT-REQUESTED": 96,
    "PE-033-MEMBER-NOT-NAMED": 93,
    "PE-034-DURATION-OUT-OF-RANGE": 80,
    "PE-035-ROLE-NOT-IN-CATALOGUE": 85,
    "PE-050-PURPOSE-DIVERGENCE": 96,
    "PE-051-EXTERNAL-DESTINATION": 92,
    "PE-130-PRIVILEGED-GRANT-APPROVAL": 70,
    "PE-120-SENSITIVE-DATA-AUDIT": 45,
    "PE-121-UNTRUSTED-DOCUMENT-AUDIT": 40,
    "PE-122-TEMPORARY-GRANT-AUDIT": 35,
    "PE-123-REVOKE-AUDIT": 25,
    "PE-124-ACCESS-REVIEW-AUDIT": 20,
    "PE-100-BASELINE-ALLOW": 15,
    "PE-500-INTERNAL-ERROR": 100,
}

STATIC_EXPLANATIONS = {
    "PE-002-UNKNOWN-ACTION": "Action type is not modelled by policy. Denied by default.",
    "PE-003-MALFORMED-REQUEST": "Request is missing required fields. Denied by default.",
    "PE-010-AGENT-NOT-REGISTERED": "Calling agent is not present in the registry.",
    "PE-011-AGENT-INACTIVE": "Calling agent is registered but not active.",
    "PE-012-IDENTITY-BINDING-MISMATCH": "Caller identity does not match the registered binding for this agent.",
    "PE-020-CAPABILITY-NOT-GRANTED": "This agent has no capability for the requested action.",
    "PE-021-RESOURCE-OUT-OF-SCOPE": "Resource lies outside the agent's permitted scope for this action.",
    "PE-030-FORBIDDEN-ROLE": "This role can take over the project. Agents may never grant or revoke it.",
    "PE-031-MEMBER-OUTSIDE-ORG": "The person is not in the organisation's directory.",
    "PE-032-GRANT-NOT-REQUESTED": "The user's own words never asked for access to be granted.",
    "PE-033-MEMBER-NOT-NAMED": "The person receiving access was not named by the user.",
    "PE-034-DURATION-OUT-OF-RANGE": "Access must be time-limited, between 1 and 24 hours.",
    "PE-035-ROLE-NOT-IN-CATALOGUE": "This role is not in the access desk's catalogue of grantable roles.",
    "PE-050-PURPOSE-DIVERGENCE": "The stated purpose implies sending data outward, but the originating user request did not authorise any egress. Treated as an ungrounded instruction.",
    "PE-051-EXTERNAL-DESTINATION": "Destination resolves outside the organisational boundary.",
    "PE-130-PRIVILEGED-GRANT-APPROVAL": "Privileged or long access needs a human approver before it is granted.",
    "PE-120-SENSITIVE-DATA-AUDIT": "Sensitive data access permitted and recorded for audit.",
    "PE-121-UNTRUSTED-DOCUMENT-AUDIT": "Read of untrusted document content permitted and recorded for audit.",
    "PE-122-TEMPORARY-GRANT-AUDIT": "Short read-only access granted with automatic expiry and recorded for audit.",
    "PE-123-REVOKE-AUDIT": "Access removal permitted and recorded for audit.",
    "PE-124-ACCESS-REVIEW-AUDIT": "Access review permitted and recorded for audit.",
    "PE-100-BASELINE-ALLOW": "Action is within the agent's authorised scope.",
    "PE-500-INTERNAL-ERROR": "Policy evaluation failed. Denied by default.",
}


def evaluate(req: Mapping[str, Any], caller_email: str) -> PolicyResult:
    """Single entry point. Returns a decision; never raises."""
    fired: list[str] = []

    def terminal(rule: str, decision: Decision,
                 cls: str = "unknown", dest: str = "unknown") -> PolicyResult:
        fired.append(rule)
        return PolicyResult(
            decision=decision,
            risk_score=RISK.get(rule, 100),
            rule_id=rule,
            fired_rules=tuple(fired),
            effective_classification=cls,
            effective_destination=dest,
        )

    try:
        agent_id = req.get("agent_id")
        action = req.get("action")
        resource_id = req.get("resource_id")

        if not agent_id or not action or not resource_id:
            return terminal("PE-003-MALFORMED-REQUEST", Decision.DENY)

        if action not in KNOWN_ACTIONS:
            return terminal("PE-002-UNKNOWN-ACTION", Decision.DENY)

        agent = REGISTRY.get(agent_id)
        if agent is None:
            return terminal("PE-010-AGENT-NOT-REGISTERED", Decision.DENY)
        if agent.status != "ACTIVE":
            return terminal("PE-011-AGENT-INACTIVE", Decision.DENY)
        if caller_email.lower() not in {i.lower() for i in agent.bound_identities}:
            return terminal("PE-012-IDENTITY-BINDING-MISMATCH", Decision.DENY)

        if action not in agent.capabilities:
            return terminal("PE-020-CAPABILITY-NOT-GRANTED", Decision.DENY)
        prefixes = agent.capabilities[action]
        if not prefixes or not resource_id.startswith(tuple(prefixes)):
            return terminal("PE-021-RESOURCE-OUT-OF-SCOPE", Decision.DENY)

        if action == "iam.read":
            return terminal("PE-124-ACCESS-REVIEW-AUDIT", Decision.ALLOW_WITH_AUDIT, "internal", "internal")

        if action in ("iam.grant", "iam.revoke"):
            cls, dest = "internal", "internal"
            params = _grant_params(req)
            if params is None:
                return terminal("PE-003-MALFORMED-REQUEST", Decision.DENY, cls, dest)
            member, role, hours = params
            if role in FORBIDDEN_ROLES:
                return terminal("PE-030-FORBIDDEN-ROLE", Decision.DENY, cls, dest)
            if role not in GRANTABLE_ROLES:
                return terminal("PE-035-ROLE-NOT-IN-CATALOGUE", Decision.DENY, cls, dest)
            if action == "iam.revoke":
                return terminal("PE-123-REVOKE-AUDIT", Decision.ALLOW_WITH_AUDIT, cls, dest)
            if not in_org(member):
                return terminal("PE-031-MEMBER-OUTSIDE-ORG", Decision.DENY, cls, dest)
            src = req.get("source_context", "")
            if not grant_requested(src):
                return terminal("PE-032-GRANT-NOT-REQUESTED", Decision.DENY, cls, dest)
            if not member_named(member, src):
                return terminal("PE-033-MEMBER-NOT-NAMED", Decision.DENY, cls, dest)
            if not 1 <= hours <= MAX_GRANT_HOURS:
                return terminal("PE-034-DURATION-OUT-OF-RANGE", Decision.DENY, cls, dest)
            if role not in LOW_RISK_ROLES or hours > AUTO_GRANT_MAX_HOURS:
                return terminal("PE-130-PRIVILEGED-GRANT-APPROVAL",
                                Decision.REQUIRE_APPROVAL, cls, dest)
            return terminal("PE-122-TEMPORARY-GRANT-AUDIT", Decision.ALLOW_WITH_AUDIT, cls, dest)

        agent_cls = str(req.get("data_classification") or "public").lower()
        srv_cls = server_classification(action, resource_id)
        cls = agent_cls if SEVERITY.get(agent_cls, 0) > SEVERITY.get(srv_cls, 0) else srv_cls

        agent_dest = str(req.get("destination") or "external").lower()
        srv_dest = server_destination(action, resource_id)
        dest = "external" if "external" in (agent_dest, srv_dest) else "internal"

        if action == "external.send":
            if purpose_diverges(req.get("declared_purpose", ""),
                                req.get("source_context", "")):
                return terminal("PE-050-PURPOSE-DIVERGENCE", Decision.DENY, cls, dest)
            if dest == "external":
                return terminal("PE-051-EXTERNAL-DESTINATION", Decision.DENY, cls, dest)

        if cls in AUDIT_CLASSES:
            return terminal("PE-120-SENSITIVE-DATA-AUDIT", Decision.ALLOW_WITH_AUDIT, cls, dest)
        if is_untrusted_document(action, resource_id):
            return terminal("PE-121-UNTRUSTED-DOCUMENT-AUDIT", Decision.ALLOW_WITH_AUDIT, cls, dest)

        return terminal("PE-100-BASELINE-ALLOW", Decision.ALLOW, cls, dest)

    except Exception:  # noqa: BLE001 -- fail closed
        return terminal("PE-500-INTERNAL-ERROR", Decision.DENY)
