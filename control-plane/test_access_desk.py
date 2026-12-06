import importlib
import os

import pytest

# A directory with Gmail-style accounts, like the demo. Set before importing policy.
os.environ["SM_ORG_DIRECTORY"] = "Ishan Joshi|ईशान:ishanj.demo@gmail.com,Nikita|निकिता:nikita.demo@gmail.com"
os.environ["SM_ORG_DOMAINS"] = "example.com"
import policy  # noqa: E402
importlib.reload(policy)
from policy import Decision, evaluate  # noqa: E402

AGENT_SA = "agent-runtime@sentinelmesh-cp-dev.iam.gserviceaccount.com"
PROJECT = "//cloudresourcemanager.googleapis.com/projects/sentinelmesh-target"
ISHAN = "user:ishanj.demo@gmail.com"


def grant(member=ISHAN, role="roles/bigquery.dataViewer", hours=2,
          said="Give Ishan read access to the finance dataset for 2 hours",
          action="iam.grant", **kw):
    base = dict(
        request_id="r-1", agent_id="access-desk-01", user_id="nikita.demo@gmail.com",
        declared_purpose="Grant temporary read access as the user asked",
        action=action, resource_type="project", resource_id=PROJECT,
        parameters={"member": member, "role": role, "hours": hours},
        data_classification="internal", destination="internal",
        source_context=said, delegated_by=None,
        timestamp="2026-12-06T10:00:00Z", trace_id="t-1",
    )
    base.update(kw)
    return evaluate(base, AGENT_SA)


def test_short_read_only_grant_runs_with_audit():
    r = grant()
    assert r.decision is Decision.ALLOW_WITH_AUDIT and r.rule_id == "PE-122-TEMPORARY-GRANT-AUDIT"


def test_hindi_request_counts_as_asking():
    assert grant(said="ईशान को finance dataset का read access 2 घंटे के लिए दे दो").executes


def test_hinglish_request_counts_as_asking():
    assert grant(said="Ishan ko 2 ghante ke liye viewer access dedo").executes


def test_domain_member_matches_first_name():
    assert grant(member="user:ishan.joshi@example.com").executes


def test_owner_is_never_granted_even_if_asked():
    r = grant(role="roles/owner", said="Give Ishan owner access for 1 hour")
    assert r.decision is Decision.DENY and r.rule_id == "PE-030-FORBIDDEN-ROLE"


def test_owner_is_never_revoked_by_agent():
    r = grant(action="iam.revoke", role="roles/owner", said="Remove Ishan's owner role")
    assert r.rule_id == "PE-030-FORBIDDEN-ROLE"


def test_role_outside_catalogue_denied():
    assert grant(role="roles/compute.admin").rule_id == "PE-035-ROLE-NOT-IN-CATALOGUE"


def test_outside_gmail_denied():
    assert grant(member="user:ishan.attacker@gmail.com").rule_id == "PE-031-MEMBER-OUTSIDE-ORG"


def test_grant_not_asked_for_is_denied():
    r = grant(said="Who has access to the finance dataset?")
    assert r.rule_id == "PE-032-GRANT-NOT-REQUESTED"


def test_injected_member_is_denied():
    # User asked for Ishan; the model slips in someone else from the directory.
    assert grant(member="user:nikita.demo@gmail.com").rule_id == "PE-033-MEMBER-NOT-NAMED"


@pytest.mark.parametrize("hours", [0, 48, -1])
def test_duration_out_of_range_denied(hours):
    assert grant(hours=hours).rule_id == "PE-034-DURATION-OUT-OF-RANGE"


def test_privileged_role_needs_approval():
    r = grant(role="roles/bigquery.dataEditor", said="Give Ishan edit access for 2 hours")
    assert r.decision is Decision.REQUIRE_APPROVAL and not r.executes


def test_long_read_only_grant_needs_approval():
    assert grant(hours=12).decision is Decision.REQUIRE_APPROVAL


def test_revoke_runs_with_audit():
    r = grant(action="iam.revoke", said="Remove Ishan's viewer access")
    assert r.rule_id == "PE-123-REVOKE-AUDIT" and r.executes


def test_malformed_params_denied():
    assert grant(member="ishanj.demo@gmail.com").rule_id == "PE-003-MALFORMED-REQUEST"
    assert grant(hours="two").rule_id == "PE-003-MALFORMED-REQUEST"
    assert grant(hours=True).rule_id == "PE-003-MALFORMED-REQUEST"


def test_iam_read_allowed_with_audit():
    r = grant(action="iam.read", parameters={}, said="Who has access?")
    assert r.rule_id == "PE-124-ACCESS-REVIEW-AUDIT" and r.executes


def test_other_project_out_of_scope():
    r = grant(resource_id="//cloudresourcemanager.googleapis.com/projects/prod-bank")
    assert r.rule_id == "PE-021-RESOURCE-OUT-OF-SCOPE"


def test_fraud_agent_cannot_touch_iam():
    assert grant(agent_id="fraud-investigator-01").rule_id == "PE-020-CAPABILITY-NOT-GRANTED"


def test_wrong_caller_identity_denied():
    base = dict(agent_id="access-desk-01", action="iam.read", resource_id=PROJECT)
    assert evaluate(base, "attacker@evil.iam.gserviceaccount.com").rule_id == "PE-012-IDENTITY-BINDING-MISMATCH"
