"""Per-org signing secrets, Compliance Access Keys and fleet tokens in the
Helm chart. Each role's org names are a non-secret list whose entries are
`orgIds` keys, so a deployment on `secrets.existingSecret` gets the variable
names without listing secrets in values. With the lists empty the chart
renders as it did before they existed."""

from __future__ import annotations

import pytest
from test_helm_chart import REPO, env_of, helm, pod_specs, render, render_error

requires_helm = pytest.mark.skipif(helm is None, reason="helm is not installed")

PROD = "00000000-0000-0000-0000-00000000000a"
DEV = "00000000-0000-0000-0000-00000000000b"
ORGS = ("--set", f"orgIds.prod={PROD}", "--set", f"orgIds.dev={DEV}")
EXISTING = ("--set", "secrets.existingSecret=forgd-from-vault")
FLEET = ("--set", "intake.enabled=true", "--set", "intake.fleet.enabled=true",
         "--set", "secrets.intakeFleetToken=" + "f" * 32)


def _secret_ref(env: dict, name: str) -> dict:
    return env[name]["valueFrom"]["secretKeyRef"]


def _secret_data(docs: list[dict]) -> dict:
    [secret] = [d for d in docs if d["kind"] == "Secret"]
    return secret.get("stringData") or {}


# -- verdict: one signing secret per org --------------------------------------

@requires_helm
def test_each_signing_org_gets_a_current_and_an_optional_previous_secret():
    docs = render(*ORGS, "--set", "verdict.signingOrgs={prod,dev}",
                  "--set", "secrets.webhookSecrets.prod.current=whsec_prod",
                  "--set", "secrets.webhookSecrets.prod.previous=whsec_prod_old",
                  "--set", "secrets.webhookSecrets.dev.current=whsec_dev")
    env = env_of(pod_specs(docs)["verdict"])
    for name in ("PROD", "DEV"):
        ref = _secret_ref(env, f"WEBHOOK_SECRET_{name}")
        assert ref["key"] == f"webhook-secret-{name.lower()}" and "optional" not in ref
        prev = _secret_ref(env, f"WEBHOOK_SECRET_{name}_PREVIOUS")
        assert prev == {**prev, "key": f"webhook-secret-{name.lower()}-previous", "optional": True}
    data = _secret_data(docs)
    assert data["webhook-secret-prod"] == "whsec_prod"
    assert data["webhook-secret-prod-previous"] == "whsec_prod_old"
    assert data["webhook-secret-dev"] == "whsec_dev"
    assert "webhook-secret-dev-previous" not in data


@requires_helm
def test_signing_orgs_on_an_existing_secret_need_no_secret_values():
    env = env_of(pod_specs(render(*ORGS, *EXISTING, "--set", "verdict.signingOrgs={prod}"))["verdict"])
    assert _secret_ref(env, "WEBHOOK_SECRET_PROD")["name"] == "forgd-from-vault"


@requires_helm
def test_with_signing_orgs_the_single_slot_secret_is_optional():
    docs = render(*ORGS, "--set", "verdict.signingOrgs={prod}", "--set", "secrets.webhookSecret=",
                  "--set", "secrets.webhookSecrets.prod.current=whsec_prod")
    env = env_of(pod_specs(docs)["verdict"])
    assert _secret_ref(env, "WEBHOOK_SECRET")["optional"] is True
    assert "webhook-secret" not in _secret_data(docs)


# -- ingest: one Compliance Access Key per org --------------------------------

@requires_helm
def test_each_compliance_org_gets_a_required_key_and_no_previous():
    docs = render(*ORGS, "--set", "ingest.complianceOrgs={prod,dev}",
                  "--set", "secrets.complianceKeys.prod=sk-prod", "--set", "secrets.complianceKeys.dev=sk-dev")
    env = env_of(pod_specs(docs)["ingest"])
    for name in ("PROD", "DEV"):
        ref = _secret_ref(env, f"ANTHROPIC_COMPLIANCE_ACCESS_KEY_{name}")
        assert ref["key"] == f"compliance-key-{name.lower()}" and "optional" not in ref
        assert f"ANTHROPIC_COMPLIANCE_ACCESS_KEY_{name}_PREVIOUS" not in env
    data = _secret_data(docs)
    assert data["compliance-key-prod"] == "sk-prod" and data["compliance-key-dev"] == "sk-dev"


@requires_helm
def test_with_compliance_orgs_the_single_slot_key_is_optional():
    docs = render(*ORGS, "--set", "ingest.complianceOrgs={prod}", "--set", "secrets.complianceKey=",
                  "--set", "secrets.complianceKeys.prod=sk-prod")
    env = env_of(pod_specs(docs)["ingest"])
    assert _secret_ref(env, "ANTHROPIC_COMPLIANCE_ACCESS_KEY")["optional"] is True


# -- intake: one fleet token pair per org -------------------------------------

@requires_helm
def test_each_fleet_org_gets_a_required_token_and_an_optional_previous():
    docs = render(*ORGS, "--set", "intake.enabled=true", "--set", "intake.fleet.orgs={prod}",
                  "--set", "secrets.intakeFleetTokens.prod.current=" + "p" * 32)
    env = env_of(pod_specs(docs)["intake"])
    ref = _secret_ref(env, "FORGD_INTAKE_FLEET_TOKEN_PROD")
    assert ref["key"] == "intake-fleet-token-prod" and "optional" not in ref
    prev = _secret_ref(env, "FORGD_INTAKE_FLEET_TOKEN_PROD_PREVIOUS")
    assert prev["key"] == "intake-fleet-token-prod-previous" and prev["optional"] is True
    assert "FORGD_INTAKE_FLEET_TOKEN" not in env


@requires_helm
def test_the_single_slot_fleet_token_is_required():
    env = env_of(pod_specs(render(*FLEET))["intake"])
    assert "optional" not in _secret_ref(env, "FORGD_INTAKE_FLEET_TOKEN")
    assert _secret_ref(env, "FORGD_INTAKE_FLEET_TOKEN_PREVIOUS")["optional"] is True


@requires_helm
def test_a_fleet_with_no_token_is_refused_unless_the_secret_is_external():
    err = render_error("--set", "intake.enabled=true", "--set", "intake.fleet.enabled=true")
    assert "secrets.intakeFleetToken" in err
    err = render_error(*ORGS, "--set", "intake.enabled=true", "--set", "intake.fleet.orgs={prod}")
    assert "secrets.intakeFleetTokens.prod.current" in err
    render(*EXISTING, "--set", "intake.enabled=true", "--set", "intake.fleet.enabled=true")
    render(*ORGS, *EXISTING, "--set", "intake.enabled=true", "--set", "intake.fleet.orgs={prod}")


# -- refusals, per role -------------------------------------------------------

ROLES = {
    "verdict": ("verdict.signingOrgs", "secrets.webhookSecrets.{}.current"),
    "ingest": ("ingest.complianceOrgs", "secrets.complianceKeys.{}"),
    "intake": ("intake.fleet.orgs", "secrets.intakeFleetTokens.{}.current"),
}
ENABLE = {"verdict": (), "ingest": (), "intake": ("--set", "intake.enabled=true")}


def _with_names(role: str, *names: str, ids: dict[str, str] | None = None) -> tuple[str, ...]:
    key, value = ROLES[role]
    ids = ids if ids is not None else {n: PROD for n in names}
    out = [*ENABLE[role], "--set", f"{key}={{{','.join(names)}}}"]
    for n, uuid in ids.items():
        out += ["--set", f"orgIds.{n}={uuid}"]
    for n in names:
        out += ["--set", f"{value.format(n)}={'t' * 32}"]
    return tuple(out)


@requires_helm
@pytest.mark.parametrize("role", ROLES)
def test_an_org_name_that_is_not_an_org_id_is_refused(role):
    err = render_error(*_with_names(role, "prod", ids={}))
    assert f"{ROLES[role][0]} names prod, which has no entry in orgIds" in err


@requires_helm
@pytest.mark.parametrize("role", ROLES)
def test_an_inline_secret_for_an_unlisted_org_is_refused(role):
    key, value = ROLES[role]
    err = render_error(*ENABLE[role], *ORGS, "--set", f"{key}={{prod}}",
                       "--set", f"{value.format('prod')}={'t' * 32}",
                       "--set", f"{value.format('dev')}={'t' * 32}")
    assert f"{value.format('dev').split('.current')[0]} has no matching entry in {key}" in err


@requires_helm
@pytest.mark.parametrize("role", ["verdict", "intake"])
def test_an_org_named_previous_collides_with_the_single_slot(role):
    err = render_error(*_with_names(role, "previous"))
    assert "collides" in err and "PREVIOUS" in err


@requires_helm
@pytest.mark.parametrize("role", ["verdict", "intake"])
def test_an_org_and_its_previous_name_collide(role):
    err = render_error(*_with_names(role, "a", "a-previous"))
    assert "collides" in err and "A_PREVIOUS" in err


@requires_helm
@pytest.mark.parametrize("role", ROLES)
def test_two_names_for_one_variable_collide(role):
    err = render_error(*_with_names(role, "a-b", "a_b"))
    assert "collides" in err and "A_B" in err


@requires_helm
def test_extra_env_cannot_set_a_per_org_credential():
    for name in ("WEBHOOK_SECRET_PROD", "ANTHROPIC_COMPLIANCE_ACCESS_KEY_PROD",
                 "FORGD_INTAKE_FLEET_TOKEN_PROD"):
        assert "names a credential the chart wires from a Secret" in render_error(
            "--set", f"extraEnv.{name}=x")


# -- the policy's commented per-org examples ----------------------------------

def test_the_shipped_policy_shows_each_per_org_form():
    policy = (REPO / "policy.yaml").read_text(encoding="utf-8")
    for line in ("#   - $WEBHOOK_SECRET_PROD", "#   - $WEBHOOK_SECRET_PROD_PREVIOUS",
                 "#   api_key: $ANTHROPIC_COMPLIANCE_ACCESS_KEY_OTHER",
                 "#    tokens: [$FORGD_INTAKE_FLEET_TOKEN_PROD, $FORGD_INTAKE_FLEET_TOKEN_PROD_PREVIOUS]",
                 "#    org: $FORGD_ORG_ID_PROD"):
        assert line in policy, line
