"""A fleet OTel exporter token: one bearer valid for a set of orgs, for an
`otel.orgs[]` entry with `ids:` instead of `id:`. The deployment layers wire
it as FORGD_OTEL_TOKEN_<FLEET>, named from a non-secret map of the fleet's
org names, and refuse a fleet whose orgs are not all configured org ids:
the collector can only bound a fleet token to orgs it has ids for."""

from __future__ import annotations

import json

import pytest
import test_app_aca_admins as aca
import test_app_cloudrun as cloudrun
import test_app_ecs as ecs
from terraform_render import Renders
from test_app_aca import requires_terraform
from test_helm_chart import env_of, helm, pod_specs, render, render_error

requires_helm = pytest.mark.skipif(helm is None, reason="helm is not installed")

PROD = "00000000-0000-0000-0000-00000000000a"
DEV = "00000000-0000-0000-0000-00000000000b"
TOKEN = "t" * 32


# -- Helm ---------------------------------------------------------------------

HELM_ORGS = ("--set", f"orgIds.prod={PROD}", "--set", f"orgIds.dev={DEV}")


def _helm_fleet(*members: str) -> tuple[str, ...]:
    return ("--set", f"otelFleets.laptops={{{','.join(members)}}}")


@requires_helm
def test_a_helm_fleet_token_renders_one_variable_for_its_orgs():
    docs = render(*HELM_ORGS, *_helm_fleet("prod", "dev"),
                  "--set", f"secrets.otelTokens.laptops={TOKEN}")
    env = env_of(pod_specs(docs)["collector"])
    ref = env["FORGD_OTEL_TOKEN_LAPTOPS"]["valueFrom"]["secretKeyRef"]
    assert ref["key"] == "otel-token-laptops" and ref["optional"] is True
    assert {"FORGD_ORG_ID_PROD", "FORGD_ORG_ID_DEV"} <= set(env)
    [secret] = [d for d in docs if d["kind"] == "Secret"]
    assert secret["stringData"]["otel-token-laptops"] == TOKEN


@requires_helm
def test_a_helm_fleet_on_an_existing_secret_needs_no_token_value():
    docs = render(*HELM_ORGS, *_helm_fleet("prod", "dev"),
                  "--set", "secrets.existingSecret=forgd-from-vault")
    env = env_of(pod_specs(docs)["collector"])
    assert env["FORGD_OTEL_TOKEN_LAPTOPS"]["valueFrom"]["secretKeyRef"]["name"] == "forgd-from-vault"


@requires_helm
@pytest.mark.parametrize(("extra", "message"), [
    (_helm_fleet("prod", "eu"), "otelFleets.laptops names eu, which has no entry in orgIds"),
    (_helm_fleet("prod", PROD), "otelFleets.laptops lists an org id"),
    (("--set", "otelFleets.prod={dev}"), "otelFleets.prod has the name of an orgIds entry"),
    (("--set", "otelFleets.laptops=null", "--set", "otelFleets.laptops={}"), "otelFleets.laptops names no org"),
], ids=["unknown-org", "uuid-literal", "named-like-an-org", "empty"])
def test_a_helm_fleet_not_bound_to_configured_orgs_is_refused(extra, message):
    assert message in render_error(*HELM_ORGS, *extra)


@requires_helm
def test_a_helm_token_for_neither_an_org_nor_a_fleet_is_still_refused():
    err = render_error(*HELM_ORGS, "--set", f"secrets.otelTokens.laptops={TOKEN}")
    assert "secrets.otelTokens.laptops has no matching entry in orgIds or otelFleets" in err


# -- the Terraform modules ----------------------------------------------------

def _aca(rendered: dict) -> set[str]:
    [template] = rendered["azurerm_container_app.collector"]["template"]
    [container] = template["container"]
    return {e["name"] for e in container["env"]}


def _cloudrun(rendered: dict) -> set[str]:
    [template] = rendered["google_cloud_run_v2_service.collector"]["template"]
    [container] = template["containers"]
    return {e["name"] for e in container["env"]}


def _ecs(rendered: dict) -> set[str]:
    [container] = json.loads(rendered["aws_ecs_task_definition.collector"]["container_definitions"])
    return {s["name"] for s in container["secrets"]} | {e["name"] for e in container["environment"]}


# Every rendering a test below reads: one `terraform test` per module.
MODULES = {
    "app-aca": (Renders("app-aca", aca.RENDER), _aca, "otel_tokens", lambda name: TOKEN),
    "app-cloudrun": (Renders("app-cloudrun", cloudrun.REQUIRED), _cloudrun, "otel_token_secret_ids",
                     lambda name: f"projects/p/secrets/otel-{name}"),
    "app-ecs": (Renders("app-ecs", ecs.REQUIRED), _ecs, "otel_token_secret_arns",
                lambda name: f"arn:aws:secretsmanager:us-east-1:123456789012:secret:otel-{name}-AbCdEf"),
}


def _module(module, tokens, fleets, org_ids=None) -> str:
    """The key, in the module's Renders, of the case with these tokens and fleets."""
    renders, _, var, value = MODULES[module]
    return renders.add(org_ids=org_ids if org_ids is not None else {"prod": PROD, "dev": DEV},
                       **{var: {n: value(n) for n in tokens}}, otel_fleets=fleets)


def _names(module, key: str) -> set[str]:
    renders, names, _, _ = MODULES[module]
    return names(renders[key])


@requires_terraform
@pytest.mark.parametrize(("module", "key"), [
    pytest.param(m, _module(m, ["prod", "laptops"], {"laptops": ["prod", "dev"]}), id=m) for m in MODULES])
def test_a_module_fleet_token_renders_one_variable_for_its_orgs(module, key):
    names = _names(module, key)
    assert {"FORGD_OTEL_TOKEN_LAPTOPS", "FORGD_OTEL_TOKEN_PROD",
            "FORGD_ORG_ID_PROD", "FORGD_ORG_ID_DEV"} <= names


UNBOUND = [
    ("unknown-org", ["laptops"], {"laptops": ["prod", "eu"]},
     "otel_fleets.laptops names eu, which has no non-empty org_ids entry"),
    ("uuid-literal", ["laptops"], {"laptops": [PROD]}, "otel_fleets.laptops lists an org id"),
    ("no-token", ["prod"], {"laptops": ["prod"]}, "otel_fleets.laptops has no token in"),
    ("named-like-an-org", ["prod"], {"prod": ["dev"]}, "otel_fleets.prod has the name of an org_ids entry"),
    ("empty", ["laptops"], {"laptops": []}, "otel_fleets.laptops names no org"),
]


@requires_terraform
@pytest.mark.parametrize(("module", "key", "message"), [
    pytest.param(m, _module(m, tokens, fleets), message, id=f"{case}-{m}")
    for m in MODULES for case, tokens, fleets, message in UNBOUND])
def test_a_module_fleet_not_bound_to_configured_orgs_is_refused(module, key, message):
    with pytest.raises(AssertionError, match=message):
        _names(module, key)


@requires_terraform
@pytest.mark.parametrize(("module", "key"), [pytest.param(m, _module(m, ["laptops"], {}), id=m) for m in MODULES])
def test_a_module_token_for_neither_an_org_nor_a_fleet_is_still_refused(module, key):
    with pytest.raises(AssertionError, match=r"\.laptops has no non-empty org_ids entry"):
        _names(module, key)
