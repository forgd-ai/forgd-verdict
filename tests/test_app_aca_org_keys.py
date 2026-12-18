"""app-aca's org ids and per-org OTel tokens, named as app-ecs and the chart
name them: upper case, hyphens as underscores.

A token whose org has no id is refused, as the chart refuses it: the
collector cross-checks a batch's organization.id against the org's id, and
an empty id cannot make that check fire.
"""

from __future__ import annotations

import pytest
from terraform_render import Refused, Renders
from test_app_aca import requires_terraform
from test_app_aca_admins import RENDER

PROD = "00000000-0000-0000-0000-00000000000c"
EU = "00000000-0000-0000-0000-00000000000d"

# Every rendering a test below reads, refusals included, in one `terraform test`.
RENDERED = Renders("app-aca", RENDER)


def _collector(rendered: dict) -> tuple[dict, list[dict]]:
    app = rendered["azurerm_container_app.collector"]
    [template] = app["template"]
    [container] = template["container"]
    return {e["name"]: e for e in container["env"]}, app["secret"]


HYPHENATED = RENDERED.add(org_ids={"eu-west": EU}, otel_tokens={"eu-west": "t" * 32})


@requires_terraform
def test_a_hyphenated_key_is_named_with_an_underscore():
    env, secrets = _collector(RENDERED[HYPHENATED])
    assert env["FORGD_ORG_ID_EU_WEST"]["value"] == EU
    token = env["FORGD_OTEL_TOKEN_EU_WEST"]
    assert token["value"] is None and token["secret_name"] in {s["name"] for s in secrets}


TWO_TOKENS = RENDERED.add(org_ids={"prod": PROD, "eu-west": EU}, otel_tokens={"prod": "p" * 32, "eu-west": "e" * 32})


@requires_terraform
def test_two_tokens_render_two_env_entries_and_two_secrets():
    env, secrets = _collector(RENDERED[TWO_TOKENS])
    tokens = {n: e for n, e in env.items() if n.startswith("FORGD_OTEL_TOKEN_")}
    assert set(tokens) == {"FORGD_OTEL_TOKEN_PROD", "FORGD_OTEL_TOKEN_EU_WEST"}
    names = {e["secret_name"] for e in tokens.values()}
    assert len(names) == 2
    by_name = {s["name"]: s for s in secrets}
    assert names <= set(by_name)
    assert sorted(by_name[n]["value"] for n in names) == ["e" * 32, "p" * 32]


NOTHING_SET = RENDERED.add()


@requires_terraform
def test_nothing_set_renders_the_placeholder_token():
    env, secrets = _collector(RENDERED[NOTHING_SET])
    [name] = [n for n in env if n.startswith("FORGD_OTEL_TOKEN_")]
    assert name == "FORGD_OTEL_TOKEN_PRIMARY"
    [secret] = [s for s in secrets if s["name"] == env[name]["secret_name"]]
    assert secret["value"] == "placeholder-not-yet-issued"


def _bad_key(variable: str, key: str) -> str:
    values = {"org_ids": {"prod": PROD}, "otel_tokens": {"prod": "p" * 32}}
    values[variable] = {key: EU if variable == "org_ids" else "e" * 32}
    return RENDERED.add(**values)


BAD_KEYS = {(v, k): _bad_key(v, k) for v in ("org_ids", "otel_tokens") for k in ("eu west", "eu.west", "")}


@requires_terraform
@pytest.mark.parametrize("variable", ["org_ids", "otel_tokens"])
@pytest.mark.parametrize("key", ["eu west", "eu.west", ""], ids=["space", "dot", "empty"])
def test_a_bad_key_is_refused(variable, key):
    with pytest.raises(Refused, match=rf"Each {variable} key must be"):
        RENDERED[BAD_KEYS[variable, key]]


def _colliding(variable: str) -> str:
    values = {"org_ids": {"eu-west": EU}, "otel_tokens": {"eu-west": "e" * 32}}
    values[variable] = {"eu-west": EU, "EU_WEST": EU} if variable == "org_ids" \
        else {"eu-west": "e" * 32, "EU_WEST": "f" * 32}
    return RENDERED.add(**values)


COLLIDING = {v: _colliding(v) for v in ("org_ids", "otel_tokens")}


@requires_terraform
@pytest.mark.parametrize("variable", ["org_ids", "otel_tokens"])
def test_two_keys_that_collide_are_refused(variable):
    with pytest.raises(Refused, match=rf"Two {variable} keys map to the same"):
        RENDERED[COLLIDING[variable]]


@requires_terraform
@pytest.mark.parametrize(("key", "message"), [
    (RENDERED.add(org_ids=org_ids, otel_tokens={"eu-west": "e" * 32}), message) for org_ids, message in [
        ({}, r"otel_tokens\.eu-west has no non-empty org_ids entry"),
        ({"prod": PROD}, r"otel_tokens\.eu-west has no non-empty org_ids entry"),
        ({"eu-west": ""}, r"org_ids\.eu-west is not an organization UUID"),
    ]], ids=["no-orgs", "another-org", "empty-id"])
def test_a_token_without_an_org_is_refused(key, message):
    with pytest.raises(Refused, match=message):
        RENDERED[key]


THROUGH_THE_ENV_NAME = RENDERED.add(org_ids={"EU_WEST": EU}, otel_tokens={"eu-west": "e" * 32})


@requires_terraform
def test_a_token_matched_through_the_env_name_is_accepted():
    env, _ = _collector(RENDERED[THROUGH_THE_ENV_NAME])
    assert {"FORGD_ORG_ID_EU_WEST", "FORGD_OTEL_TOKEN_EU_WEST"} <= set(env)


NO_TOKEN = RENDERED.add(otel_tokens={})


@requires_terraform
def test_no_token_is_refused():
    with pytest.raises(Refused, match="otel_tokens or otel_token_secret_ids needs at least one entry"):
        RENDERED[NO_TOKEN]


NOT_UUIDS = {v: RENDERED.add(org_ids={"prod": PROD, "eu-west": v})
             for v in ("", "not-a-uuid-SENTINEL", "00000000-0000-0000-0000-00000000000")}


@requires_terraform
@pytest.mark.parametrize("value", ["", "not-a-uuid-SENTINEL", "00000000-0000-0000-0000-00000000000"],
                         ids=["empty", "word", "short"])
def test_an_org_id_that_is_not_a_uuid_is_refused(value):
    with pytest.raises(Refused, match=r"org_ids\.eu-west is not an organization UUID") as raised:
        RENDERED[NOT_UUIDS[value]]
    assert "SENTINEL" not in str(raised.value)


MIXED = "00000000-0000-4000-8000-00000000C0de"
MIXED_CASE = RENDERED.add(org_ids={"eu-west": MIXED}, otel_tokens={"eu-west": "e" * 32})


@requires_terraform
def test_a_mixed_case_org_id_is_accepted():
    env, _ = _collector(RENDERED[MIXED_CASE])
    assert env["FORGD_ORG_ID_EU_WEST"]["value"] == MIXED


# -- per-org signing secrets and Compliance Access Keys ---------------------

WH = "whsec_" + "A" * 32


def _app(rendered: dict, kind: str, name: str) -> tuple[dict, dict]:
    app = rendered[f"azurerm_{kind}.{name}"]
    [template] = app["template"]
    [container] = template["container"]
    secrets = {s["name"]: s.get("value") for s in app["secret"]}
    return {e["name"]: e.get("secret_name") for e in container["env"]}, secrets


SIGNING_AND_PREVIOUS = RENDERED.add(org_ids={"primary": PROD, "eu-west": EU}, otel_tokens={"primary": "p" * 32},
                                    webhook_secrets={"eu-west": {"current": WH, "previous": WH + "old"}})


@requires_terraform
def test_each_org_gets_its_signing_secret_and_its_previous_one():
    rendered = RENDERED[SIGNING_AND_PREVIOUS]
    env, secrets = _app(rendered, "container_app", "verdict")
    assert secrets[env["WEBHOOK_SECRET_EU_WEST"]] == WH
    assert secrets[env["WEBHOOK_SECRET_EU_WEST_PREVIOUS"]] == WH + "old"
    assert env["WEBHOOK_SECRET"] == "webhook-secret"


NO_PREVIOUS = RENDERED.add(org_ids={"primary": PROD, "eu-west": EU}, otel_tokens={"primary": "p" * 32},
                           webhook_secrets={"eu-west": {"current": WH}})


@requires_terraform
def test_an_org_without_a_previous_secret_gets_no_previous_variable():
    rendered = RENDERED[NO_PREVIOUS]
    env, _ = _app(rendered, "container_app", "verdict")
    assert "WEBHOOK_SECRET_EU_WEST" in env and "WEBHOOK_SECRET_EU_WEST_PREVIOUS" not in env


SINGLE_PREVIOUS = RENDERED.add(webhook_secret_previous=WH + "old")


@requires_terraform
def test_the_single_signing_secret_has_a_previous_slot():
    env, secrets = _app(RENDERED[SINGLE_PREVIOUS], "container_app", "verdict")
    assert secrets[env["WEBHOOK_SECRET_PREVIOUS"]] == WH + "old"
    env, _ = _app(RENDERED[NOTHING_SET], "container_app", "verdict")
    assert "WEBHOOK_SECRET_PREVIOUS" not in env


COMPLIANCE_KEY = RENDERED.add(org_ids={"primary": PROD, "eu-west": EU}, otel_tokens={"primary": "p" * 32},
                              compliance_api_keys={"eu-west": "sk-ant-api01-eu"})


@requires_terraform
def test_each_org_gets_its_compliance_key_and_no_previous():
    rendered = RENDERED[COMPLIANCE_KEY]
    env, secrets = _app(rendered, "container_app_job", "ingest")
    assert secrets[env["ANTHROPIC_COMPLIANCE_ACCESS_KEY_EU_WEST"]] == "sk-ant-api01-eu"
    assert not any(n.endswith("_PREVIOUS") for n in env if n.startswith("ANTHROPIC_"))


ORG_MAPS = {
    "webhook_secrets": lambda n: {"current": WH},
    "compliance_api_keys": lambda n: "sk-ant-api01-" + n,
}


def _with_org_map(variable: str, *names: str, ids: dict | None = None) -> dict:
    ids = ids if ids is not None else {n: PROD for n in names}
    return {"org_ids": {"primary": PROD, **ids}, "otel_tokens": {"primary": "p" * 32},
            variable: {n: ORG_MAPS[variable](n) for n in names}}


UNKNOWN_ORG = {v: RENDERED.add(**_with_org_map(v, "eu", ids={})) for v in ORG_MAPS}


@requires_terraform
@pytest.mark.parametrize("variable", ORG_MAPS)
def test_a_per_org_secret_for_a_name_not_in_org_ids_is_refused(variable):
    with pytest.raises(Refused, match=rf"{variable}\.eu has no org_ids entry"):
        RENDERED[UNKNOWN_ORG[variable]]


NAMED_PREVIOUS = RENDERED.add(**_with_org_map("webhook_secrets", "previous"))


@requires_terraform
def test_an_org_named_previous_collides_with_the_single_slot():
    with pytest.raises(Refused, match=r"collides.*_PREVIOUS"):
        RENDERED[NAMED_PREVIOUS]


ORG_AND_PREVIOUS = RENDERED.add(**_with_org_map("webhook_secrets", "a", "a-previous"))


@requires_terraform
def test_an_org_and_its_previous_name_collide():
    with pytest.raises(Refused, match=r"collides.*_A_PREVIOUS"):
        RENDERED[ORG_AND_PREVIOUS]


TWO_NAMES = {v: RENDERED.add(**_with_org_map(v, "a-b", "a_b", ids={"a-b": PROD})) for v in ORG_MAPS}


@requires_terraform
@pytest.mark.parametrize("variable", ORG_MAPS)
def test_two_names_for_one_variable_collide(variable):
    with pytest.raises(Refused, match=r"Two .* keys map to the same|collides.*_A_B"):
        RENDERED[TWO_NAMES[variable]]
