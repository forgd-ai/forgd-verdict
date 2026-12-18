"""cluster-aks with ingress = "agc": Application Gateway for Containers,
the ALB Controller's identity and grants, and the four WAF policies
(docs/design/agc.md).

Rendered with a mocked azurerm provider; nothing reaches a cloud.
"""

from __future__ import annotations

import shutil

import pytest
from terraform_render import RG, Refused, Renders, _azure

terraform = shutil.which("terraform")
pytestmark = pytest.mark.skipif(terraform is None, reason="terraform is not installed")

SUB = "/subscriptions/00000000-0000-0000-0000-000000000000"
NODES = f"{SUB}/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/snet-nodes"
AGC_SUBNET = f"{SUB}/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/snet-agc"
NODE_GROUP = f"{SUB}/resourceGroups/rg-aks-nodes"
REQUIRED = {
    "resource_group_name": "rg", "location": "centralus", "cluster_name": "aks",
    "writer_identity_id": f"{RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/writer",
    "reader_identity_id": f"{RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/reader",
    "writer_service_account": "forgd-verdict-writer",
    "reader_service_account": "forgd-verdict-reader",
    "allow_unrestricted_public_api_server": True,
}
AGC = {"ingress": "agc", "vnet_subnet_id": NODES, "agc_subnet_id": AGC_SUBNET}
ALB_CONTROLLER = "66666666-0000-0000-0000-000000000000"


def _overrides(block: str, kind: str, name: str) -> dict:
    if kind == "azurerm_kubernetes_cluster":
        return {"oidc_issuer_url": "https://issuer.example/", "node_resource_group_id": NODE_GROUP,
                "kubelet_identity": [{"object_id": "00000000-0000-0000-0000-000000000009",
                                      "client_id": "", "user_assigned_identity_id": ""}]}
    if kind == "azurerm_user_assigned_identity" and name == "alb_controller":
        return {"id": f"{RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/alb",
                "principal_id": ALB_CONTROLLER, "client_id": "66666666-1111-1111-1111-111111111111",
                "tenant_id": "00000000-0000-0000-0000-000000000000"}
    if kind == "azurerm_application_load_balancer":
        return {"id": f"{RG}/providers/Microsoft.ServiceNetworking/trafficControllers/aks-agc"}
    if kind == "azurerm_web_application_firewall_policy":
        return {"id": f"{RG}/providers/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/{name}"}
    return _azure(block, kind, name)


CONFIG = {"providers": ["azurerm"], "mock_data": {}, "overrides": _overrides}
# Every rendering a test below reads, in one `terraform test`.
RENDERED = Renders("cluster-aks", REQUIRED, **CONFIG)
DEFAULT = RENDERED.add()
WITH_AGC = RENDERED.add(**AGC)
EVERY_RULE = RENDERED.add(**AGC, hook_source_ranges=["203.0.113.0/24"], connector_source_ranges=["198.51.100.0/24"],
                         api_rate_limit_per_minute=6000)


def _refused(key: str, match: str) -> None:
    with pytest.raises(Refused, match=match):
        RENDERED[key]


def _each(variants: list, **common) -> list:
    """A parameter per variant, `(key, *rest)`: the key of the case `common`
    with the variant's first item over it, added at import."""
    return [(RENDERED.add(**common, **v[0]), *v[1:]) for v in variants]


def _one(rendered: dict, address: str) -> dict:
    """The single instance of a counted resource."""
    [instance] = rendered[address]
    return instance


def _present(rendered: dict, address: str) -> bool:
    return bool(rendered.get(address))


def _custom_rules(policy: dict) -> list[dict]:
    return sorted(policy.get("custom_rules") or [], key=lambda r: r["priority"])


def _rule_sets(policy: dict) -> list[tuple[str, str]]:
    [managed] = policy["managed_rules"]
    return [(s["type"], s["version"]) for s in managed["managed_rule_set"]]


def test_the_default_is_still_the_app_routing_add_on_and_no_agc():
    rendered = RENDERED[DEFAULT]
    assert rendered["azurerm_kubernetes_cluster.this"]["web_app_routing"]
    agc = [k for k in rendered if k.startswith(("azurerm_application_load_balancer", "azurerm_web_application_firewall_policy"))]
    assert agc and not any(_present(rendered, k) for k in agc), agc


NO_APP_ROUTING = RENDERED.add(app_routing_enabled=False)


def test_app_routing_enabled_false_still_means_no_add_on():
    rendered = RENDERED[NO_APP_ROUTING]
    assert not rendered["azurerm_kubernetes_cluster.this"].get("web_app_routing")


def test_agc_replaces_the_add_on_with_agc_on_the_given_subnet():
    rendered = RENDERED[WITH_AGC]
    assert not rendered["azurerm_kubernetes_cluster.this"].get("web_app_routing")
    assert _one(rendered, "azurerm_application_load_balancer.this")
    assert _one(rendered, "azurerm_application_load_balancer_frontend.this")
    assert _one(rendered, "azurerm_application_load_balancer_subnet_association.this")["subnet_id"] == AGC_SUBNET


def test_the_controller_federates_to_its_service_account():
    rendered = RENDERED[WITH_AGC]
    credential = _one(rendered, "azurerm_federated_identity_credential.alb_controller")
    assert credential["subject"] == "system:serviceaccount:azure-alb-system:alb-controller-sa"
    assert credential["issuer"] == "https://issuer.example/"


def test_the_controller_gets_exactly_the_three_documented_grants():
    rendered = RENDERED[WITH_AGC]
    grants = {(r["role_definition_name"], r["scope"]) for k, v in rendered.items()
              if k.startswith("azurerm_role_assignment.") for r in (v if isinstance(v, list) else [v])
              if r["principal_id"] == ALB_CONTROLLER}
    assert grants == {
        ("AppGw for Containers Configuration Manager", RG),
        ("Network Contributor", AGC_SUBNET),
        ("Reader", NODE_GROUP),
    }


NO_NODE_READER = RENDERED.add(**AGC, grant_alb_controller_node_reader=False)


def test_the_node_reader_grant_can_be_left_to_someone_else():
    rendered = RENDERED[NO_NODE_READER]
    assert not _present(rendered, "azurerm_role_assignment.alb_controller_reads_nodes")
    assert _present(rendered, "azurerm_role_assignment.alb_controller_configures_agc")


def test_the_protected_policy_runs_drs_and_bot_manager_on_bodies():
    policy = _one(RENDERED[WITH_AGC], "azurerm_web_application_firewall_policy.protected")
    [settings] = policy["policy_settings"]
    assert settings["mode"] == "Prevention" and settings["request_body_check"] is True
    assert _rule_sets(policy) == [("Microsoft_DefaultRuleSet", "2.1"), ("Microsoft_BotManagerRuleSet", "1.1")]
    assert _custom_rules(policy) == []


def _exclusions(policy: dict) -> list[tuple[str, str, str]]:
    [managed] = policy["managed_rules"]
    return sorted((e["match_variable"], e["selector_match_operator"], e["selector"])
                  for e in managed.get("exclusion", []))


def test_the_protected_policy_skips_the_session_cookie_and_the_oidc_callback():
    """DRS 2.1 blocked a signed-in browser on oauth2-proxy's encrypted
    cookie: random bytes trip it on some sessions and not others."""
    policy = _one(RENDERED[WITH_AGC], "azurerm_web_application_firewall_policy.protected")
    assert _exclusions(policy) == [
        ("RequestArgNames", "Equals", "code"),
        ("RequestArgNames", "Equals", "state"),
        ("RequestCookieNames", "StartsWith", "_oauth2_proxy"),
    ]


OWN_EXCLUSIONS = RENDERED.add(**AGC, protected_waf_excluded_cookies=["_sess"], protected_waf_excluded_args=[])


def test_the_protected_policy_exclusions_follow_the_variables():
    policy = _one(RENDERED[OWN_EXCLUSIONS],
                  "azurerm_web_application_firewall_policy.protected")
    assert _exclusions(policy) == [("RequestCookieNames", "StartsWith", "_sess")]


BAD_COOKIE = RENDERED.add(**AGC, protected_waf_excluded_cookies=["a b"])


def test_a_cookie_exclusion_must_be_a_cookie_name():
    _refused(BAD_COOKIE, "protected_waf_excluded_cookies holds cookie names")


@pytest.mark.parametrize("name", ["api", "connector", "hook"])
def test_api_connector_and_hook_end_in_an_allow_so_managed_rules_never_run(name):
    """With endpoint_waf_managed_rules off. The provider requires a managed
    rule set; a request a custom rule allows is not evaluated by it."""
    policy = _one(RENDERED[EVERY_RULE], f"azurerm_web_application_firewall_policy.{name}")
    [settings] = policy["policy_settings"]
    assert settings["mode"] == "Prevention"
    assert settings["request_body_check"] is False and settings["request_body_enforcement"] is False
    rules = _custom_rules(policy)
    last = rules[-1]
    assert (last["action"], last["rule_type"]) == ("Allow", "MatchRule")
    [condition] = last["match_conditions"]
    assert condition["match_variables"][0]["variable_name"] == "RequestUri"
    assert (condition["operator"], condition["match_values"]) == ("BeginsWith", ["/"])
    assert all(r["action"] != "Allow" for r in rules[:-1])


def test_with_no_ranges_or_limit_api_connector_and_hook_allow_everything():
    rendered = RENDERED[WITH_AGC]
    for name in ("api", "connector", "hook"):
        rules = _custom_rules(_one(rendered, f"azurerm_web_application_firewall_policy.{name}"))
        assert [r["name"] for r in rules] == ["AllowRest"], name


HOOK_RANGES = RENDERED.add(**AGC, hook_source_ranges=["203.0.113.0/24"])


def test_hook_source_ranges_cover_the_whole_hook_policy_and_nothing_else():
    """The hook route has a policy of its own, so the rule matches no path:
    whatever the Gateway routes to /hook is what the ranges apply to."""
    ranges = ["203.0.113.0/24"]
    rendered = RENDERED[HOOK_RANGES]
    block = _custom_rules(_one(rendered, "azurerm_web_application_firewall_policy.hook"))[0]
    assert (block["name"], block["action"]) == ("HookSourceRanges", "Block")
    [condition] = block["match_conditions"]
    assert condition["match_variables"][0]["variable_name"] == "RemoteAddr"
    assert condition["operator"] == "IPMatch"
    assert condition["negation_condition"] is True
    assert condition["match_values"] == ranges
    for name in ("api", "connector", "protected"):
        rules = _custom_rules(_one(rendered, f"azurerm_web_application_firewall_policy.{name}"))
        assert "HookSourceRanges" not in [r["name"] for r in rules], name


HOOK_RANGES_AND_LIMIT = RENDERED.add(**AGC, hook_source_ranges=["203.0.113.0/24"], api_rate_limit_per_minute=6000)


def test_every_rule_on_keeps_blocks_before_the_allow():
    rendered = RENDERED[HOOK_RANGES_AND_LIMIT]
    hook = _custom_rules(_one(rendered, "azurerm_web_application_firewall_policy.hook"))
    assert [(r["name"], r["priority"], r["action"]) for r in hook] == [
        ("HookSourceRanges", 10, "Block"), ("RateLimit", 20, "Block"), ("AllowRest", 100, "Allow")]
    api = _custom_rules(_one(rendered, "azurerm_web_application_firewall_policy.api"))
    assert [(r["name"], r["priority"], r["action"]) for r in api] == [
        ("RateLimit", 20, "Block"), ("AllowRest", 100, "Allow")]


CONNECTOR_RANGES = RENDERED.add(**AGC, connector_source_ranges=["198.51.100.0/24"])


def test_connector_source_ranges_block_other_addresses():
    ranges = ["198.51.100.0/24"]
    policy = _one(RENDERED[CONNECTOR_RANGES],
                  "azurerm_web_application_firewall_policy.connector")
    block = _custom_rules(policy)[0]
    assert (block["name"], block["action"]) == ("ConnectorSourceRanges", "Block")
    [condition] = block["match_conditions"]
    assert condition["negation_condition"] is True and condition["match_values"] == ranges


RATE_LIMIT = RENDERED.add(**AGC, api_rate_limit_per_minute=6000)


@pytest.mark.parametrize("name", ["api", "hook"])
def test_the_rate_limit_is_off_unless_set(name):
    names = [r["name"] for r in _custom_rules(
        _one(RENDERED[WITH_AGC], f"azurerm_web_application_firewall_policy.{name}"))]
    assert "RateLimit" not in names
    rules = _custom_rules(_one(RENDERED[RATE_LIMIT],
                               f"azurerm_web_application_firewall_policy.{name}"))
    [limit] = [r for r in rules if r["name"] == "RateLimit"]
    assert (limit["rule_type"], limit["rate_limit_threshold"], limit["group_rate_limit_by"]) == \
        ("RateLimitRule", 6000, "ClientAddr")


ENDPOINTS = ("api", "connector", "hook")
WORKSPACE = f"{RG}/providers/Microsoft.OperationalInsights/workspaces/law"


MANAGED = {mode: RENDERED.add(**AGC, endpoint_waf_managed_rules=mode) for mode in ("Detection", "Prevention")}


@pytest.mark.parametrize("mode", ["Detection", "Prevention"])
def test_endpoint_managed_rules_drop_the_allow_and_inspect_bodies(mode):
    """With the final Allow gone, DRS evaluates every request the custom
    rules do not block, bodies included."""
    rendered = RENDERED[MANAGED[mode]]
    for name in ENDPOINTS:
        policy = _one(rendered, f"azurerm_web_application_firewall_policy.{name}")
        [settings] = policy["policy_settings"]
        assert settings["mode"] == mode, name
        assert settings["request_body_check"] is True, name
        assert settings["request_body_enforcement"] is False, name
        assert settings["request_body_inspect_limit_in_kb"] == 2000, name
        [scrub] = settings["log_scrubbing"]
        assert scrub["enabled"] is True, name
        assert sorted(r["match_variable"] for r in scrub["rule"]) == sorted(
            ["RequestArgNames", "RequestPostArgNames", "RequestJSONArgNames",
             "RequestHeaderNames", "RequestCookieNames"]), name
        assert {r["selector_match_operator"] for r in scrub["rule"]} == {"EqualsAny"}, name
        assert "AllowRest" not in [r["name"] for r in _custom_rules(policy)], name
        assert _rule_sets(policy) == [("Microsoft_DefaultRuleSet", "2.1")], name
    protected = _one(rendered, "azurerm_web_application_firewall_policy.protected")
    assert protected["policy_settings"][0]["mode"] == "Prevention"


def test_endpoint_managed_rules_default_off_leaves_the_policies_as_they_were():
    rendered = RENDERED[WITH_AGC]
    for name in ENDPOINTS:
        policy = _one(rendered, f"azurerm_web_application_firewall_policy.{name}")
        [settings] = policy["policy_settings"]
        assert (settings["mode"], settings["request_body_check"],
                settings["request_body_inspect_limit_in_kb"]) == ("Prevention", False, 128), name
        assert not settings.get("log_scrubbing"), name
        assert not policy["managed_rules"][0].get("rule_group_override"), name
        assert _exclusions(policy) == [], name


PREVENTION_BLOCKING = RENDERED.add(**AGC, endpoint_waf_managed_rules="Prevention", hook_source_ranges=["160.79.104.0/21"],
                                    api_rate_limit_per_minute=6000, connector_source_ranges=["198.51.100.0/24"])


def test_prevention_keeps_the_source_ranges_and_rate_limit_blocking():
    rendered = RENDERED[PREVENTION_BLOCKING]
    hook = _custom_rules(_one(rendered, "azurerm_web_application_firewall_policy.hook"))
    assert [(r["name"], r["action"]) for r in hook] == [("HookSourceRanges", "Block"), ("RateLimit", "Block")]
    connector = _custom_rules(_one(rendered, "azurerm_web_application_firewall_policy.connector"))
    assert [(r["name"], r["action"]) for r in connector] == [("ConnectorSourceRanges", "Block")]


@pytest.mark.parametrize(("key",), _each([({"hook_source_ranges": ["160.79.104.0/21"]},),
                                          ({"connector_source_ranges": ["198.51.100.0/24"]},),
                                          ({"api_rate_limit_per_minute": 6000},)],
                                         **AGC, endpoint_waf_managed_rules="Detection"),
                         ids=["hook-ranges", "connector-ranges", "rate-limit"])
def test_detection_with_blocking_custom_rules_is_refused(key):
    """Detection is policy-wide: the custom rules would only log."""
    _refused(key, "only log")


def _modes(rendered) -> dict:
    return {name: _one(rendered, f"azurerm_web_application_firewall_policy.{name}")["policy_settings"][0]["mode"]
            for name in ENDPOINTS}


HOOK_OUT_OF_DETECTION = RENDERED.add(**AGC, endpoint_waf_managed_rules="Detection", endpoint_waf_modes={"hook": "Prevention"})


def test_endpoint_waf_modes_moves_one_policy_out_of_the_shared_mode():
    rendered = RENDERED[HOOK_OUT_OF_DETECTION]
    assert _modes(rendered) == {"api": "Detection", "connector": "Detection", "hook": "Prevention"}
    for name in ENDPOINTS:
        policy = _one(rendered, f"azurerm_web_application_firewall_policy.{name}")
        assert policy["policy_settings"][0]["request_body_check"] is True, name
        assert "AllowRest" not in [r["name"] for r in _custom_rules(policy)], name


CONNECTOR_IN_DETECTION = RENDERED.add(**AGC, endpoint_waf_managed_rules="Prevention", endpoint_waf_modes={"connector": "Detection"})


def test_endpoint_waf_modes_can_hold_one_policy_in_detection():
    rendered = RENDERED[CONNECTOR_IN_DETECTION]
    assert _modes(rendered) == {"api": "Prevention", "connector": "Detection", "hook": "Prevention"}


HOOK_BLOCKS_WHILE_OTHERS_SOAK = RENDERED.add(**AGC, endpoint_waf_managed_rules="Detection", endpoint_waf_modes={"hook": "Prevention"},
                                              hook_source_ranges=["160.79.104.0/21"])


def test_a_policy_in_prevention_may_block_while_the_others_soak():
    rendered = RENDERED[HOOK_BLOCKS_WHILE_OTHERS_SOAK]
    hook = _custom_rules(_one(rendered, "azurerm_web_application_firewall_policy.hook"))
    assert [(r["name"], r["action"]) for r in hook] == [("HookSourceRanges", "Block")]


@pytest.mark.parametrize(("key",), _each([
    ({"endpoint_waf_modes": {"hook": "Prevention"}, "connector_source_ranges": ["198.51.100.0/24"]},),
    ({"endpoint_waf_modes": {"connector": "Prevention"}, "hook_source_ranges": ["160.79.104.0/21"]},),
    ({"endpoint_waf_modes": {"hook": "Prevention"}, "api_rate_limit_per_minute": 6000},),
    ({"endpoint_waf_modes": {"api": "Prevention"}, "api_rate_limit_per_minute": 6000},),
], **AGC, endpoint_waf_managed_rules="Detection"),
    ids=["connector-ranges", "hook-ranges", "limit-on-api", "limit-on-hook"])
def test_a_blocking_rule_on_a_policy_left_in_detection_is_refused(key):
    """The rate limit is on both the hook and api policies."""
    _refused(key, "only log")


LIMIT_IN_PREVENTION = RENDERED.add(**AGC, endpoint_waf_managed_rules="Detection",
                                    endpoint_waf_modes={"hook": "Prevention", "api": "Prevention"},
                                    api_rate_limit_per_minute=6000)


def test_the_rate_limit_blocks_with_hook_and_api_in_prevention():
    rendered = RENDERED[LIMIT_IN_PREVENTION]
    for name in ("hook", "api"):
        rules = _custom_rules(_one(rendered, f"azurerm_web_application_firewall_policy.{name}"))
        assert ("RateLimit", "Block") in [(r["name"], r["action"]) for r in rules], name


@pytest.mark.parametrize("key,match", _each([
    ({"endpoint_waf_managed_rules": "Detection", "endpoint_waf_modes": {"protected": "Prevention"}},
     "keyed hook, api or connector"),
    ({"endpoint_waf_managed_rules": "Detection", "endpoint_waf_modes": {"hook": "off"}},
     "values are"),
    ({"endpoint_waf_modes": {"hook": "Prevention"}}, "needs endpoint_waf_managed_rules on"),
    ({"endpoint_waf_managed_rules": "on"}, "endpoint_waf_managed_rules is"),
], **AGC), ids=["protected", "off", "without-managed-rules", "unknown-mode"])
def test_bad_endpoint_waf_modes_are_refused(key, match):
    _refused(key, match)


HOOK_ARGUMENTS = [("RequestArgKeys", "EqualsAny", "*"), ("RequestArgValues", "EqualsAny", "*")]


@pytest.mark.parametrize("mode", ["Detection", "Prevention"])
def test_with_managed_rules_the_hook_policy_skips_every_body_argument(mode):
    """Prompt text and the session_id key score over the threshold."""
    rendered = RENDERED[MANAGED[mode]]
    assert _exclusions(_one(rendered, "azurerm_web_application_firewall_policy.hook")) == HOOK_ARGUMENTS
    for name in ("api", "connector"):
        assert _exclusions(_one(rendered, f"azurerm_web_application_firewall_policy.{name}")) == [], name


REPEATED_HOOK_EXCLUSION = RENDERED.add(**AGC, endpoint_waf_managed_rules="Detection", endpoint_waf_exclusions={"hook": [
    {"match_variable": "RequestArgKeys", "selector": "*", "selector_match_operator": "EqualsAny"}]})


def test_a_hook_exclusion_the_module_already_makes_is_not_repeated():
    rendered = RENDERED[REPEATED_HOOK_EXCLUSION]
    assert _exclusions(_one(rendered, "azurerm_web_application_firewall_policy.hook")) == HOOK_ARGUMENTS


HOOK_HEADER_EXCLUSION = RENDERED.add(**AGC, endpoint_waf_managed_rules="Detection", endpoint_waf_exclusions={"hook": [
    {"match_variable": "RequestHeaderNames", "selector": "x-trace", "selector_match_operator": "Equals"}]})


def test_endpoint_exclusions_reach_only_their_policy():
    rendered = RENDERED[HOOK_HEADER_EXCLUSION]
    hook = _one(rendered, "azurerm_web_application_firewall_policy.hook")
    assert _exclusions(hook) == [*HOOK_ARGUMENTS, ("RequestHeaderNames", "Equals", "x-trace")]
    for name in ("api", "connector"):
        assert _exclusions(_one(rendered, f"azurerm_web_application_firewall_policy.{name}")) == [], name


@pytest.mark.parametrize("key,match", _each([({"endpoint_waf_exclusions": e}, m) for e, m in [
    ({"protected": []}, "keyed hook, api or connector"),
    ({"hook": [{"match_variable": "RequestBody", "selector": "x", "selector_match_operator": "Equals"}]},
     "match_variable"),
    ({"hook": [{"match_variable": "RequestArgNames", "selector": "x", "selector_match_operator": "Regex"}]},
     "selector_match_operator"),
    ({"hook": [{"match_variable": "RequestArgNames", "selector": "", "selector_match_operator": "Equals"}]},
     "a selector"),
    ({"hook": [{"match_variable": "RequestArgNames", "selector": "prompt", "selector_match_operator": "EqualsAny"}]},
     "EqualsAny"),
    ({"hook": [{"match_variable": "RequestArgNames", "selector": "*", "selector_match_operator": "Equals"}]},
     "EqualsAny"),
]], **AGC))
def test_a_malformed_endpoint_exclusion_is_refused(key, match):
    _refused(key, match)


API_RULE_OVERRIDES = RENDERED.add(**AGC, endpoint_waf_managed_rules="Detection", endpoint_waf_rule_overrides={"api": [
    {"rule_group_name": "PROTOCOL-ENFORCEMENT", "rule_id": "920420", "action": "Log"},
    {"rule_group_name": "PROTOCOL-ENFORCEMENT", "rule_id": "920320", "action": "Disabled"},
    {"rule_group_name": "General", "rule_id": "200002", "action": "Log"},
]})


def test_rule_overrides_reach_only_their_policy_grouped_by_rule_group():
    """920420 judges the content type, which no exclusion can skip."""
    rendered = RENDERED[API_RULE_OVERRIDES]
    [managed] = _one(rendered, "azurerm_web_application_firewall_policy.api")["managed_rules"]
    groups = {g["rule_group_name"]: sorted((r["id"], r["enabled"], r.get("action")) for r in g["rule"])
              for g in managed["managed_rule_set"][0]["rule_group_override"]}
    assert groups == {
        "PROTOCOL-ENFORCEMENT": [("920320", False, None), ("920420", True, "Log")],
        "General": [("200002", True, "Log")],
    }
    for name in ("hook", "connector"):
        [m] = _one(rendered, f"azurerm_web_application_firewall_policy.{name}")["managed_rules"]
        assert not m["managed_rule_set"][0].get("rule_group_override"), name


@pytest.mark.parametrize("key,match", _each([
    ({"endpoint_waf_rule_overrides": {"protected": []}}, "keyed hook, api or connector"),
    ({"endpoint_waf_rule_overrides": {"api": [{"rule_group_name": "G", "rule_id": "920420", "action": "Allow"}]}},
     "an action of"),
    ({"endpoint_waf_rule_overrides": {"api": [{"rule_group_name": "G", "rule_id": "abc", "action": "Log"}]}},
     "numeric rule_id"),
], **AGC), ids=["protected", "allow", "rule-id"])
def test_a_malformed_rule_override_is_refused(key, match):
    _refused(key, match)


AGC_LOGS = RENDERED.add(**AGC, agc_log_analytics_workspace_id=WORKSPACE)


def test_agc_logs_go_to_the_workspace_when_one_is_given():
    assert not _present(RENDERED[WITH_AGC], "azurerm_monitor_diagnostic_setting.agc")
    setting = _one(RENDERED[AGC_LOGS],
                   "azurerm_monitor_diagnostic_setting.agc")
    assert setting["log_analytics_workspace_id"] == WORKSPACE
    assert setting["target_resource_id"].endswith("/trafficControllers/aks-agc")
    assert [log["category_group"] for log in setting["enabled_log"]] == ["allLogs"]


LOGS_WITHOUT_AGC = RENDERED.add(agc_log_analytics_workspace_id=WORKSPACE)


def test_no_agc_logs_without_agc():
    assert not _present(RENDERED[LOGS_WITHOUT_AGC],
                        "azurerm_monitor_diagnostic_setting.agc")


def test_each_waf_policy_has_a_security_policy_on_the_agc():
    rendered = RENDERED[WITH_AGC]
    policies = rendered["azurerm_application_load_balancer_security_policy.waf"]
    assert sorted(policies) == ["api", "connector", "hook", "protected"]
    for name, policy in policies.items():
        assert policy["web_application_firewall_policy_id"].endswith(f"/{name}"), name


@pytest.mark.parametrize("key,match", _each([
    ({"ingress": "agc", "vnet_subnet_id": NODES}, "needs vnet_subnet_id and agc_subnet_id"),
    ({"agc_subnet_id": AGC_SUBNET}, "agc_subnet_id is only for"),
    ({"ingress": "app_routing", "app_routing_enabled": True}, "not app_routing_enabled as well"),
    ({"ingress": "agc", "vnet_subnet_id": NODES, "agc_subnet_id": NODES}, "agc_subnet_id is the nodes' subnet"),
    ({**AGC, "agc_subnet_id": "snet-agc"}, "agc_subnet_id must be a subnet's resource id"),
]), ids=["one-subnet", "subnet-without-agc", "app-routing-twice", "nodes-subnet", "not-a-subnet-id"])
def test_inconsistent_ingress_settings_are_refused(key, match):
    _refused(key, match)


@pytest.mark.parametrize(("key",), _each([({"kubernetes_version": v},) for v in ("1.31", "1.31.4")], **AGC),
                         ids=["1.31", "1.31.4"])
def test_agc_refuses_kubernetes_older_than_1_32(key):
    _refused(key, "1.32 or later")


@pytest.mark.parametrize(("key",), _each([({"kubernetes_version": v},) for v in ("1.x", "1.32.foo", "2.0", "v1.35")]),
                         ids=["1.x", "1.32.foo", "2.0", "v1.35"])
def test_a_malformed_kubernetes_version_is_refused(key):
    _refused(key, "kubernetes_version is MAJOR.MINOR")


VERSIONS = {v: RENDERED.add(**AGC, kubernetes_version=v) for v in ("1.32", "1.35.7")}


@pytest.mark.parametrize("version", ["1.32", "1.35.7"])
def test_agc_accepts_kubernetes_1_32_and_later(version):
    assert RENDERED[VERSIONS[version]]["azurerm_kubernetes_cluster.this"]


NODE_GROUP_NAMED = RENDERED.add(**AGC, node_resource_group="rg-aks-nodes")


def test_the_node_resource_group_name_reaches_the_cluster():
    cluster = RENDERED[NODE_GROUP_NAMED]["azurerm_kubernetes_cluster.this"]
    assert cluster["node_resource_group"] == "rg-aks-nodes"


def test_no_custom_rule_pairs_remote_addr_with_the_any_operator():
    """Application Gateway refuses it ("does not support match variable
    'RemoteAddr'"): Any is for variables that take a selector. The lab's
    first apply failed on it in every policy that had one."""
    rendered = RENDERED[EVERY_RULE]
    for name in ("protected", "connector", "hook", "api"):
        for rule in _custom_rules(_one(rendered, f"azurerm_web_application_firewall_policy.{name}")):
            for condition in rule["match_conditions"]:
                variables = {v["variable_name"] for v in condition["match_variables"]}
                if condition["operator"] == "Any":
                    assert variables.isdisjoint({"RemoteAddr", "RequestMethod", "RequestUri"}), (name, rule["name"])
                if condition["operator"] == "IPMatch":
                    assert variables == {"RemoteAddr"}, (name, rule["name"])


def test_without_a_registry_there_is_no_pull_grant():
    """With grant_registry_pull = true and a registry made in the same apply,
    test_cluster_aks_plan_time.py plans the grant with the id unknown."""
    assert not _present(RENDERED[WITH_AGC], "azurerm_role_assignment.kubelet_pulls_images")
