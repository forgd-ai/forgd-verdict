"""cluster-aks's API server: private by default, never open to every address
without saying so, and reached through Entra rather than local accounts.

The renders are of examples/aks, so they also check that the example passes
each setting through to the module.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest
import terraform_render as tr
import test_cluster_connector as conn

terraform = shutil.which("terraform")
requires_terraform = pytest.mark.skipif(terraform is None, reason="terraform is not installed")

STACK_REQUIRED = {
    "subscription_id": "00000000-0000-0000-0000-000000000000",
    "resource_group_name": "rg-aks",
    "storage_account_name": "forgdfindingsaks",
}
PUBLIC_UNRESTRICTED = "admits every address"
PRIVATE_WITH_RANGES = "applies only to a public API server"
WORLD_OPEN = "may not contain a /0"


STACKS = tr.Stacks("cluster-aks", STACK_REQUIRED)
EVALS = tr.Evaluations("cluster-aks")


def _stack(key: str) -> dict:
    return STACKS[key]["module.cluster"]["render"]


def _cluster(key: str) -> dict:
    return _stack(key)["azurerm_kubernetes_cluster.this"]


def _refusal(key: str) -> str:
    errors = STACKS.refused(key)
    assert errors is not None, "terraform accepted it"
    return " ".join(errors.split())


def _module_variables(**variables) -> str:
    """The key in EVALS of cluster-aks's variables.tf alone, which runs its
    validations and nothing else."""
    return EVALS.add({"variables.tf": (conn.AKS / "variables.tf").read_text(encoding="utf-8")},
                     **{**conn.AKS_REQUIRED, **variables})


def _variables_refused(key: str) -> str | None:
    errors = EVALS.refused(key)
    return None if errors is None else " ".join(errors.split())


DEFAULTS = STACKS.add()


@requires_terraform
def test_the_defaults_render_the_standard_tier():
    """Free has no financially backed uptime SLA on the API server, and the
    API server is what every governed prompt's hook call depends on."""
    assert _cluster(DEFAULTS)["sku_tier"] == "Standard"


def test_the_example_and_the_module_default_to_the_same_tier():
    pattern = r'variable "sku_tier" \{[^}]*?default\s*=\s*"(\w+)"'
    module = re.findall(pattern, (conn.AKS / "variables.tf").read_text(encoding="utf-8"))
    example = re.findall(pattern, (tr.TERRAFORM / "examples" / "aks" / "variables.tf").read_text(encoding="utf-8"))
    assert module == example == ["Standard"], (module, example)


FREE = STACKS.add(sku_tier="Free")


@requires_terraform
def test_the_example_passes_the_tier_through():
    assert _cluster(FREE)["sku_tier"] == "Free"


@requires_terraform
def test_the_defaults_render_a_private_cluster_with_no_local_accounts():
    cluster = _cluster(DEFAULTS)
    assert cluster["private_cluster_enabled"] is True
    assert cluster["api_server_access_profile"] == []
    assert cluster["local_account_disabled"] is True
    [entra] = cluster["azure_active_directory_role_based_access_control"]
    assert entra["azure_rbac_enabled"] is True
    assert entra["admin_group_object_ids"] == []


GROUP = "00000000-0000-0000-0000-00000000000a"
ADMIN_GROUPS = STACKS.add(entra_admin_group_object_ids=[GROUP])


@requires_terraform
def test_listed_entra_admin_groups_reach_the_cluster():
    group = GROUP
    cluster = _cluster(ADMIN_GROUPS)
    [entra] = cluster["azure_active_directory_role_based_access_control"]
    assert entra["admin_group_object_ids"] == [group]


LOCAL_ACCOUNTS = STACKS.add(local_account_disabled=False)


@requires_terraform
def test_local_accounts_left_on_render_no_entra_block():
    cluster = _cluster(LOCAL_ACCOUNTS)
    assert cluster["local_account_disabled"] is False
    assert cluster["azure_active_directory_role_based_access_control"] == []


PUBLIC = STACKS.add(private_cluster_enabled=False)
PUBLIC_ACKNOWLEDGED = STACKS.add(private_cluster_enabled=False, allow_unrestricted_public_api_server=True)


@requires_terraform
def test_a_public_api_server_with_no_ranges_is_refused_at_plan_time():
    assert PUBLIC_UNRESTRICTED in _refusal(PUBLIC)


@requires_terraform
def test_a_public_api_server_with_no_ranges_renders_once_acknowledged():
    cluster = _cluster(PUBLIC_ACKNOWLEDGED)
    assert cluster["private_cluster_enabled"] is False
    assert cluster["api_server_access_profile"] == []


RANGES = ["203.0.113.0/24", "198.51.100.7/32"]
PUBLIC_RANGES = STACKS.add(private_cluster_enabled=False, api_server_authorized_ip_ranges=RANGES)
PRIVATE_RANGES = STACKS.add(api_server_authorized_ip_ranges=["203.0.113.0/24"])


@requires_terraform
def test_a_public_api_server_admits_only_the_listed_ranges():
    ranges = RANGES
    cluster = _cluster(PUBLIC_RANGES)
    assert cluster["private_cluster_enabled"] is False
    [profile] = cluster["api_server_access_profile"]
    assert sorted(profile["authorized_ip_ranges"]) == sorted(ranges)


@requires_terraform
def test_a_private_cluster_takes_no_authorized_ranges():
    assert PRIVATE_WITH_RANGES in _refusal(PRIVATE_RANGES)


EVERY_ADDRESS = {cidr: _module_variables(api_server_authorized_ip_ranges=["203.0.113.0/24", cidr])
                 for cidr in ["0.0.0.0/0", "::/0", "10.0.0.0/0", "0::0/0"]}
NOT_A_CIDR = _module_variables(api_server_authorized_ip_ranges=["203.0.113.7"])
LISTED_RANGES = _module_variables(api_server_authorized_ip_ranges=["203.0.113.0/24", "198.51.100.7/32"])


@requires_terraform
@pytest.mark.parametrize("cidr", list(EVERY_ADDRESS))
def test_an_authorized_range_cannot_be_every_address(cidr):
    errors = _variables_refused(EVERY_ADDRESS[cidr])
    assert errors is not None and WORLD_OPEN in errors, errors


@requires_terraform
def test_an_authorized_range_must_be_a_cidr():
    errors = _variables_refused(NOT_A_CIDR)
    assert errors is not None and "must be a CIDR block" in errors, errors


@requires_terraform
def test_listed_ranges_pass_the_variable_checks():
    """The /0 check refuses only a /0."""
    assert _variables_refused(LISTED_RANGES) is None, _variables_refused(LISTED_RANGES)


# --- reaching a private cluster ------------------------------------------

TF_README = Path(__file__).resolve().parent.parent / "deploy" / "terraform" / "README.md"
AKS_MAIN = Path(__file__).resolve().parent.parent / "deploy" / "terraform" / "modules" / "cluster-aks" / "main.tf"


def _reaching_the_aks_api() -> str:
    text = TF_README.read_text(encoding="utf-8")
    return text.split("\n### Reaching the AKS API\n", 1)[1].split("\n## ", 1)[0]


SUBNET = ("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-net/providers/"
          "Microsoft.Network/virtualNetworks/vnet-corp/subnets/aks")
CONTROL_PLANE_PRINCIPAL = "55555555-0000-0000-0000-000000000000"
# examples/aks and modules/cluster-aks before vnet_subnet_id, on azurerm 5,
# laid out like deploy/terraform.
BEFORE_SUBNET = Path(__file__).resolve().parent / "pinned" / "aks-baseline"


@requires_terraform
def test_without_a_subnet_the_cluster_keeps_its_system_assigned_identity():
    rendered = _stack(DEFAULTS)
    cluster = rendered["azurerm_kubernetes_cluster.this"]
    assert [i["type"] for i in cluster["identity"]] == ["SystemAssigned"]
    assert cluster["default_node_pool"][0]["vnet_subnet_id"] is None
    assert rendered["azurerm_user_assigned_identity.control_plane"] == []
    assert rendered["azurerm_role_assignment.control_plane_subnet"] == []


@requires_terraform
def test_the_cluster_states_manual_provisioning_and_its_default_node_pools():
    """Both written out, so a change in azurerm's defaults cannot change an
    existing cluster."""
    cluster = _cluster(DEFAULTS)
    assert [(p["mode"], p["default_node_pools"])
            for p in cluster["node_provisioning_profile"]] == [("Manual", "Auto")]


BEFORE = tr.Stacks("cluster-aks-before-subnet", STACK_REQUIRED, twice=True)
OLD, NEW = BEFORE.add(source=BEFORE_SUBNET), BEFORE.add()


@requires_terraform
def test_without_a_subnet_the_plan_is_what_it_was_before_the_option():
    """So an existing cluster is not replaced. Mutation: switch the identity
    type, or set any network_profile range, with vnet_subnet_id unset."""
    old, new = (BEFORE[k]["module.cluster"]["render"] for k in (OLD, NEW))
    prefix = ("module.cluster", "render")
    noise = {p[len(prefix):] for p in BEFORE.noise(OLD) | BEFORE.noise(NEW) if p[:len(prefix)] == prefix}
    assert tr.diff(old, new, noise) == []


WITH_SUBNET = STACKS.add(vnet_subnet_id=SUBNET)
SERVICE_RANGE = STACKS.add(vnet_subnet_id=SUBNET, pod_cidr="192.168.0.0/16",
                           service_cidr="172.16.0.0/16", dns_service_ip="172.16.0.10")


@requires_terraform
def test_a_subnet_puts_the_nodes_there_under_a_user_assigned_control_plane():
    """Mutation: grant the role on the VNet, to another principal, or create
    the cluster before the assignment."""
    rendered = _stack(WITH_SUBNET)
    cluster = rendered["azurerm_kubernetes_cluster.this"]
    [identity] = rendered["azurerm_user_assigned_identity.control_plane"]
    [grant] = rendered["azurerm_role_assignment.control_plane_subnet"]
    assert [(i["type"], i["identity_ids"]) for i in cluster["identity"]] == [
        ("UserAssigned", [identity["id"]])]
    assert cluster["default_node_pool"][0]["vnet_subnet_id"] == SUBNET
    assert (grant["scope"], grant["role_definition_name"], grant["principal_id"]) == (
        SUBNET, "Network Contributor", CONTROL_PLANE_PRINCIPAL)
    assert identity["name"] == "aks-forgd-verdict-control-plane" or identity["name"].endswith(
        "-control-plane")
    main = AKS_MAIN.read_text(encoding="utf-8")
    assert "depends_on = [azurerm_role_assignment.control_plane_subnet]" in main


@requires_terraform
def test_the_service_range_and_its_dns_address_reach_the_cluster():
    cluster = _cluster(SERVICE_RANGE)
    [profile] = cluster["network_profile"]
    assert (profile["pod_cidr"], profile["service_cidr"], profile["dns_service_ip"]) == (
        "192.168.0.0/16", "172.16.0.0/16", "172.16.0.10")


DNS_REFUSALS = {id_: (STACKS.add(**variables), refusal) for id_, variables, refusal in [
    ("range-alone", {"service_cidr": "172.16.0.0/16"}, "are set together"),
    ("address-alone", {"dns_service_ip": "172.16.0.10"}, "are set together"),
    ("address-outside", {"service_cidr": "172.16.0.0/16", "dns_service_ip": "172.17.0.10"}, "inside service_cidr"),
    ("network-address", {"service_cidr": "172.16.0.0/16", "dns_service_ip": "172.16.0.0"}, "inside service_cidr"),
]}


@requires_terraform
@pytest.mark.parametrize("case", list(DNS_REFUSALS))
def test_the_dns_address_must_come_with_its_range_and_inside_it(case):
    """Mutation: drop either precondition."""
    key, refusal = DNS_REFUSALS[case]
    assert refusal in _refusal(key)


SUBNET_IDS = {id_: (_module_variables(vnet_subnet_id=subnet), ok) for id_, subnet, ok in [
    ("subnet", SUBNET, True),
    ("lowercase-segment", SUBNET.replace("resourceGroups", "resourcegroups"), True),
    ("vnet", "/subscriptions/0/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet-corp",
     False),
    ("name", "aks", False),
]}


@requires_terraform
@pytest.mark.parametrize("case", list(SUBNET_IDS))
def test_vnet_subnet_id_must_be_a_subnet_resource_id(case):
    key, ok = SUBNET_IDS[case]
    errors = _variables_refused(key)
    assert (errors is None) == ok, errors
    if not ok:
        assert "must be a subnet's resource id" in errors


def test_the_example_declares_the_network_variables_with_the_module_s_defaults():
    example = (tr.TERRAFORM / "examples" / "aks").joinpath("variables.tf").read_text(encoding="utf-8")
    module = (conn.AKS / "variables.tf").read_text(encoding="utf-8")
    for variable in ("vnet_subnet_id", "pod_cidr", "service_cidr", "dns_service_ip"):
        pattern = rf'variable "{variable}" {{[^}}]*?default\s*=\s*null'
        assert re.search(pattern, example) and re.search(pattern, module), variable


AKS_OUTPUTS = Path(__file__).resolve().parent.parent / "deploy" / "terraform" / "examples" / "aks" / "outputs.tf"
SET_KEY = re.compile(r"--set(?:-string|-file)?[ =]([^=\s]+)=")

# outputs.tf's org key, where it differs from the README's.
OUTPUTS_TO_README: dict[str, str] = {}


def _command_invoke_keys() -> set[str]:
    block = re.search(r"```sh\n(.*?)\n```", _reaching_the_aks_api(), re.DOTALL).group(1)
    command = re.search(r'--command "(.*?)"\s*$', block, re.DOTALL).group(1)
    return set(SET_KEY.findall(command))


def _helm_install_command_keys() -> set[str]:
    src = AKS_OUTPUTS.read_text(encoding="utf-8")
    body = re.search(r'output "helm_install_command" \{(.*?)\n\}', src, re.DOTALL).group(1)
    command = " ".join(re.findall(r'^\s*"([^"]*)",?\s*$', body, re.MULTILINE))
    return {OUTPUTS_TO_README.get(k, k) for k in SET_KEY.findall(command)}


def test_the_command_invoke_install_sets_what_helm_install_command_sets():
    readme, outputs = _command_invoke_keys(), _helm_install_command_keys()
    assert len(readme) > 15, readme
    assert readme == outputs, {"only in README": sorted(readme - outputs),
                               "only in helm_install_command": sorted(outputs - readme)}
