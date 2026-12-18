"""The dashboard control identity's federation in cluster-aks, cluster-eks and cluster-gke.

With `control_enabled` false each module binds exactly what it did before
(test_cluster_connector.py pins that for the default). With it true, each
binds the chart's control service account to the store's control identity
and nothing else, and refuses a control identity or service account that is
the writer's, the reader's or the connector's.

Evaluated by terraform from the modules' own expressions, with no provider.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import terraform_render
import test_cluster_connector as conn
import test_cluster_eks as eks
import test_cluster_gke as gke
import yaml
from hcl_text import _attr, _walk

terraform = shutil.which("terraform")
requires_terraform = pytest.mark.skipif(terraform is None, reason="terraform is not installed")

CONTROL_SA = "fv-control"


@pytest.mark.parametrize("module", ["cluster-aks", "cluster-eks", "cluster-gke"])
def test_the_control_is_off_by_default(module):
    assert _attr(conn._variable(module, "control_enabled"), "default") == "false"
    assert _attr(conn._variable(module, "control_service_account"), "default") == '"forgd-verdict-control"'


EVALS = terraform_render.Evaluations("cluster-control")


def _evaluate_conditions(module: Path, conditions: list[str], required: dict, **variables) -> str:
    """The key in EVALS whose outputs c0, c1, ... are each condition's value
    with the module's variables.tf, `required` and `variables`."""
    return EVALS.add({"variables.tf": (module / "variables.tf").read_text(encoding="utf-8"),
                      "main.tf": "".join(f'output "c{i}" {{\n  value = {c}\n}}\n'
                                         for i, c in enumerate(conditions))},
                     **{**required, **variables})


def _conditions_held(key: str) -> list[bool]:
    got = EVALS[key]
    return [got[f"c{i}"] for i in range(len(got))]


def _case(variables: dict) -> str:
    return json.dumps(variables, sort_keys=True)


# --- cluster-aks ---------------------------------------------------------------

AKS_CONTROL_ID = ("/subscriptions/0/resourceGroups/rg/providers/"
                  "Microsoft.ManagedIdentity/userAssignedIdentities/control")
AKS_ON = {"control_enabled": True, "control_identity_id": AKS_CONTROL_ID, "control_service_account": CONTROL_SA}


AKS_CREDENTIALS = conn._aks_evaluate(**AKS_ON)


@requires_terraform
def test_aks_enabled_adds_only_the_control_credential():
    got = conn.EVALS[AKS_CREDENTIALS]["credentials"]
    assert got == {**conn._aks_before(), "control": {
        "parent": AKS_CONTROL_ID, "subject": f"system:serviceaccount:forgd:{CONTROL_SA}"}}


AKS_REFUSALS = [
    ({}, True),
    ({"control_identity_id": ""}, False),
    ({"control_identity_id": conn.AKS_REQUIRED["reader_identity_id"]}, False),
    ({"control_identity_id": conn.AKS_REQUIRED["writer_identity_id"]}, False),
    ({"control_service_account": "forgd-verdict-reader"}, False),
    ({"control_service_account": "forgd-verdict-writer"}, False),
    ({"control_service_account": "fv-connector", "connector_enabled": True,
      "connector_service_account": "fv-connector"}, False),
]


def _aks_control_conditions() -> list[str]:
    [lifecycle] = _walk(conn._aks_credentials()["control"], "lifecycle")
    return [_attr(b, "condition") for b in _walk(lifecycle, "precondition")]


AKS_HELD = {_case(v): _evaluate_conditions(conn.AKS, _aks_control_conditions(), conn.AKS_REQUIRED,
                                           **{**AKS_ON, **v})
            for v, _ in AKS_REFUSALS}


@requires_terraform
@pytest.mark.parametrize("variables,ok", AKS_REFUSALS)
def test_aks_refuses_a_control_identity_or_account_that_is_not_its_own(variables, ok):
    assert len(_aks_control_conditions()) == 2
    got = _conditions_held(AKS_HELD[_case(variables)])
    assert all(got) is ok, (variables, got)


# --- cluster-gke ---------------------------------------------------------------

GKE_CONTROL = "forgd-dashboard-control@example-project.iam.gserviceaccount.com"
GKE_ON = {"control_enabled": True, "control_email": GKE_CONTROL, "control_service_account": CONTROL_SA}


GKE_BINDINGS = gke._bindings(**GKE_ON)


@requires_terraform
def test_gke_enabled_adds_only_the_control_binding():
    got = gke.EVALS[GKE_BINDINGS]["bindings"]
    assert got == {**conn._gke_before(), "control": {
        "service_account_id": f"projects/example-project/serviceAccounts/{GKE_CONTROL}",
        "role": "roles/iam.workloadIdentityUser",
        "member": f"serviceAccount:example-project.svc.id.goog[forgd/{CONTROL_SA}]"}}


GKE_REFUSALS = [
    ({}, True),
    ({"control_email": ""}, False),
    ({"control_email": gke.REQUIRED["reader_email"]}, False),
    ({"control_email": gke.REQUIRED["writer_email"]}, False),
    ({"control_service_account": "forgd-verdict-reader"}, False),
    ({"control_service_account": "forgd-verdict-writer"}, False),
    ({"control_service_account": "fv-connector", "connector_enabled": True,
      "connector_service_account": "fv-connector"}, False),
    ({"control_enabled": False, "control_email": ""}, True),
]


def _gke_control_conditions() -> list[str]:
    return [_attr(b, "condition") for b in _walk(gke._binding(), "precondition")
            if "control" in _attr(b, "condition")]


GKE_HELD = {_case(v): _evaluate_conditions(gke.MODULE, _gke_control_conditions(), gke.REQUIRED,
                                           **{**GKE_ON, **v})
            for v, _ in GKE_REFUSALS}


@requires_terraform
@pytest.mark.parametrize("variables,ok", GKE_REFUSALS)
def test_gke_refuses_a_control_account_that_is_not_its_own(variables, ok):
    conditions = _gke_control_conditions()
    assert len(conditions) == 2, conditions
    got = _conditions_held(GKE_HELD[_case(variables)])
    assert all(got) is ok, (variables, got)


# --- cluster-eks ---------------------------------------------------------------

EKS_CONTROL = "arn:aws:iam::123456789012:role/control"
EKS_ON = {"control_enabled": True, "control_role_arn": EKS_CONTROL, "control_service_account": CONTROL_SA}


EKS_TRUST = eks._evaluate({r: f'local.pod_identity_trust["{r}"]'
                           for r in ("writer", "reader", "lb_controller", "control")}, **EKS_ON)


@requires_terraform
def test_eks_control_trust_names_the_control_account_only():
    got = {r: json.loads(v) for r, v in eks.EVALS[EKS_TRUST].items()}
    assert got["control"] == conn._pod_trust("forgd", CONTROL_SA)
    assert got["reader"] == conn._pod_trust("forgd", "forgd-verdict-reader")
    assert got["writer"] == conn._pod_trust("forgd", "forgd-verdict-writer")


EKS_IRSA = conn._irsa_subjects(**EKS_ON)


@requires_terraform
def test_eks_irsa_adds_only_the_control_subject():
    got = eks.EVALS[EKS_IRSA]["subjects"]
    assert got == {
        "writer": ["system:serviceaccount:forgd:forgd-verdict-writer"],
        "reader": ["system:serviceaccount:forgd:forgd-verdict-reader"],
        "control": [f"system:serviceaccount:forgd:{CONTROL_SA}"],
        "lb_controller": ["system:serviceaccount:kube-system:aws-load-balancer-controller"],
    }


def test_eks_association_is_gated_and_on_the_control_role():
    association = eks._resources("aws_eks_pod_identity_association")["control"]
    assert _attr(association, "count") == "var.control_enabled && local.pod_identity ? 1 : 0"
    assert _attr(association, "role_arn") == "var.control_role_arn"
    assert _attr(association, "service_account") == "var.control_service_account"
    conditions = [_attr(b, "condition") for b in _walk(association, "precondition")]
    assert conditions == ["local.control_ok", "local.control_sa_ok"], conditions
    hint = [_attr(b, "condition") for b in _walk(eks._outputs()["helm_values_hint"], "precondition")]
    assert {"local.control_ok", "local.control_sa_ok"} <= set(hint), hint


def test_eks_control_trust_output_is_null_unless_enabled():
    assert " ".join(eks._output_expr("control_assume_role_policy").split()) == (
        'var.control_enabled ? (local.irsa ? data.aws_iam_policy_document.irsa_trust["control"].json '
        ': local.pod_identity_trust["control"]) : null')


EKS_REFUSALS = [
    ({}, True),
    ({"control_role_arn": ""}, False),
    ({"control_role_arn": eks.REQUIRED["reader_role_arn"]}, False),
    ({"control_role_arn": eks.REQUIRED["writer_role_arn"]}, False),
    ({"control_service_account": "forgd-verdict-reader"}, False),
    ({"control_service_account": "forgd-verdict-writer"}, False),
    ({"control_service_account": "fv-connector", "connector_enabled": True,
      "connector_service_account": "fv-connector"}, False),
    ({"control_enabled": False, "control_role_arn": ""}, True),
]
EKS_HELD = {_case(v): eks._evaluate({"a": "local.control_ok", "b": "local.control_sa_ok"}, **{**EKS_ON, **v})
            for v, _ in EKS_REFUSALS}


@requires_terraform
@pytest.mark.parametrize("variables,ok", EKS_REFUSALS)
def test_eks_refuses_a_control_role_or_account_that_is_not_its_own(variables, ok):
    got = eks.EVALS[EKS_HELD[_case(variables)]]
    assert (got["a"] and got["b"]) is ok, (variables, got)


EKS_HINTS = {mode: (eks._evaluate(["helm_values_hint"], identity_mode=mode),
                    eks._evaluate(["helm_values_hint"], identity_mode=mode, **EKS_ON))
             for mode in ["pod_identity", "irsa"]}


@requires_terraform
@pytest.mark.parametrize("mode", list(EKS_HINTS))
def test_eks_hint_names_the_control_account_only_when_enabled(mode):
    off_key, on_key = EKS_HINTS[mode]
    off = yaml.safe_load(eks.EVALS[off_key]["helm_values_hint"])
    on = yaml.safe_load(eks.EVALS[on_key]["helm_values_hint"])
    assert "control" not in off["serviceAccounts"]
    control = on["serviceAccounts"].pop("control")
    assert on == off
    want = {"name": CONTROL_SA}
    if mode == "irsa":
        want["annotations"] = {"eks.amazonaws.com/role-arn": EKS_CONTROL}
    assert control == want
