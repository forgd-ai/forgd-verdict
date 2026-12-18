"""The intake serves /stats behind the metrics token, so every deployment
layer hands it FORGD_METRICS_TOKEN from the same secret the verdict server
and the collector read. Without it /stats does not exist and a fleet's
refused batches cannot be counted."""

from __future__ import annotations

import json

import pytest
import test_app_aca_admins as aca
import test_app_cloudrun as cloudrun
import test_app_ecs as ecs
from terraform_render import Renders
from test_app_aca import requires_terraform
from test_app_aca_intake import _intake
from test_helm_chart import env_of, helm, pod_specs, render

requires_helm = pytest.mark.skipif(helm is None, reason="helm is not installed")

INTAKE = ("--set", "intake.enabled=true", "--set", "intake.fleet.enabled=true",
          "--set", "secrets.intakeFleetToken=" + "f" * 32)


@requires_helm
@pytest.mark.parametrize("extra", [(), ("--set", "secrets.existingSecret=forgd-from-vault")],
                         ids=["inline", "existing-secret"])
def test_the_chart_gives_the_intake_the_verdict_servers_metrics_token(extra):
    specs = pod_specs(render(*INTAKE, *extra))
    intake = env_of(specs["intake"])["FORGD_METRICS_TOKEN"]["valueFrom"]["secretKeyRef"]
    verdict = env_of(specs["verdict"])["FORGD_METRICS_TOKEN"]["valueFrom"]["secretKeyRef"]
    assert intake == verdict


@requires_helm
def test_the_chart_gives_the_intake_no_metrics_token_when_there_is_none():
    specs = pod_specs(render(*INTAKE, "--set", "secrets.metricsToken="))
    assert "FORGD_METRICS_TOKEN" not in env_of(specs["intake"])
    assert "FORGD_METRICS_TOKEN" not in env_of(specs["verdict"])


# Every rendering a test below reads: one `terraform test` per module.
ECS = Renders("app-ecs", ecs.REQUIRED)
CLOUDRUN = Renders("app-cloudrun", cloudrun.REQUIRED)
ACA = Renders("app-aca", aca.RENDER)

ECS_INTAKE = ECS.add(**ecs.INTAKE, metrics_token_secret_arn=ecs.ARN + "metrics-AbCdEf",
                     intake_fleet_token_secret_arn=ecs.ARN + "fleet-AbCdEf")


@requires_terraform
def test_ecs_gives_the_intake_the_metrics_token_secret():
    ARN = ecs.ARN
    secrets = ecs._task_secrets(ECS[ECS_INTAKE], "intake")
    assert secrets["FORGD_METRICS_TOKEN"] == ARN + "metrics-AbCdEf"


CLOUDRUN_INTAKE = CLOUDRUN.add(enable_intake=True, metrics_token_secret_id=cloudrun.SECRET + "metrics",
                               intake_fleet_token_secret_id=cloudrun.SECRET + "fleet")


@requires_terraform
def test_cloudrun_gives_the_intake_the_metrics_token_secret():
    SECRET = cloudrun.SECRET
    env = cloudrun._intake_env(CLOUDRUN[CLOUDRUN_INTAKE])
    [ref] = env["FORGD_METRICS_TOKEN"]["value_source"][0]["secret_key_ref"]
    assert ref["secret"] == SECRET + "metrics"


ACA_TOKEN = ACA.add(enable_intake=True, intake_fleet_token="f" * 32, metrics_token="m" * 32)


@requires_terraform
def test_aca_gives_the_intake_the_metrics_token():
    rendered = ACA[ACA_TOKEN]
    _, env, secrets = _intake(rendered)
    assert secrets[env["FORGD_METRICS_TOKEN"]["secret_name"]] == "m" * 32


ACA_NO_TOKEN = ACA.add(enable_intake=True, intake_fleet_token="f" * 32, metrics_token="")


@requires_terraform
def test_aca_gives_the_intake_no_metrics_token_when_there_is_none():
    rendered = ACA[ACA_NO_TOKEN]
    _, env, _ = _intake(rendered)
    assert "FORGD_METRICS_TOKEN" not in env


# -- every role that serves /metrics or /stats holds the metrics token ---------

# /metrics on the verdict server, /stats on the collector and the intake.
# The dashboard and the connector serve neither.
SERVES_STATS = {"verdict", "collector", "intake"}
NO_STATS = {"dashboard", "connector"}


@requires_helm
def test_every_chart_role_that_serves_stats_holds_the_metrics_token():
    from test_helm_chart import CONNECTOR_ALL
    specs = pod_specs(render(*INTAKE, *CONNECTOR_ALL))
    holds = {role for role, spec in specs.items() if "FORGD_METRICS_TOKEN" in env_of(spec)}
    assert holds >= SERVES_STATS, sorted(SERVES_STATS - holds)
    assert not holds & NO_STATS, sorted(holds & NO_STATS)


def test_every_aca_role_that_serves_stats_holds_the_metrics_token():
    from test_helm_chart import aca_env
    env = aca_env()
    assert {r for r in SERVES_STATS if "FORGD_METRICS_TOKEN" not in env[r]} == set()
    assert {r for r in NO_STATS if "FORGD_METRICS_TOKEN" in env[r]} == set()


ECS_EVERY_ROLE = ECS.add(**ecs.INTAKE, **ecs.ON, metrics_token_secret_arn=ecs.ARN + "metrics-AbCdEf",
                         intake_fleet_token_secret_arn=ecs.ARN + "fleet-AbCdEf")


@requires_terraform
def test_every_ecs_role_that_serves_stats_holds_the_metrics_token():
    ARN, _task_secrets = ecs.ARN, ecs._task_secrets
    rendered = ECS[ECS_EVERY_ROLE]
    for role in SERVES_STATS:
        assert _task_secrets(rendered, role)["FORGD_METRICS_TOKEN"] == ARN + "metrics-AbCdEf", role
    [dashboard] = [rendered["aws_ecs_task_definition.dashboard"]] \
        if isinstance(rendered["aws_ecs_task_definition.dashboard"], dict) else rendered["aws_ecs_task_definition.dashboard"]
    names = {s["name"] for c in json.loads(dashboard["container_definitions"]) for s in c.get("secrets", [])}
    assert "FORGD_METRICS_TOKEN" not in names


CLOUDRUN_EVERY_ROLE = CLOUDRUN.add(**cloudrun.ON, enable_intake=True,
                                   metrics_token_secret_id=cloudrun.SECRET + "metrics",
                                   intake_fleet_token_secret_id=cloudrun.SECRET + "fleet")


@requires_terraform
def test_every_cloudrun_role_that_serves_stats_holds_the_metrics_token():
    SECRET, _secret_env = cloudrun.SECRET, cloudrun._secret_env
    rendered = CLOUDRUN[CLOUDRUN_EVERY_ROLE]
    for role in SERVES_STATS:
        env = _secret_env(rendered, f"google_cloud_run_v2_service.{role}")
        assert env["FORGD_METRICS_TOKEN"] == SECRET + "metrics", role
    service = rendered["google_cloud_run_v2_service.dashboard"]
    [template] = (service[0] if isinstance(service, list) else service)["template"]
    names = {e["name"] for c in template["containers"] for e in c.get("env", [])}
    assert "FORGD_METRICS_TOKEN" not in names
