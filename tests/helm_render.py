"""The chart rendered with the real helm binary, and the helpers the chart
tests read a rendering with."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from forgd_verdict.overrides_signing import encode

REPO = Path(__file__).resolve().parents[1]
CHART = REPO / "deploy" / "helm" / "forgd-verdict"


def overrides_verify_key() -> str:
    """A fresh Ed25519 public key in the form `forgd-verdict overrides keygen` prints."""
    public = Ed25519PrivateKey.generate().public_key()
    return encode(public.public_bytes(Encoding.Raw, PublicFormat.Raw))


helm = shutil.which("helm")
requires_helm = pytest.mark.skipif(helm is None, reason="helm is not installed")
WRITER_ID = "11111111-1111-1111-1111-111111111111"
READER_ID = "22222222-2222-2222-2222-222222222222"
BASE = [
    "--set", "store.url=https://acct.blob.core.windows.net/findings",
    "--set", "image.repository=reg.azurecr.io/forgd-verdict",
    "--set", "image.tag=deadbeef",
    # THE REAL LAYOUT: one repository, tagged twice. With a separate
    # `forgd-verdict-ingest` repository here, `ingest.image.tag` falling back
    # to `image.tag` would look harmless and the fallback would go unnoticed.
    "--set", "ingest.image.repository=reg.azurecr.io/forgd-verdict",
    "--set", "ingest.image.tag=deadbeef-ingest",
    # tls.enabled defaults true and the chart refuses it with neither an
    # issuer nor a secret name, because nginx would serve its self-signed
    # default.
    "--set", "ingress.tls.clusterIssuer=letsencrypt",
    "--set", f"serviceAccounts.writer.clientId={WRITER_ID}",
    "--set", f"serviceAccounts.reader.clientId={READER_ID}",
    "--set", "secrets.hashSalt=a-salt",
    "--set", "secrets.webhookSecret=whsec_AAAA",
    "--set", "secrets.complianceKey=sk-ant-x",
    "--set", "secrets.metricsToken=mtok",
    "--set", "secrets.otelTokens.primary=otok",
    "--set", "orgIds.primary=00000000-0000-0000-0000-000000000000",
    "--set", "ingress.host=verdict.example.test",
    # The shipped policy uses auth.mode: trusted_header, which the chart
    # refuses without this assertion -- see the guard tests below. Set here
    # so every other test renders the realistic configuration rather than
    # one that avoids the question.
    "--set", "dashboard.trustedHeaderStrippedBy=a proxy checked in this test",
    # The same policy needs the dashboard isolated from other pods, or this
    # acknowledgement; test_helm_network_policy.py covers both.
    "--set", "networkPolicy.trustedHeaderWithoutPolicyAcknowledged=true",
    "--set-file", f"policy.inline={REPO / 'policy.yaml'}",
]


def base_without(*needles: str) -> list[str]:
    """BASE minus whole flag/value PAIRS.

    BASE is a flat alternating list, so filtering it by value leaves an
    orphan `--set` and helm fails with "key has no value" -- which looks
    like the refusal a guard test is asserting, so the test passes on
    helm's error rather than the chart's.
    """
    out: list[str] = []
    i = 0
    while i < len(BASE):
        flag, value = BASE[i], BASE[i + 1]
        if not any(n in value for n in needles):
            out += [flag, value]
        i += 2
    return out


def _argv(extra: tuple[str, ...], policy: str | None) -> list[str]:
    """Build the helm command line.

    `policy` needs its own parameter rather than a `--set` in `extra`. Helm
    applies every --set-file AFTER every --set, whatever order the flags
    appear in, so a `--set policy.inline=...` here is silently overridden by
    the base --set-file and the test passes against the wrong input. Two
    --set-file flags for one key resolve last-wins, which is what this does.
    """
    argv = [helm, "template", "rel", str(CHART), *BASE, *extra]
    if policy is not None:
        f = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
        f.write(policy)
        f.close()
        argv += ["--set-file", f"policy.inline={f.name}"]
    return argv


def render_error_without(key: str) -> str:
    """Render with one BASE key dropped, expecting a refusal."""
    out = subprocess.run(
        [helm, "template", "rel", str(CHART), *base_without(key)],
        capture_output=True, text=True, timeout=120,
    )
    assert out.returncode != 0, f"dropping {key} rendered anyway"
    assert "has no value" not in out.stderr, out.stderr
    return out.stderr


def render(*extra: str, policy: str | None = None) -> list[dict]:
    out = subprocess.run(
        _argv(extra, policy), capture_output=True, text=True, timeout=120
    )
    if out.returncode != 0:
        raise AssertionError(out.stderr.strip())
    return [d for d in yaml.safe_load_all(out.stdout) if d]


def render_error(*extra: str, policy: str | None = None) -> str:
    out = subprocess.run(
        _argv(extra, policy), capture_output=True, text=True, timeout=120
    )
    assert out.returncode != 0, "expected the render to be refused, and it was not"
    return out.stderr


def by_kind(docs: list[dict], kind: str) -> dict[str, dict]:
    return {d["metadata"]["name"]: d for d in docs if d.get("kind") == kind}


def pod_specs(docs: list[dict]) -> dict[str, dict]:
    """Component name -> pod spec, across Deployments and the CronJob."""
    out = {}
    for d in docs:
        if d.get("kind") == "Deployment":
            out[d["metadata"]["labels"]["app.kubernetes.io/component"]] = d["spec"]["template"]["spec"]
        elif d.get("kind") == "CronJob":
            out["ingest"] = d["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    return out


def env_of(spec: dict) -> dict[str, dict]:
    return {e["name"]: e for e in spec["containers"][0].get("env", [])}


ACA = REPO / "deploy" / "terraform" / "modules" / "app-aca" / "main.tf"
CONNECTOR_ALL = (
    "--set", "connector.enabled=true",
    "--set", "connector.auth.issuer=https://login.example.com/t/v2.0",
    "--set", "connector.auth.jwksUrl=https://login.example.com/t/keys",
    "--set", "connector.auth.audience={api-client-id}",
    "--set", "connector.auth.groupsClaim=roles",
    "--set", "connector.auth.issuers[0].issuer=https://login.example.com/t/v2.0",
    "--set", "connector.auth.issuers[0].jwksUrl=https://login.example.com/t/keys",
    "--set", "connector.auth.issuers[0].audience={api-client-id}",
    "--set", "connector.scopes={findings.read}",
    "--set", "connector.requiredScope=findings.read",
    "--set", "connector.allowedOrigins={https://claude.ai}",
)


def aca_env() -> dict[str, set[str]]:
    """Env var names per role in the Container Apps module."""

    text = ACA.read_text()
    base = set(re.findall(r"^\s{4}(FORGD_[A-Z_]+|AZURE_CLIENT_ID)\s*=", text, re.M))
    # The per-org variables are built by a `for` expression over var.org_ids
    # and merged into base_env, so they never appear as a literal env name.
    # Missing them made every role look divergent on the family.
    if 'FORGD_ORG_ID_${upper(replace(name, "-", "_"))}' in text:
        base.add("FORGD_ORG_ID_*")
    out = {}
    for m in re.finditer(
        r'resource "azurerm_container_app(?:_job)?" "(\w+)" \{(.*?)\n\}\n', text, re.S
    ):
        role, body = m.group(1), m.group(2)
        names = set(re.findall(r'env \{\s*\n\s*name\s*=\s*"([A-Z_]+)"', body))
        names |= set(re.findall(r'name\s*=\s*"([A-Z_]+)"\s*\n\s*secret_name', body))
        # A dynamic env block sets its name in `content`.
        names |= set(re.findall(r'content \{\s*\n\s*name\s*=\s*"([A-Z_]+)"', body))
        # The collector's per-org tokens are a dynamic block over otel_tokens,
        # and the intake's per-client ones one over intake_tokens.
        if '"FORGD_OTEL_TOKEN_${' in body:
            names.add("FORGD_OTEL_TOKEN_*")
        if '"FORGD_INTAKE_TOKEN_${' in body:
            names.add("FORGD_INTAKE_TOKEN_*")
        out[role] = names | base
    return out


# A token comes with it, because the chart refuses the endpoint without
# one: intake with no clients starts and 401s every developer, which looks
# exactly like a laptop pointed at the wrong URL.
INTAKE = ["--set", "intake.enabled=true",
          "--set", "intake.clients={dev-laptop}"]
EKS_VALUES = CHART / "values-eks.example.yaml"


def render_eks(*extra: str) -> list[dict]:
    out = subprocess.run(
        [helm, "template", "rel", str(CHART), "-f", str(EKS_VALUES),
         "--set-file", f"policy.inline={REPO / 'policy.yaml'}", *extra],
        capture_output=True, text=True, timeout=120,
    )
    if out.returncode != 0:
        raise AssertionError(out.stderr.strip())
    return [d for d in yaml.safe_load_all(out.stdout) if d]


GKE_VALUES = CHART / "values-gke.example.yaml"
GKE_READER = "forgd-dashboard-reader@example-project.iam.gserviceaccount.com"
GKE_DASHBOARD_ON = (
    "--set", "dashboard.enabled=true",
    "--set", "dashboard.auth.mode=oidc_jwt",
    "--set", "dashboard.auth.platform=iap",
    "--set", "dashboard.auth.audience=/projects/0/global/backendServices/0",
)
GKE_INTAKE_ON = ("--set", "intake.enabled=true", "--set", "intake.clients={alice}")


def render_gke(*extra: str) -> list[dict]:
    out = subprocess.run(
        [helm, "template", "rel", str(CHART), "-f", str(GKE_VALUES),
         "--set-file", f"policy.inline={REPO / 'policy.yaml'}", *extra],
        capture_output=True, text=True, timeout=120,
    )
    if out.returncode != 0:
        raise AssertionError(out.stderr.strip())
    return [d for d in yaml.safe_load_all(out.stdout) if d]
