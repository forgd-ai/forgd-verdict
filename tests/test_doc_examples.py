"""What the docs, examples and shipped policy say about the hook, the intake
and the chart matches what the code does."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _flat(path: str) -> str:
    return " ".join((ROOT / path).read_text(encoding="utf-8").split())


SWEPT = ("deploy", "docs", "README.md", "policy.yaml", "examples")


def _swept_files() -> list[Path]:
    import subprocess

    out = subprocess.run(["git", "ls-files", "--", *SWEPT], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.split()
    return [ROOT / p for p in out if (ROOT / p).is_file()]


def test_scan_and_intake_urls_name_an_intake_host():
    """`/scan` and `/intake` are routes of the intake service, not the
    verdict server."""
    wrong = []
    for path in _swept_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for m in re.finditer(r"https?://([A-Za-z0-9.-]+)(?::\d+)?/(?:scan|intake)\b", text):
            if not m.group(1).startswith("intake.") and m.group(1) not in ("127.0.0.1", "localhost"):
                wrong.append(f"{path.relative_to(ROOT)}: {m.group(0)}")
    assert not wrong, wrong


def test_the_device_id_format_is_stated_as_the_code_checks_it():
    from forgd_verdict.models import DEVICE_ID

    assert DEVICE_ID.pattern == "d[0-9a-f]{12}"
    for path in ("docs/OVERRIDES.md", "docs/POLICY.md"):
        assert "`d` and 12 lowercase hex characters" in _flat(path), path
    examples = []
    for path in _swept_files():
        if path.suffix in (".md", ".yaml", ".yml"):
            examples += re.findall(r"(?:deny-device|undeny-device|X-Forgd-Device:)\s+(\S+)",
                                   path.read_text(encoding="utf-8"))
    examples = [e for e in examples if not e.startswith("<")]
    assert examples
    for e in examples:
        assert DEVICE_ID.fullmatch(e), e


def test_intake_client_examples_are_agents_and_laptops_go_on_the_fleet():
    values = (ROOT / "deploy/helm/forgd-verdict/values.yaml").read_text(encoding="utf-8")
    assert "#   clients: [invoice-bot]\n" in values
    block = values[values.index("  # NAMES, not tokens. One per intake client"):values.index("  clients: []")]
    assert "`fleet`" in block
    named = []
    for path in _swept_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for m in re.finditer(r"clients: \[([^\]]*)\]", text):
            named += [f"{path.relative_to(ROOT)}: {n.strip()}" for n in m.group(1).split(",")
                      if re.search(r"laptop|developer|alice|bob", n)]
    assert not named, named


def test_an_otel_alias_renders_a_second_token_for_the_same_org():
    import test_helm_chart

    if test_helm_chart.helm is None:
        pytest.skip("helm is not installed")
    uuid = "00000000-0000-0000-0000-000000000000"
    docs = test_helm_chart.render("--set", f"orgIds.primary-next={uuid}",
                                  "--set", "secrets.otelTokens.primary-next=otok-next")
    [collector] = [d for d in docs if d.get("kind") == "Deployment"
                   and d["metadata"]["name"].endswith("-collector")]
    env = {e["name"]: e for c in collector["spec"]["template"]["spec"]["containers"]
           for e in c.get("env", [])}
    assert env["FORGD_OTEL_TOKEN_PRIMARY"]["valueFrom"]["secretKeyRef"]["key"] == "otel-token-primary"
    assert (env["FORGD_OTEL_TOKEN_PRIMARY_NEXT"]["valueFrom"]["secretKeyRef"]["key"]
            == "otel-token-primary-next")
    ids = {d["name"]: d.get("value") for d in env.values() if d["name"].startswith("FORGD_ORG_ID_")}
    assert ids == {"FORGD_ORG_ID_PRIMARY": uuid, "FORGD_ORG_ID_PRIMARY_NEXT": uuid}


def test_two_otel_entries_for_one_org_both_authenticate_and_one_token_twice_is_refused():
    from forgd_verdict.otel.app import _token_map

    uuid = "00000000-0000-0000-0000-000000000000"
    old, new = "o" * 43, "n" * 43
    orgs = [{"label": "primary", "id": uuid, "token": old},
            {"label": "primary-next", "id": uuid, "token": new}]
    tokens = _token_map({"orgs": orgs})
    assert {t: v["id"] for t, v in tokens.items()} == {old: uuid, new: uuid}
    orgs[0]["token"] = new
    with pytest.raises(ValueError, match="have the same token"):
        _token_map({"orgs": orgs})


WRONG_SCOPE = re.compile(r"(?i)\*is\* the organi[sz]ation|minted\s+inside\s+one\s+org"
                         r"|reads\s+only\s+that\s+(?:one|org)")


def test_no_file_says_a_compliance_key_reads_exactly_one_org():
    found = []
    for path in _swept_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        found += [f"{path.relative_to(ROOT)}: {m.group(0)}" for m in WRONG_SCOPE.finditer(text)]
    assert not found, found


def test_cloud_run_has_runtime_overrides_off_which_device_deny_needs():
    """The wording above holds only while app-cloudrun refuses dashboard
    admins, so FORGD_OVERRIDES_ENABLED is never set and the intake never
    reads the overrides object."""
    main = (ROOT / "deploy/terraform/modules/app-cloudrun/main.tf").read_text(encoding="utf-8")
    assert "condition     = !var.dashboard_admins_enabled" in main
    assert '"FORGD_OVERRIDES_ENABLED"' not in main and "FORGD_OVERRIDES_ENABLED =" not in main
