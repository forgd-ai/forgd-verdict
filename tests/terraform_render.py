"""Every resource and data source a module plans, rendered with mocked providers.

`render_many(tmp, [(module_dir, variables), ...], ...)` copies the module's
.tf files once per case, runs one `terraform test` with a run per case and
each provider mocked, and returns, per case, every resource and data source
in the module by address, with the value terraform computed for it after a
mocked apply: an object, a list under count, a map under for_each. Nothing
reaches a cloud. The value comes back through a failed assertion's error
message, the one place `terraform test` prints an expression's value.

Each `terraform test` costs a provider start, and each further run in it far
less, so a test file declares its cases at import on a `Batch` and they run
together the first time one is read: `Renders` for a module,
`EditedRenders` for copies of one with edits to its main.tf, `Evaluations`
for provider-free .tf files (a module's variables and expressions built
from its locals), and `Stacks` for examples/aks with its modules.

A mock provider fills every computed attribute with a random string, and the
provider still validates what it receives, so the attributes other resources
read (ARNs, emails, ids) are pinned by `overrides`. Any attribute left
random is found by rendering twice and dropped from both sides of a
comparison by `diff`.

Providers come from the module's own `.terraform/providers`, which
`terraform init` in the module leaves behind; CI's validate step runs it
before the tests.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

terraform = shutil.which("terraform")

ADDRESS = re.compile(r'^(resource|data) "(\w+)" "(\w+)"', re.M)

MISSING = object()


def addresses(module: Path) -> list[tuple[str, str, str]]:
    return [a for f in sorted(module.glob("*.tf")) for a in ADDRESS.findall(f.read_text(encoding="utf-8"))]


def _require(ok: bool, why: str) -> None:
    """Missing in CI is a broken workflow, not a reason to pass; missing
    locally skips."""
    if ok:
        return
    if os.environ.get("CI"):
        raise AssertionError(why)
    pytest.skip(why)


def plugin_dir(module: Path) -> Path:
    """The module's installed providers, on a terraform with mock providers
    and `terraform test -json` (1.7 or later)."""
    out = subprocess.run([terraform, "version", "-json"], capture_output=True, text=True,
                         timeout=60, check=True)
    version = tuple(int(v) for v in json.loads(out.stdout)["terraform_version"].split(".")[:2])
    _require(version >= (1, 7), f"terraform {version} has no mock providers; 1.7 or later renders")
    found = module / ".terraform" / "providers"
    _require(found.is_dir(), f"{found} is missing: run "
             f"`terraform -chdir={module} init -backend=false` to render it")
    return found


def _hcl(value) -> str:
    return json.dumps(value)


class Refused(AssertionError):
    """Terraform refused a configuration; the message is its errors."""


def _test_file(cases: list[tuple[Path, dict]], providers: list[str], mock_data: dict[str, dict],
               overrides: Callable[[str, str, str], dict]) -> str:
    """One run per case, each applying its own copy of a module as `./case<i>`
    with a state of its own, so no run sees another's values. The runs are
    parallel, which also keeps one that terraform refuses from skipping the
    runs after it."""
    out = []
    for p in providers:
        out.append(f'mock_provider "{p}" {{')
        for kind, defaults in mock_data.items():
            if kind.startswith(p + "_"):
                out.append(f'  mock_data "{kind}" {{\n    defaults = {_hcl(defaults)}\n  }}')
        out.append("}")
    for i, (module, variables) in enumerate(cases):
        out.append(f'run "case{i}" {{\n  command   = apply\n  parallel  = true\n  state_key = "case{i}"\n'
                   f'  module {{\n    source = "./case{i}"\n  }}')
        out.append("  variables {")
        out.extend(f"    {k} = {_hcl(v)}" for k, v in variables.items())
        out.append("  }")
        dump = []
        for block, kind, name in addresses(module):
            ref = f"data.{kind}.{name}" if block == "data" else f"{kind}.{name}"
            dump.append(f'      "{ref}" = {ref}')
            values = overrides(block, kind, name)
            if values:
                target = "override_data" if block == "data" else "override_resource"
                out.append(f"  {target} {{\n    target = {ref}\n    values = {_hcl(values)}\n  }}")
        out.append("  assert {")
        out.append('    condition     = var.render_never == "fails"')
        # Mocked values only, so a sensitive attribute is safe to print.
        out.append("    error_message = nonsensitive(sensitive(jsonencode({\n" + "\n".join(dump) + "\n    })))")
        out.append("  }\n}")
    return "\n".join(out) + "\n"


def _required_providers(cases: list[tuple[Path, dict]]) -> str:
    """The root's `terraform` block: the first case module's
    `required_providers`. A mock_provider names a provider of the root, which
    without this resolves a short name like azapi to hashicorp/azapi."""
    for f in sorted(cases[0][0].glob("*.tf")):
        text = f.read_text(encoding="utf-8")
        start = text.find("required_providers {")
        if start < 0:
            continue
        depth = 0
        for end in range(start, len(text)):
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            if text[end] == "}" and depth == 0:
                return f"terraform {{\n  {text[start:end + 1]}\n}}\n"
    return ""


def render_many(tmp: Path, cases: list[tuple[Path, dict]], *, providers: list[str], plugins: Path,
                mock_data: dict[str, dict], overrides: Callable[[str, str, str], dict]) -> list[dict | Refused]:
    """Each (module, variables) in `cases` rendered, in one `terraform test`:
    its rendering, or for a case terraform refuses, a Refused holding its
    errors."""
    if tmp.exists():
        shutil.rmtree(tmp)
    (tmp / "tests").mkdir(parents=True)
    (tmp / "main.tf").write_text(_required_providers(cases), encoding="utf-8")
    for i, (module, _) in enumerate(cases):
        case = tmp / f"case{i}"
        case.mkdir()
        for f in [*module.glob("*.tf"), *module.glob("*.json")]:
            shutil.copy(f, case / f.name)
        (case / "render.tf").write_text(
            'variable "render_never" {\n  type    = string\n  default = "never"\n}\n', encoding="utf-8")
    (tmp / "tests" / "render.tftest.hcl").write_text(
        _test_file(cases, providers, mock_data, overrides), encoding="utf-8")
    return _run_tests(tmp, len(cases), [f"-plugin-dir={plugins}"])


def _run_tests(tmp: Path, n: int, init_args: list[str] = ()) -> list[dict | Refused]:
    """`terraform test` in `tmp`, whose runs `case0`..`case<n-1>` each fail
    assertions whose messages are JSON objects: per run, those objects
    merged, or a Refused holding the run's errors. A message that reads an
    unknown value comes back empty and adds nothing."""
    init = subprocess.run([terraform, f"-chdir={tmp}", "init", "-input=false", "-no-color", *init_args],
                          capture_output=True, text=True, timeout=300)
    assert init.returncode == 0, init.stderr
    run = subprocess.run([terraform, f"-chdir={tmp}", "test", "-json", "-no-color"],
                         capture_output=True, text=True, timeout=300 + 10 * n)
    rendered, errors = {}, {}
    for line in run.stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        diag = event.get("diagnostic") or {}
        if diag.get("summary") == "Test assertion failed":
            rendered.setdefault(event.get("@testrun"), {}).update(json.loads(diag.get("detail") or "{}"))
        elif diag.get("severity") == "error":
            errors.setdefault(event.get("@testrun"), []).append(f"{diag.get('summary')}: {diag.get('detail')}")
    tail = [run.stdout[-4000:] + run.stderr[-4000:]]
    return [rendered[f"case{i}"] if f"case{i}" in rendered
            else Refused("\n".join(errors.get(f"case{i}") or errors.get(None) or tail))
            for i in range(n)]


OUTPUT = re.compile(r'^output "(\w+)"', re.M)


def evaluate_many(tmp: Path, cases: list[tuple[dict[str, str], dict]], command: str = "apply") -> list[dict | Refused]:
    """Each (files, variables) in `cases`, a module of .tf files by name that
    needs no provider and the variables to give it, applied in one
    `terraform test` (or only planned, with `command="plan"`): its outputs
    by name, sensitive ones included, or for a case terraform refuses, a
    Refused holding its errors. Each output has an assertion of its own, so
    under plan one whose value is unknown is left out and the rest come
    back."""
    if tmp.exists():
        shutil.rmtree(tmp)
    (tmp / "tests").mkdir(parents=True)
    (tmp / "main.tf").write_text("", encoding="utf-8")
    runs = []
    for i, (files, variables) in enumerate(cases):
        case = tmp / f"case{i}"
        case.mkdir()
        for name, text in files.items():
            (case / name).write_text(text, encoding="utf-8")
        (case / "render.tf").write_text(
            'variable "render_never" {\n  type    = string\n  default = "never"\n}\n', encoding="utf-8")
        outputs = [o for text in files.values() for o in OUTPUT.findall(text)]
        dumps = [f'{{ "{o}" = output.{o} }}' for o in outputs] or ["{}"]
        runs.append(f'run "case{i}" {{\n  command   = {command}\n  parallel  = true\n  state_key = "case{i}"\n'
                    f'  module {{\n    source = "./case{i}"\n  }}\n  variables {{\n'
                    + "".join(f"    {k} = {_hcl(v)}\n" for k, v in variables.items()) + "  }\n"
                    + "".join('  assert {\n    condition     = var.render_never == "fails"\n'
                              f"    error_message = nonsensitive(sensitive(jsonencode({d})))\n  }}\n"
                              for d in dumps)
                    + "}\n")
    (tmp / "tests" / "evaluate.tftest.hcl").write_text("".join(runs), encoding="utf-8")
    return _run_tests(tmp, len(cases))


def _or_raise(got: dict | Refused) -> dict:
    if isinstance(got, Refused):
        raise got
    return got


def render_once(tmp: Path, module: Path, variables: dict, **kw) -> dict:
    """`module` rendered once with `variables`. Raises Refused with
    terraform's errors when it refuses them."""
    [got] = render_many(tmp, [(module, variables)], **kw)
    return _or_raise(got)


def _noise(a, b, path=()) -> set[tuple]:
    """Paths whose values differ between two renders of the same inputs."""
    if isinstance(a, dict) and isinstance(b, dict) and a.keys() == b.keys():
        return set().union(*(_noise(a[k], b[k], path + (k,)) for k in a)) if a else set()
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return set().union(*(_noise(x, y, path + (i,)) for i, (x, y) in enumerate(zip(a, b, strict=True)))) if a else set()
    return set() if a == b else {path}


def render_twice(tmp: Path, cases: list[tuple[Path, dict]], **kw) -> list[tuple[dict, set[tuple]]]:
    """Each case's rendering, and the paths in it a mock left random, found
    by rendering every case twice in one `terraform test`."""
    got = [_or_raise(g) for g in render_many(tmp, [c for c in cases for _ in (0, 1)], **kw)]
    return [(got[2 * i], _noise(got[2 * i], got[2 * i + 1])) for i in range(len(cases))]


# Set by conftest to a directory every xdist worker of one run shares.
CACHE: Path | None = None


class Batch(Mapping):
    """Cases registered at import with `add`, which returns each one's key,
    computed together the first time any of them is read, so a test file
    declares each case beside the test that reads it and every case is known
    before the first terraform run. Under xdist the first worker to read
    computes them, holding a lock in CACHE, and the others read its result.
    Reading a case terraform refused raises Refused with its errors."""

    def __init__(self, name: str):
        self.name = name
        self.cases: dict[str, object] = {}
        self._got: dict | None = None

    def _register(self, case) -> str:
        assert self._got is None, "a case added after the cases ran"
        key = json.dumps(case, sort_keys=True)
        self.cases.setdefault(key, case)
        return key

    def _fingerprint(self) -> object:
        """Everything besides the cases that the results depend on."""
        return None

    def _compute(self, tmp: Path) -> dict:
        """key -> {"refused": errors} or what `__getitem__` returns, under "got"."""
        raise NotImplementedError

    def _load(self) -> dict:
        if self._got is None:
            blob = json.dumps([type(self).__name__, self.name, self._fingerprint(), self.cases],
                              sort_keys=True, default=str)
            key = hashlib.sha256(blob.encode()).hexdigest()[:20]
            if CACHE is None:
                got = self._compute(Path(tempfile.mkdtemp(prefix="batch-")))
            else:
                with open(CACHE / f"{key}.lock", "w") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    done = CACHE / f"{key}.json"
                    if done.exists():
                        got = json.loads(done.read_text(encoding="utf-8"))
                    else:
                        got = self._compute(CACHE / key)
                        done.write_text(json.dumps(got), encoding="utf-8")
            self._got = got
        return self._got

    def _case(self, key: str) -> dict:
        got = self._load()[key]
        if "refused" in got:
            raise Refused(got["refused"])
        return got

    def __getitem__(self, key: str):
        return self._case(key)["got"]

    def refused(self, key: str) -> str | None:
        """Terraform's errors for the case, or None when it accepted it."""
        return self._load()[key].get("refused")

    def __iter__(self):
        return iter(self.cases)

    def __len__(self) -> int:
        return len(self.cases)


class Renders(Batch):
    """Cases of one module, each a dict of variables over `base`, rendered
    together in one `terraform test`; reading a key gives that case's
    rendering. With `twice`, `noise(key)` gives the paths a mock left random
    in that case. `module_dir` renders another copy of the module, such as
    a pinned baseline or an edited one, with the providers installed in
    `plugins_from`, by default the module `name`."""

    def __init__(self, name: str, base: dict | None = None, *, module_dir: Path | None = None,
                 plugins_from: Path | None = None, twice: bool = False, **config):
        super().__init__(name)
        self.base, self.twice = base or {}, twice
        self.module_dir = module_dir or module(name)
        self.plugins_from = plugins_from or (module(name) if module(name).is_dir() else self.module_dir)
        self.config = config or MODULES[name]

    def add(self, **variables) -> str:
        """The key of the case `base` with `variables` over it."""
        return self._register({**self.base, **variables})

    def _fingerprint(self) -> object:
        files = {f.name: f.read_text(encoding="utf-8")
                 for f in sorted([*self.module_dir.glob("*.tf"), *self.module_dir.glob("*.json")])}
        config = {k: getattr(v, "__qualname__", v) for k, v in self.config.items()}
        return [files, self.twice, config]

    def _compute(self, tmp: Path) -> dict:
        kw = {**self.config, "plugins": plugin_dir(self.plugins_from)}
        cases = [(self.module_dir, v) for v in self.cases.values()]
        if self.twice:
            try:
                return {k: {"got": r, "noise": sorted(map(list, n))} for k, (r, n)
                        in zip(self.cases, render_twice(tmp, cases, **kw), strict=True)}
            except Refused as e:
                return dict.fromkeys(self.cases, {"refused": str(e)})
        return {k: {"refused": str(r)} if isinstance(r, Refused) else {"got": r, "noise": []}
                for k, r in zip(self.cases, render_many(tmp, cases, **kw), strict=True)}

    def noise(self, key: str) -> set[tuple]:
        assert self.twice, "rendered once: no noise to give"
        return {tuple(p) for p in self._case(key)["noise"]}


class Evaluations(Batch):
    """Provider-free cases, each a dict of .tf files by name and the
    variables to apply them with, evaluated together in one `terraform
    test`; reading a key gives that case's outputs by name. With
    `command="plan"` the cases are planned and not applied, so a
    precondition terraform defers to apply does not run."""

    def __init__(self, name: str, command: str = "apply"):
        super().__init__(name)
        self.command = command

    def _fingerprint(self) -> object:
        return self.command

    def add(self, files: dict[str, str], **variables) -> str:
        """The key of `files` applied with `variables`."""
        return self._register([files, variables])

    def _compute(self, tmp: Path) -> dict:
        return {k: {"refused": str(r)} if isinstance(r, Refused) else {"got": r}
                for k, r in zip(self.cases, evaluate_many(tmp, list(self.cases.values()), self.command), strict=True)}


class EditedRenders(Batch):
    """Cases of module `name`, each a list of edits to its main.tf and the
    variables to render the edited copy with, rendered together in one
    `terraform test`; reading a key gives that case's rendering. An edit is
    (now, then) or (now, then, first): `now` replaced by `then` once, where
    `now` must occur exactly once, or with `first` true at its first
    occurrence. The edits are checked when a case is added."""

    def __init__(self, name: str):
        super().__init__(name)
        self.module_dir = module(name)

    def _edit(self, edits) -> str:
        main = (self.module_dir / "main.tf").read_text(encoding="utf-8")
        for now, then, *first in edits:
            assert (now in main) if any(first) else main.count(now) == 1, now
            main = main.replace(now, then, 1)
        return main

    def add(self, edits: list[tuple], **variables) -> str:
        """The key of the module with `edits`, rendered with `variables`."""
        self._edit(edits)
        return self._register([[list(e) for e in edits], variables])

    def _fingerprint(self) -> object:
        return {f.name: f.read_text(encoding="utf-8") for f in sorted(self.module_dir.glob("*.tf"))}

    def _compute(self, tmp: Path) -> dict:
        cases = []
        for i, (edits, variables) in enumerate(self.cases.values()):
            src = tmp / "modules" / f"case{i}"
            src.mkdir(parents=True)
            for f in self.module_dir.glob("*.tf"):
                shutil.copy(f, src / f.name)
            (src / "main.tf").write_text(self._edit(edits), encoding="utf-8")
            cases.append((src, variables))
        got = render_many(tmp / "render", cases, **MODULES[self.name],
                                           plugins=plugin_dir(self.module_dir))
        return {k: {"refused": str(r)} if isinstance(r, Refused) else {"got": r}
                for k, r in zip(self.cases, got, strict=True)}




def versus_baseline(baseline: Renders, current: Renders, keys: tuple[str, str]) -> list[str]:
    """Every difference between the baseline's case and the current one's,
    outside paths random in both."""
    old, new = keys
    return diff(baseline[old], current[new], baseline.noise(old) & current.noise(new))


def _empty(value) -> bool:
    return value in ([], {}, None)


def diff(old: dict, new: dict, noise: set[tuple]) -> list[str]:
    """Every difference between two renderings, outside paths random in both.
    An address only the new rendering has must render as nothing: a count or
    for_each that is empty."""
    found = []

    def walk(a, b, path):
        if path in noise:
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(a.keys() | b.keys(), key=str):
                walk(a.get(k, MISSING), b.get(k, MISSING), path + (k,))
        elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
            for i, (x, y) in enumerate(zip(a, b, strict=True)):
                walk(x, y, path + (i,))
        elif a != b:
            found.append(f"{'.'.join(map(str, path))}: {_short(a)} -> {_short(b)}")

    for address in sorted(old.keys() | new.keys()):
        if address not in old:
            if not _empty(new[address]):
                found.append(f"{address}: new and not empty: {_short(new[address])}")
            continue
        if address not in new:
            found.append(f"{address}: gone")
            continue
        walk(old[address], new[address], (address,))
    return found


def _short(value) -> str:
    return "<absent>" if value is MISSING else json.dumps(value)


# --- the three store modules --------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
BASELINE = Path(__file__).resolve().parent / "pinned" / "store-baseline"
RG = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg"


def _aws(block: str, kind: str, name: str) -> dict:
    if kind == "aws_s3_bucket":
        return {"arn": "arn:aws:s3:::forgd-findings", "id": "forgd-findings"}
    if kind == "aws_iam_role":
        return {"arn": f"arn:aws:iam::111111111111:role/{name}-role"}
    if kind == "aws_iam_policy":
        return {"arn": f"arn:aws:iam::111111111111:policy/{name}-policy"}
    return {}


def _google(block: str, kind: str, name: str) -> dict:
    if kind == "google_service_account":
        email = f"{name}@p.iam.gserviceaccount.com"
        return {"email": email, "member": f"serviceAccount:{email}",
                "id": f"projects/p/serviceAccounts/{email}", "name": f"projects/p/serviceAccounts/{email}"}
    if kind == "google_storage_project_service_account":
        email = "service-1@gs-project-accounts.iam.gserviceaccount.com"
        return {"email_address": email, "member": f"serviceAccount:{email}", "id": email}
    if kind == "google_project_iam_custom_role":
        return {"id": f"projects/p/roles/{name}", "name": f"projects/p/roles/{name}"}
    return {}


def _azure(block: str, kind: str, name: str) -> dict:
    if kind == "azurerm_storage_account":
        return {"id": f"{RG}/providers/Microsoft.Storage/storageAccounts/forgdfindings"}
    if kind == "azurerm_storage_container":
        return {"id": f"{RG}/providers/Microsoft.Storage/storageAccounts/forgdfindings"
                      "/blobServices/default/containers/findings"}
    if kind == "azurerm_user_assigned_identity":
        digit = {"app": "1", "reader": "2", "control": "3", "control_plane": "5", "alb_controller": "6"}[name]
        return {"id": f"{RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}",
                "principal_id": f"{digit * 8}-0000-0000-0000-000000000000",
                "client_id": f"{digit * 8}-1111-1111-1111-111111111111",
                "tenant_id": "00000000-0000-0000-0000-000000000000"}
    if kind == "azurerm_resource_group":
        return {"id": RG}
    if kind == "azurerm_role_definition":
        return {"role_definition_resource_id":
                f"{RG}/providers/Microsoft.Authorization/roleDefinitions/44444444-0000-0000-0000-000000000000"}
    return {}


STORES = {
    "store-s3": {"providers": ["aws"], "overrides": _aws,
                 "mock_data": {"aws_iam_policy_document": {"json": "{}", "minified_json": "{}"}}},
    "store-gcs": {"providers": ["google"], "overrides": _google, "mock_data": {}},
    "store-azure": {"providers": ["azurerm"], "overrides": _azure, "mock_data": {}},
}


# --- the app modules ----------------------------------------------------------

APP_BASELINE = Path(__file__).resolve().parent / "pinned" / "app-baseline"


def _aca(block: str, kind: str, name: str) -> dict:
    if kind == "azurerm_container_app_environment":
        return {"id": f"{RG}/providers/Microsoft.App/managedEnvironments/{name}"}
    if kind == "azurerm_container_app":
        return {"id": f"{RG}/providers/Microsoft.App/containerApps/{name}"}
    return {}


ACCOUNT = "111111111111"
_ECS_ARNS = {
    "aws_iam_role": "arn:aws:iam::{a}:role/{n}",
    "aws_lb": "arn:aws:elasticloadbalancing:us-east-1:{a}:loadbalancer/app/{n}/1",
    "aws_lb_target_group": "arn:aws:elasticloadbalancing:us-east-1:{a}:targetgroup/{n}/1",
    "aws_lb_listener": "arn:aws:elasticloadbalancing:us-east-1:{a}:listener/app/lb/1/{n}",
    "aws_ecs_cluster": "arn:aws:ecs:us-east-1:{a}:cluster/{n}",
    "aws_cloudwatch_log_group": "arn:aws:logs:us-east-1:{a}:log-group:{n}",
    "aws_ecs_task_definition": "arn:aws:ecs:us-east-1:{a}:task-definition/{n}:1",
}


def _ecs(block: str, kind: str, name: str) -> dict:
    arn = _ECS_ARNS.get(kind)
    return {"arn": arn.format(a=ACCOUNT, n=name)} if arn else {}


APPS = {
    "app-aca": {"providers": ["azurerm", "azapi"], "overrides": _aca, "mock_data": {}},
    "app-ecs": {"providers": ["aws"], "overrides": _ecs, "mock_data": {
        "aws_partition": {"partition": "aws", "dns_suffix": "amazonaws.com"},
        "aws_region": {"name": "us-east-1", "region": "us-east-1"},
        "aws_caller_identity": {"account_id": ACCOUNT},
    }},
    "app-cloudrun": {"providers": ["google"], "overrides": _google,
                     "mock_data": {"google_project": {"number": "123456789"}}},
}


# --- the cluster modules ------------------------------------------------------

_EKS_ARNS = {
    "aws_iam_role": "arn:aws:iam::{a}:role/{n}",
    "aws_iam_policy": "arn:aws:iam::{a}:policy/{n}",
    "aws_kms_key": "arn:aws:kms:us-east-1:{a}:key/00000000-0000-0000-0000-000000000000",
    "aws_iam_openid_connect_provider": "arn:aws:iam::{a}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/{n}",
}


def _eks(block: str, kind: str, name: str) -> dict:
    if kind == "aws_launch_template":
        return {"id": "lt-0123456789abcdef0", "latest_version": 1}
    if kind == "aws_eks_cluster":
        return {"arn": f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/{name}",
                "identity": [{"oidc": [{"issuer": "https://oidc.eks.us-east-1.amazonaws.com/id/0"}]}]}
    arn = _EKS_ARNS.get(kind)
    return {"arn": arn.format(a=ACCOUNT, n=name)} if arn else {}


CLUSTERS = {
    "cluster-eks": {"providers": ["aws"], "overrides": _eks, "mock_data": {
        "aws_partition": {"partition": "aws", "dns_suffix": "amazonaws.com"},
        "aws_region": {"name": "us-east-1", "region": "us-east-1"},
        "aws_caller_identity": {"account_id": ACCOUNT},
        "aws_iam_policy_document": {"json": "{}", "minified_json": "{}"},
    }},
}
MODULES = {**STORES, **APPS, **CLUSTERS}


def module(name: str) -> Path:
    return ROOT / "deploy" / "terraform" / "modules" / name


def baseline(name: str) -> Path:
    return (APP_BASELINE if name in APPS else BASELINE) / name


def render_module(tmp: Path, name: str, variables: dict) -> dict:
    """The current module `name`, rendered once with `variables`."""
    return render_once(tmp, module(name), variables, **MODULES[name],
                       plugins=plugin_dir(module(name)))


# --- examples/aks, rendered with every module it composes -----------------------

TERRAFORM = ROOT / "deploy" / "terraform"
STACK_EDITS = {("cluster-aks", "main.tf"): [(
    "azurerm_kubernetes_cluster.this.kubelet_identity[0].object_id",
    'try(azurerm_kubernetes_cluster.this.kubelet_identity[0].object_id, "00000000-0000-0000-0000-000000000000")')]}
MODULE_BLOCK = re.compile(r'^module "(\w+)" \{\n(.*?)^\}', re.M | re.S)


def _aks_stack(block: str, kind: str, name: str) -> dict:
    if kind == "azurerm_kubernetes_cluster":
        return {"oidc_issuer_url": "https://issuer.example/", "name": "aks-forgd-verdict",
                "kubelet_identity": [{"object_id": "00000000-0000-0000-0000-000000000009",
                                      "client_id": "", "user_assigned_identity_id": ""}]}
    return _azure(block, kind, name)


def _stack_tree(tmp: Path, source: Path) -> Path:
    """examples/aks and its modules, laid out as in the repository, from
    `source`, a directory laid out the same way; a module `source` does not
    hold comes from the repository. Each module gets a sensitive `render` output holding every resource it
    declares, and the root one per module returning it, because a test's
    assertion cannot read a child module's resources directly. The empty
    backend block is dropped: `terraform test` does not use it, and `init`
    would ask for its settings.

    The kubelet identity is read with `try` in both copies. A mock plans the
    computed `kubelet_identity` block as an empty list, so indexing it fails
    a plan that has no override for it, as in
    tests/test_cluster_aks_plan_time.py."""
    example = source / "examples" / "aks"
    sources = {}
    for m in MODULE_BLOCK.finditer((example / "main.tf").read_text(encoding="utf-8")):
        src = re.search(r'source\s*=\s*"\.\./\.\./modules/([\w-]+)"', m.group(2)).group(1)
        own = source / "modules" / src
        sources[src] = own if own.is_dir() else TERRAFORM / "modules" / src
    root = tmp / "examples" / "aks"
    root.mkdir(parents=True)
    for f in example.glob("*.tf"):
        text = f.read_text(encoding="utf-8")
        (root / f.name).write_text(re.sub(r'^\s*backend "azurerm" \{\}\n', "", text, flags=re.M),
                                   encoding="utf-8")
    for name, src in sources.items():
        dst = tmp / "modules" / name
        dst.mkdir(parents=True)
        for f in src.glob("*.tf"):
            text = f.read_text(encoding="utf-8")
            for now, then in STACK_EDITS.get((name, f.name), ()):
                assert text.count(now) == 1, now
                text = text.replace(now, then)
            (dst / f.name).write_text(text, encoding="utf-8")
        refs = [f"{kind}.{res}" for block, kind, res in addresses(src) if block == "resource"]
        (dst / "render.tf").write_text(
            'output "render" {\n  sensitive = true\n  value = {\n'
            + "".join(f'    "{r}" = {r}\n' for r in refs) + "  }\n}\n", encoding="utf-8")
    (root / "render.tf").write_text(
        'variable "render_never" {\n  type    = string\n  default = "never"\n}\n'
        + "".join(f'output "render_{m.group(1)}" {{\n  sensitive = true\n  value     = module.{m.group(1)}\n}}\n'
                  for m in MODULE_BLOCK.finditer((example / "main.tf").read_text(encoding="utf-8"))),
        encoding="utf-8")
    return root


class StackRefused(Refused):
    """Terraform refused the stack's configuration; the message is its errors."""


def _stack_run(i: int, case: Path, source: Path, variables: dict) -> str:
    """The run that applies the stack laid out in `case`, from `source`, with
    `variables`, and dumps every module's resources and the example's data
    sources."""
    example = source / "examples" / "aks"
    blocks = list(MODULE_BLOCK.finditer((example / "main.tf").read_text(encoding="utf-8")))
    out = [f'run "case{i}" {{\n  command   = apply\n  parallel  = true\n  state_key = "case{i}"\n'
           f'  module {{\n    source = "./case{i}/examples/aks"\n  }}\n  variables {{']
    out.extend(f"    {k} = {_hcl(v)}" for k, v in variables.items())
    out.append("  }")
    for m in blocks:
        src = re.search(r'source\s*=\s*"\.\./\.\./modules/([\w-]+)"', m.group(2)).group(1)
        if re.search(r"^\s*count\s*=", m.group(2), re.M):
            continue
        for block, kind, name in addresses(case / "modules" / src):
            values = _aks_stack(block, kind, name)
            if values and block == "resource":
                out.append(f"  override_resource {{\n    target = module.{m.group(1)}.{kind}.{name}\n"
                           f"    values = {_hcl(values)}\n  }}")
    dump = [f'      "module.{m.group(1)}" = output.render_{m.group(1)}' for m in blocks]
    dump += [f'      "data.{kind}.{name}" = data.{kind}.{name}'
             for block, kind, name in addresses(example) if block == "data"]
    out.append("  assert {")
    out.append('    condition     = var.render_never == "fails"')
    out.append("    error_message = nonsensitive(sensitive(jsonencode({\n" + "\n".join(dump) + "\n    })))")
    out.append("  }\n}")
    return "\n".join(out)


def render_aks_stacks(tmp: Path, cases: list[tuple[Path, dict]]) -> list[dict | StackRefused]:
    """examples/aks rendered once per (source, variables) in `cases`, in one
    `terraform test`: every module's resources under `module.<name>`, or for
    a case terraform rejects, a StackRefused holding its errors. `source` is
    laid out like deploy/terraform and holds examples/aks and any modules to
    use in place of the repository's."""
    if tmp.exists():
        shutil.rmtree(tmp)
    (tmp / "tests").mkdir(parents=True)
    (tmp / "main.tf").write_text(
        'terraform {\n  required_providers {\n    azurerm = {\n      source = "hashicorp/azurerm"\n'
        "    }\n  }\n}\n", encoding="utf-8")
    runs = []
    for i, (source, variables) in enumerate(cases):
        _stack_tree(tmp / f"case{i}", source)
        runs.append(_stack_run(i, tmp / f"case{i}", source, variables))
    (tmp / "tests" / "render.tftest.hcl").write_text("\n".join([
        'mock_provider "azurerm" {',
        '  mock_data "azurerm_resource_group" {',
        f'    defaults = {_hcl({"location": "uksouth", "id": RG})}',
        "  }",
        "}",
        *runs,
    ]) + "\n", encoding="utf-8")
    got = _run_tests(tmp, len(cases), [f"-plugin-dir={plugin_dir(TERRAFORM / 'examples' / 'aks')}"])
    return [StackRefused(str(g)) if isinstance(g, Refused) else g for g in got]


def render_aks_stack_once(tmp: Path, variables: dict, *, source: Path = TERRAFORM) -> dict:
    """examples/aks rendered once with `variables`, every module's resources
    under `module.<name>`. Raises StackRefused with terraform's errors when
    it rejects the inputs."""
    [got] = render_aks_stacks(tmp, [(source, variables)])
    return _or_raise(got)


class Stacks(Batch):
    """Cases of examples/aks, each a source laid out like deploy/terraform
    and the variables to give it over `base`, rendered together in one
    `terraform test`; reading a key gives that case's rendering, every
    module's resources under `module.<name>`. With `twice`, `noise(key)`
    gives the paths a mock left random in that case."""

    def __init__(self, name: str, base: dict | None = None, *, twice: bool = False):
        super().__init__(name)
        self.base, self.twice = base or {}, twice

    def add(self, *, source: Path = TERRAFORM, **variables) -> str:
        """The key of examples/aks from `source` with `variables` over `base`."""
        return self._register([str(source), {**self.base, **variables}])

    def _fingerprint(self) -> object:
        roots = sorted({TERRAFORM, *(Path(src) for src, _ in self.cases.values())})
        files = {str(f): f.read_text(encoding="utf-8") for root in roots
                 for f in sorted(root.rglob("*.tf")) if ".terraform" not in f.parts}
        return [files, self.twice, sorted(map(list, STACK_EDITS.items()))]

    def _compute(self, tmp: Path) -> dict:
        n = 2 if self.twice else 1
        cases = [(Path(src), v) for src, v in self.cases.values() for _ in range(n)]
        got = render_aks_stacks(tmp, cases)
        out = {}
        for j, key in enumerate(self.cases):
            runs = got[n * j:n * j + n]
            refused = next((r for r in runs if isinstance(r, Refused)), None)
            if refused is not None:
                out[key] = {"refused": str(refused)}
            else:
                noise = _noise(runs[0], runs[1]) if self.twice else set()
                out[key] = {"got": runs[0], "noise": sorted(map(list, noise))}
        return out

    def noise(self, key: str) -> set[tuple]:
        assert self.twice, "rendered once: no noise to give"
        return {tuple(p) for p in self._case(key)["noise"]}
