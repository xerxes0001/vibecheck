import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from vibecheck.checks import build_check_context
from vibecheck.checks.manifest_parsers import PackageSpec, parse_manifests
from vibecheck.checks.nonexistent_packages import NonexistentPackagesCheck
from vibecheck.checks.package_intel import (
    LookupResult,
    PackageIntel,
    PackageLookup,
    lookup_package,
)
from vibecheck.checks.typosquat_data import closest_typosquat
from vibecheck.config import load_config
from vibecheck.filesystem import build_file_index
from vibecheck.ignore import load_ignore_matcher
from vibecheck.models import ScannerState

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "checks_v2"


def _index(path: Path):
    config = load_config(path)
    return build_file_index(
        path,
        config=config,
        matcher=load_ignore_matcher(path, config),
    )


def _write_dependency_tree(root: Path, *, direct_manifests: bool) -> None:
    if direct_manifests:
        (root / "package.json").write_text(
            '{"dependencies": {"react": "^18.2.0"}}\n',
            encoding="utf-8",
        )
        (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (root / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {'
        '"": {"dependencies": {"react": "^18.2.0"}}, '
        '"node_modules/react": {"version": "18.2.0"}, '
        '"node_modules/lodash": {"version": "4.17.21"}}}\n',
        encoding="utf-8",
    )
    (root / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '6.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      react:\n"
        "        specifier: ^18.2.0\n"
        "        version: 18.2.0\n"
        "packages:\n"
        "  /react@18.2.0:\n"
        "    resolution: {integrity: sha512-example}\n"
        "  /lodash@4.17.21:\n"
        "    resolution: {integrity: sha512-example}\n",
        encoding="utf-8",
    )
    (root / "yarn.lock").write_text(
        'react@^18.2.0:\n  version "18.2.0"\n\n'
        'lodash@^4.17.21:\n  version "4.17.21"\n',
        encoding="utf-8",
    )
    (root / "bun.lock").write_text(
        '{"lockfileVersion": 0, '
        '"workspaces": {"": {"dependencies": {"react": "^18.2.0"}}}, '
        '"packages": {"react": ["react@18.2.0"], '
        '"lodash": ["lodash@4.17.21"]}}\n',
        encoding="utf-8",
    )
    (root / "uv.lock").write_text(
        'version = 1\n\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
        '[[package]]\nname = "urllib3"\nversion = "2.0.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )
    (root / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n\n'
        '[[package]]\nname = "urllib3"\nversion = "2.0.0"\n',
        encoding="utf-8",
    )


def test_parse_manifests_handles_all_nine_formats():
    index = _index(FIXTURES / "manifests")
    specs = parse_manifests(index)

    by_source = {}
    for spec in specs:
        by_source.setdefault(spec.declared_in, set()).add((spec.name, spec.ecosystem))

    assert len(specs) == 25
    assert by_source["requirements.txt"] == {("requests", "pypi"), ("django", "pypi")}
    assert by_source["pyproject.toml"] == {
        ("fastapi", "pypi"),
        ("pydantic", "pypi"),
        ("pytest", "pypi"),
        ("ruff", "pypi"),
        ("typing-extensions", "pypi"),
    }
    assert by_source["uv.lock"] == {("requests", "pypi"), ("urllib3", "pypi")}
    assert by_source["poetry.lock"] == {
        ("pendulum", "pypi"),
        ("python-dateutil", "pypi"),
    }
    assert by_source["package.json"] == {
        ("@scope/pkg", "npm"),
        ("react", "npm"),
        ("vitest", "npm"),
    }
    assert by_source["package-lock.json"] == {
        ("@scope/pkg", "npm"),
        ("lodash", "npm"),
        ("react", "npm"),
        ("vitest", "npm"),
    }
    assert by_source["pnpm-lock.yaml"] == {
        ("@scope/pkg", "npm"),
        ("lodash", "npm"),
        ("react", "npm"),
    }
    assert by_source["yarn.lock"] == {("lodash", "npm"), ("react", "npm")}
    assert by_source["bun.lock"] == {
        ("lodash", "npm"),
        ("react", "npm"),
    }


def test_parse_manifests_preserves_versions_directness_and_stable_order():
    specs = parse_manifests(_index(FIXTURES / "manifests"))
    by_key = {
        (spec.declared_in, spec.name): spec
        for spec in specs
    }

    assert by_key[("requirements.txt", "requests")] == PackageSpec(
        name="requests",
        ecosystem="pypi",
        version_spec="==2.31.0",
        declared_in="requirements.txt",
        line=2,
        direct=True,
    )
    assert by_key[("uv.lock", "requests")].direct is True
    assert by_key[("uv.lock", "urllib3")].direct is False
    assert by_key[("package-lock.json", "@scope/pkg")].direct is True
    assert by_key[("package-lock.json", "lodash")].direct is False
    assert by_key[("pnpm-lock.yaml", "react")].version_spec == "^18.2.0"
    assert specs == tuple(
        sorted(
            specs,
            key=lambda spec: (
                spec.ecosystem,
                spec.name,
                spec.declared_in,
                spec.line if spec.line is not None else 0,
            ),
        )
    )


def test_direct_manifests_mark_every_declared_dependency_direct(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"react": "^18.2.0"},
                "devDependencies": {"vitest": "^1.0.0"},
                "optionalDependencies": {"fsevents": "^2.3.0"},
                "peerDependencies": {"react-dom": "^18.2.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["pydantic>=2"]\n'
        '[project.optional-dependencies]\nweb = ["fastapi>=0.100"]\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("ruff==0.5.0\n", encoding="utf-8")
    (tmp_path / "requirements_test.txt").write_text("mypy==1.0\n", encoding="utf-8")

    by_key = {
        (spec.declared_in, spec.name): spec
        for spec in parse_manifests(_index(tmp_path))
    }

    for name in ("react", "vitest", "fsevents", "react-dom"):
        assert by_key[("package.json", name)].direct is True
    for name in ("pydantic", "fastapi"):
        assert by_key[("pyproject.toml", name)].direct is True
    for source, name in (
        ("requirements.txt", "requests"),
        ("requirements-dev.txt", "ruff"),
        ("requirements_test.txt", "mypy"),
    ):
        assert by_key[(source, name)].direct is True


def test_lockfiles_are_transitive_except_for_direct_manifests(tmp_path):
    _write_dependency_tree(tmp_path, direct_manifests=True)

    by_key = {
        (spec.declared_in, spec.name): spec
        for spec in parse_manifests(_index(tmp_path))
    }

    for source, direct_name, transitive_name in (
        ("package-lock.json", "react", "lodash"),
        ("pnpm-lock.yaml", "react", "lodash"),
        ("yarn.lock", "react", "lodash"),
        ("bun.lock", "react", "lodash"),
        ("uv.lock", "requests", "urllib3"),
        ("poetry.lock", "requests", "urllib3"),
    ):
        assert by_key[(source, direct_name)].direct is True
        assert by_key[(source, transitive_name)].direct is False


def test_lockfile_only_roots_and_metadata_are_transitive(tmp_path):
    _write_dependency_tree(tmp_path, direct_manifests=False)

    specs = parse_manifests(_index(tmp_path))

    assert specs
    assert all(spec.direct is False for spec in specs)


def test_requirements_variant_supplies_direct_hints_to_lockfiles(tmp_path):
    (tmp_path / "requirements-dev.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
        '[[package]]\nname = "urllib3"\nversion = "2.0.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )

    by_key = {
        (spec.declared_in, spec.name): spec
        for spec in parse_manifests(_index(tmp_path))
    }

    assert by_key[("uv.lock", "requests")].direct is True
    assert by_key[("uv.lock", "urllib3")].direct is False


def test_malformed_yaml_and_jsonc_add_warnings_without_findings(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        (FIXTURES / "manifests" / "bad-pnpm-lock.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / "bun.lock").write_text(
        (FIXTURES / "manifests" / "bad-bun.lock").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    index = _index(tmp_path)

    assert parse_manifests(index) == ()
    assert any("pnpm-lock.yaml" in warning for warning in index.warnings)
    assert any("bun.lock" in warning for warning in index.warnings)


class _FakeLookup:
    def __init__(self, results: dict[tuple[str, str], LookupResult]) -> None:
        self.results = results
        self.calls: list[tuple[str, str]] = []

    def lookup(self, name: str, ecosystem: str) -> LookupResult:
        self.calls.append((name, ecosystem))
        return self.results.get(
            (name, ecosystem), LookupResult(True, 1000, "found")
        )


def _spec(name: str, ecosystem: str = "pypi") -> PackageSpec:
    return PackageSpec(
        name=name,
        ecosystem=ecosystem,
        version_spec="==1.0",
        declared_in="requirements.txt",
        line=1,
        direct=True,
    )


def test_offline_intel_typosquats_without_any_lookup():
    lookup = _FakeLookup({})
    intel = PackageIntel(lookup=lookup)

    report = intel.run(
        (_spec("reqeusts"), _spec("requests")),
        offline=True,
        cache=None,
    )

    assert lookup.calls == []
    assert any(
        status.name == "package-registry" and status.status is ScannerState.SKIPPED
        for status in report.scanner_statuses
    )
    assert [finding.canonical_rule_id for finding in report.findings] == [
        "vibecheck.supply-chain.typosquat"
    ]
    assert report.packages[0].typosquat_of == "requests"


def test_typosquatting_is_checked_only_for_direct_dependencies():
    intel = PackageIntel(lookup=_FakeLookup({}))

    report = intel.run(
        (
            PackageSpec(
                name="reqeusts",
                ecosystem="pypi",
                version_spec="==1.0",
                declared_in="uv.lock",
                line=3,
                direct=False,
            ),
        ),
        offline=True,
        cache=None,
    )

    assert not [
        finding
        for finding in report.findings
        if finding.canonical_rule_id == "vibecheck.supply-chain.typosquat"
    ]


def test_online_intel_flags_nonexistent_new_and_typosquat_packages():
    lookup = _FakeLookup(
        {
            ("ghostpkg", "pypi"): LookupResult(False, None, "missing"),
            ("brandnewpkg", "pypi"): LookupResult(True, 5, "found"),
            ("reqeusts", "pypi"): LookupResult(True, 900, "found"),
            ("errorpkg", "pypi"): LookupResult(None, None, "unknown"),
        }
    )
    report = PackageIntel(lookup=lookup).run(
        (
            _spec("ghostpkg"),
            _spec("brandnewpkg"),
            _spec("reqeusts"),
            _spec("errorpkg"),
        ),
        offline=False,
        cache=None,
    )

    rules = {finding.canonical_rule_id for finding in report.findings}
    assert "vibecheck.supply-chain.nonexistent-package" in rules
    assert "vibecheck.supply-chain.new-package" in rules
    assert "vibecheck.supply-chain.typosquat" in rules
    assert all("errorpkg" not in finding.title for finding in report.findings)
    assert report.scanner_statuses[0].status is ScannerState.FAILED
    assert "1 of 4" in report.scanner_statuses[0].reason


def test_trusted_globs_suppress_findings_but_remain_recorded():
    lookup = _FakeLookup(
        {("trusted-internal", "pypi"): LookupResult(False, None, "missing")}
    )

    report = PackageIntel(
        lookup=lookup,
        trusted_packages=("trusted-*",),
    ).run((_spec("trusted-internal"),), offline=False, cache=None)

    assert report.findings == ()
    assert report.packages[0].trusted is True
    assert report.packages[0].lookup_status == "missing"


def test_package_intel_reuses_cache_for_identical_lookups():
    lookup = _FakeLookup({("freshpkg", "pypi"): LookupResult(True, 100, "found")})
    cache: dict[str, LookupResult] = {}
    intel = PackageIntel(lookup=lookup)

    first = intel.run((_spec("freshpkg"),), offline=False, cache=cache)
    second = intel.run((_spec("freshpkg"),), offline=False, cache=cache)

    assert len(lookup.calls) == 1
    assert first.packages[0].lookup_status == "found"
    assert second.packages[0].lookup_status == "cached"


class _FakeResponse:
    def __init__(self, payload: dict[str, object], url: str, status: int = 200) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self._url = url
        self.status = status

    def read(self, limit: int = -1) -> bytes:
        return self._body[:limit] if limit >= 0 else self._body

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_package_lookup_parses_registry_age_and_missing_status(monkeypatch):
    old = (datetime.now(UTC) - timedelta(days=5)).isoformat().replace(
        "+00:00", "Z"
    )
    pypi_payload = {
        "info": {"name": "brandnewpkg"},
        "releases": {
            "1.0.0": [{"upload_time_iso_8601": old}],
            "2.0.0": [{"upload_time_iso_8601": old}],
        },
    }
    calls = []

    def fake_urlopen(_opener, request, timeout=0.0):
        url = request.full_url if hasattr(request, "full_url") else str(request)
        calls.append((url, timeout))
        return _FakeResponse(pypi_payload, url)

    monkeypatch.setattr("urllib.request.OpenerDirector.open", fake_urlopen)
    result = PackageLookup(timeout=6.0).lookup("brandnewpkg", "pypi")

    assert result == LookupResult(True, 5, "found")
    assert calls == [("https://pypi.org/pypi/brandnewpkg/json", 6.0)]

    def missing_urlopen(_opener, request, timeout=0.0):
        return _FakeResponse({}, str(request), status=404)

    monkeypatch.setattr("urllib.request.OpenerDirector.open", missing_urlopen)
    missing = PackageLookup().lookup("definitely-absent-e2a9", "npm")
    assert missing.exists is False
    assert missing.status == "missing"


def test_package_lookup_failure_is_unknown_not_a_finding(monkeypatch):
    def broken_urlopen(_opener, _request, timeout=0.0):
        raise OSError("offline")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", broken_urlopen)
    result = PackageLookup().lookup("requests", "pypi")

    assert result == LookupResult(None, None, "unknown")


def test_lookup_package_contract_delegates_to_package_lookup(monkeypatch):
    monkeypatch.setattr(
        PackageLookup,
        "lookup",
        lambda self, name, ecosystem: LookupResult(True, 12, "found"),
    )

    assert lookup_package("requests", "pypi") == LookupResult(True, 12, "found")


def test_scoped_npm_typosquat_is_detected():
    assert closest_typosquat("@tanstack/react-qeury", "npm") == (
        "@tanstack/react-query"
    )


def test_curated_top_packages_are_not_flagged_as_typosquats():
    assert closest_typosquat("click", "pypi") is None
    assert closest_typosquat("react", "npm") is None


def test_curated_allow_lists_include_planned_and_common_packages():
    for name in (
        "cva",
        "esbuild",
        "jiti",
        "jsesc",
        "lucide-react",
        "recharts",
        "rollup",
        "tsx",
        "tsup",
        "vite",
        "clsx",
        "jest",
        "react",
        "zod",
    ):
        assert closest_typosquat(name, "npm") is None
    for name in (
        "httpx",
        "mypy",
        "pydantic",
        "pytest",
        "rich",
        "ruff",
        "starlette",
        "typer",
        "uvicorn",
    ):
        assert closest_typosquat(name, "pypi") is None


def test_short_package_names_use_a_stricter_distance_limit():
    assert closest_typosquat("jiti", "npm") is None
    assert closest_typosquat("jsesc", "npm") is None
    assert closest_typosquat("clxs", "npm") is None
    assert closest_typosquat("clsd", "npm") == "clsx"


def test_long_typosquat_names_still_match():
    assert closest_typosquat("reqeusts", "pypi") == "requests"
    assert closest_typosquat("expresjs", "npm") == "express"


def test_lockfile_v1_direct_flags_use_package_json_context(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "^18.2.0"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 1, "dependencies": {'
        '"react": {"version": "18.2.0"}, '
        '"lodash": {"version": "4.17.21"}}}\n',
        encoding="utf-8",
    )
    specs = parse_manifests(_index(tmp_path))
    by_name = {
        spec.name: spec
        for spec in specs
        if spec.declared_in == "package-lock.json"
    }

    assert by_name["react"].direct is True
    assert by_name["react"].version_spec == "^18.2.0"
    assert by_name["lodash"].direct is False


def test_nonexistent_packages_reuses_registry_cache_in_context_runs(tmp_path):
    (tmp_path / "requirements.txt").write_text("otherpkg==1.0\n", encoding="utf-8")
    calls: list[tuple[str, str]] = []

    def lookup(name, ecosystem):
        calls.append((name, ecosystem))
        return True

    check = NonexistentPackagesCheck(lookup=lookup)
    context = build_check_context(tmp_path, offline=False)
    check.run(context)
    check.run(context)

    assert len(calls) == 1


def test_transitive_jiti_and_jsesc_produce_no_typosquat_findings(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "^18.2.0"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {'
        '"": {"dependencies": {"react": "^18.2.0"}}, '
        '"node_modules/react": {"version": "18.2.0"}, '
        '"node_modules/jiti": {"version": "2.4.2"}, '
        '"node_modules/jsesc": {"version": "3.0.2"}}}\n',
        encoding="utf-8",
    )

    specs = parse_manifests(_index(tmp_path))
    lock_specs = {
        spec.name: spec
        for spec in specs
        if spec.declared_in == "package-lock.json"
    }
    assert lock_specs["jiti"].direct is False
    assert lock_specs["jsesc"].direct is False

    context = build_check_context(tmp_path, offline=True)
    result = NonexistentPackagesCheck(
        lookup=lambda _name, _ecosystem: True
    ).run(context)
    findings = list(getattr(result, "findings", result))

    assert not [
        finding
        for finding in findings
        if finding.canonical_rule_id == "vibecheck.supply-chain.typosquat"
    ]


def test_direct_reqeusts_and_expresjs_are_reported_end_to_end(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "reqeusts==1.0.0\n", encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"expresjs": "^1.0.0"}}\n',
        encoding="utf-8",
    )

    context = build_check_context(tmp_path, offline=True)
    result = NonexistentPackagesCheck(
        lookup=lambda _name, _ecosystem: True
    ).run(context)
    findings = list(getattr(result, "findings", result))

    typosquats = {
        finding.symbol
        for finding in findings
        if finding.canonical_rule_id == "vibecheck.supply-chain.typosquat"
    }
    assert typosquats == {"reqeusts", "expresjs"}


def test_vercel_output_build_files_produce_no_supply_chain_findings(tmp_path):
    output = tmp_path / ".vercel" / "output"
    output.mkdir(parents=True)
    (output / "package.json").write_text(
        '{"dependencies": {"reqeusts": "^1.0.0"}}\n',
        encoding="utf-8",
    )
    static = output / "static"
    static.mkdir()
    (static / "app.js").write_text("const generated = true;\n", encoding="utf-8")

    context = build_check_context(tmp_path, offline=True)
    result = NonexistentPackagesCheck(
        lookup=lambda _name, _ecosystem: True
    ).run(context)

    assert context.files.all_files == ()
    assert list(getattr(result, "findings", result)) == []
