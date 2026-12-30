from __future__ import annotations

import ast
from pathlib import Path

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.api import (
    ApiCall,
    RouteDef,
    django_url_views,
    extract_api_calls,
    extract_routes,
    normalize_route_path,
    python_request_methods,
)
from vibecheck.graph.extractors.auth import (
    GuardEvidence,
    extract_auth_guards,
    is_guard_name,
    js_guards,
    normalize_guard_name,
    python_guards,
)
from vibecheck.graph.extractors.baas import (
    BaasPolicy,
    extract_baas_policies,
    json_true_lines,
    strip_rules_comments,
    walk_true_rules,
)
from vibecheck.graph.extractors.database import (
    DbQuery,
    DbTable,
    extract_db_queries,
    extract_db_tables,
    line_at,
    normalize_identifier,
    sql_statements,
    strip_sql_comments,
)
from vibecheck.graph.extractors.deploy import (
    DeployConfig,
    DockerInstruction,
    GithubRule,
    docker_from_image,
    docker_image_is_pinned,
    docker_instructions,
    extract_ci_configs,
    extract_deploy_configs,
    extract_github_rules,
    is_dockerfile,
    strip_docker_quoted,
)
from vibecheck.graph.extractors.env import (
    EnvRead,
    documented_env_names,
    extract_env_reads,
    iter_env_references,
)
from vibecheck.graph.extractors.js_imports import (
    extract_js_imports,
    iter_js_imports,
    resolve_js_import,
)
from vibecheck.graph.extractors.js_lexer import iter_tokens
from vibecheck.graph.extractors.manifests import (
    DependencyEdge,
    declared_package_names,
    extract_dependency_edges,
)
from vibecheck.graph.extractors.project import declared_project_names
from vibecheck.graph.extractors.python import (
    ImportRef,
    dotted_name,
    extract_python_imports,
    local_module_names,
    parse_python,
    resolve_python_import,
    top_level_module,
)
from vibecheck.graph.extractors.services import (
    ExternalCall,
    ServiceCall,
    extract_external_calls,
    extract_service_calls,
    first_service_line,
    js_provider_aliases,
    js_service_calls,
    python_provider_aliases,
)
from vibecheck.models import Confidence


def files_with(*items: str) -> FileIndex:
    sources: list[SourceFile] = []
    for index in range(0, len(items), 2):
        relative = items[index]
        text = items[index + 1]
        sources.append(
            SourceFile(
                path=Path("/repo") / relative,
                relative=relative,
                size=len(text.encode()),
                sha256="",
                text=text,
            )
        )
    return FileIndex(root=Path("/repo"), files=sources)


def test_python_import_refs_capture_relative_symbols_and_aliases() -> None:
    index = files_with(
        "pkg/a.py",
        "from .b import thing as t\nimport os\nfrom pkg import user as u\n",
        "pkg/b.py",
        "def thing():\n    return 1\n",
        "pkg/user.py",
        "class User:\n    pass\n",
    )

    refs = extract_python_imports(index)

    assert [
        (ref.module, ref.level, ref.symbol, ref.alias, ref.line) for ref in refs
    ] == [
        ("b", 1, "thing", "t", 1),
        ("os", 0, "", "", 2),
        ("pkg", 0, "user", "u", 3),
    ]
    assert all(ref.dynamic is False for ref in refs)


def test_python_import_resolution_never_invents_paths() -> None:
    index = files_with(
        "pkg/a.py",
        "from .b import thing\n",
        "pkg/b.py",
        "from missing import nope\n",
        "unique.py",
        "",
    )

    relative = resolve_python_import(
        ImportRef(module="b", file="pkg/a.py", line=1, level=1), index
    )
    absolute = resolve_python_import(
        ImportRef(module="unique", file="pkg/a.py", line=1), index
    )
    missing = resolve_python_import(
        ImportRef(module="missing", file="pkg/a.py", line=1), index
    )

    assert relative == "pkg/b.py"
    assert absolute == "unique.py"
    assert missing is None


def test_python_local_modules_include_packages_and_modules() -> None:
    index = files_with("pkg/__init__.py", "", "pkg/mod.py", "", "root.py", "")

    assert local_module_names(index) == frozenset({"pkg", "pkg.mod", "root"})


def test_dotted_name_unwraps_calls_and_subscripts() -> None:
    tree = ast.parse(
        "value = client.chat.create().choices[0].message\n"
        "plain = os.environ['KEY']\n"
    )
    values = [
        node.value
        for node in tree.body
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.expr)
    ]

    assert dotted_name(values[0]) == "client.chat.create.choices.message"
    assert dotted_name(values[1]) == "os.environ"


def test_parse_python_returns_none_for_syntax_error() -> None:
    source = files_with("bad.py", "def broken(:\n").all_files[0]

    assert parse_python(source) is None
    assert top_level_module("pkg.mod.name") == "pkg"
    assert top_level_module("pkg") == "pkg"


def test_python_imports_are_sorted_by_file_and_line() -> None:
    index = files_with("z.py", "import zebra\n", "a.py", "import alpha\n")

    assert [
        (ref.file, ref.line, ref.module) for ref in extract_python_imports(index)
    ] == [("a.py", 1, "alpha"), ("z.py", 1, "zebra")]


def test_declared_package_names_normalize_and_filter_ecosystems() -> None:
    index = files_with(
        "requirements.txt",
        "Flask==3.0\nRequests>=2\n",
        "package.json",
        '{"dependencies":{"React":"18","npm:LeftPad":"1"}}',
    )

    assert declared_package_names(index, ecosystem="pypi") == frozenset(
        {"flask", "requests"}
    )
    assert declared_package_names(index, ecosystem="npm") == frozenset(
        {"React", "LeftPad"}
    )
    assert declared_package_names(index) == frozenset(
        {"flask", "requests", "React", "LeftPad"}
    )


def test_dependency_edges_require_explicit_lockfile_lists() -> None:
    manifest_only = files_with(
        "package.json", '{"dependencies":{"react":"18"}}'
    )
    lock = files_with(
        "package-lock.json",
        (
            '{"packages":{"":{"dependencies":{"react":"18"}},'
            '"node_modules/react":{"dependencies":{"loose-envify":"1.4"}}}}'
        ),
    )

    assert extract_dependency_edges(manifest_only) == ()
    assert extract_dependency_edges(lock) == (
        DependencyEdge(
            source="",
            target="react",
            ecosystem="npm",
            direct=True,
            declared_in="package-lock.json",
        ),
        DependencyEdge(
            source="react",
            target="loose-envify",
            ecosystem="npm",
            direct=False,
            declared_in="package-lock.json",
        ),
    )


def test_declared_project_names_match_supply_chain_adapter() -> None:
    from vibecheck.checks.undeclared_imports import _project_names

    index = files_with(
        "pyproject.toml",
        '[project]\nname = "My-Cool-App"\n',
    )

    assert declared_project_names(index) == frozenset({"my_cool_app"})
    assert declared_project_names(index) == frozenset(_project_names(index))


def test_js_imports_cover_static_require_and_dynamic_forms() -> None:
    index = files_with(
        "src/a.ts",
        (
            'import x from "./b";\n'
            'const y = require("./c");\n'
            'export * from "../d";\n'
            'const z = import("../e");\n'
            'import "./side-effect";\n'
        ),
        "src/b.ts",
        "",
    )

    refs = extract_js_imports(index)

    assert [
        (ref.specifier, ref.line, ref.dynamic) for ref in refs
    ] == [
        ("./b", 1, False),
        ("./c", 2, True),
        ("../d", 3, False),
        ("../e", 4, True),
        ("./side-effect", 5, False),
    ]
    assert refs[0].module == "./b"
    assert refs[0].file == "src/a.ts"


def test_js_imports_ignore_comments_strings_and_template_examples() -> None:
    index = files_with(
        "a.ts",
        (
            '// import x from "./commented";\n'
            'const text = `import y from "./template"`;\n'
            'const ordinary = "require(\\"./string\\")";\n'
        ),
    )

    assert extract_js_imports(index) == ()


def test_js_import_resolution_uses_indexed_suffix_order() -> None:
    index = files_with(
        "src/a.ts",
        'import x from "./b";\n',
        "src/b.tsx",
        "",
        "src/pages/x.tsx",
        'import App from "../App";\n',
        "src/App/index.tsx",
        "",
    )
    refs = extract_js_imports(index)
    first = next(ref for ref in refs if ref.specifier == "./b")
    second = next(ref for ref in refs if ref.specifier == "../App")

    assert resolve_js_import(first, index) == "src/b.tsx"
    assert resolve_js_import(second, index) == "src/App/index.tsx"
    assert resolve_js_import(
        ImportRef(module="react", file="src/a.ts", line=1), index
    ) is None
    assert resolve_js_import(
        ImportRef(module="@scope/pkg", file="src/a.ts", line=1), index
    ) is None


def test_js_import_suffix_prefers_exact_then_ts_then_tsx() -> None:
    index = files_with(
        "src/a.ts",
        "",
        "src/b.ts",
        "",
        "src/b.tsx",
        "",
        "src/c.d.ts",
        "",
        "src/c",
        "",
    )

    assert resolve_js_import(
        ImportRef(module="./b", file="src/a.ts", line=1), index
    ) == "src/b.ts"
    assert resolve_js_import(
        ImportRef(module="./c", file="src/a.ts", line=1), index
    ) == "src/c"
    assert iter_js_imports(index.all_files[0]) == ()


def test_route_path_normalization_collapses_parameters() -> None:
    assert normalize_route_path("users//:id/") == "/users/{id}"
    assert normalize_route_path("/api/items/:item_id?tab=1") == "/api/items/{item_id}"
    assert normalize_route_path("/") == "/"
    assert normalize_route_path("/api/users/{user_id}/") == "/api/users/{user_id}"


def test_python_fastapi_and_flask_routes_are_extracted() -> None:
    index = files_with(
        "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.post('/api/users/{id}', status_code=201)\n"
            "def create_user(id: str):\n"
            "    return id\n"
        ),
        "web.py",
        (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.route('/api/items', methods=['GET', 'POST'])\n"
            "def items():\n"
            "    return request.method\n"
        ),
    )

    routes = extract_routes(index)

    assert [
        (route.file, route.path, route.methods, route.framework, route.handler_symbol)
        for route in routes
    ] == [
        ("app.py", "/api/users/{id}", ("POST",), "fastapi", "create_user"),
        ("web.py", "/api/items", ("GET", "POST"), "flask", "items"),
    ]
    assert all(route.line >= 1 and route.end_line >= route.line for route in routes)


def test_django_url_helpers_resolve_view_paths_and_methods() -> None:
    index = files_with(
        "urls.py",
        "from django.urls import path\nurlpatterns = [path('users/:id/', views.detail)]\n",
        "views.py",
        (
            "def detail(request):\n"
            "    if request.method == 'DELETE':\n"
            "        return None\n"
            "    return None\n"
        ),
    )

    assert django_url_views(index.all_files) == {"detail": "users/:id/"}
    tree = parse_python(index.all_files[1])
    assert tree is not None
    assert python_request_methods(tree.body[0]) == {"DELETE"}


def test_next_and_express_and_fastify_routes_are_extracted() -> None:
    index = files_with(
        "app/api/items/route.ts",
        "export async function POST() { return Response.json({}); }\n",
        "pages/api/pay.ts",
        (
            "export default async function handler(req, res) {\n"
            "  if (req.method !== 'PUT') return res.status(405).end();\n"
            "}\n"
        ),
        "routes.js",
        (
            "const app = express();\n"
            "app.post('/items', handler);\n"
            "app.route('/chained').delete(async (req, res) => {});\n"
        ),
        "fastify.js",
        (
            "fastify.route({method: ['PATCH'], url: '/api/save', "
            "handler: async (req, reply) => {}});\n"
        ),
    )

    routes = extract_routes(index)

    assert [
        (route.file, route.path, route.methods, route.framework)
        for route in routes
    ] == [
        ("app/api/items/route.ts", "/api/items", ("POST",), "next-app"),
        ("fastify.js", "/api/save", ("PATCH",), "fastify"),
        ("pages/api/pay.ts", "/api/pay", ("PUT",), "next-pages"),
        ("routes.js", "/items", ("POST",), "express"),
        ("routes.js", "/chained", ("DELETE",), "express"),
    ]


def test_frontend_and_backend_api_calls_are_extracted() -> None:
    index = files_with(
        "web.ts",
        (
            'fetch("/api/items", { method: "POST" });\n'
            'axios.get(`/api/users/${id}`);\n'
            'api.patch("/api/items/:id");\n'
        ),
        "client.py",
        (
            "import requests\n"
            "import httpx\n"
            "requests.get('/api/items')\n"
            "httpx.delete('/api/items/1')\n"
        ),
    )

    calls = extract_api_calls(index)

    assert [
        (call.file, call.line, call.method, call.path, call.callee)
        for call in calls
    ] == [
        ("client.py", 3, "GET", "/api/items", "requests.get"),
        ("client.py", 4, "DELETE", "/api/items/1", "httpx.delete"),
        ("web.ts", 1, "POST", "/api/items", "fetch"),
        ("web.ts", 2, "GET", "/api/users/{param}", "axios.get"),
        ("web.ts", 3, "PATCH", "/api/items/{id}", "api.patch"),
    ]
    assert calls[2].raw_path == "/api/items"
    assert all(isinstance(call, ApiCall) for call in calls)
    assert all(isinstance(route, RouteDef) for route in extract_routes(index))


def test_env_reads_are_strict_deterministic_and_redacted() -> None:
    index = files_with(
        "a.py",
        (
            "import os\n"
            'token = os.getenv("OPENAI_API_KEY", "AKIA1234567890B3VC")\n'
            'os.environ["DATABASE_URL"]\n'
        ),
        "web.ts",
        (
            "const api = import.meta.env.VITE_API_URL;\n"
            'const key = process.env["STRIPE_KEY"];\n'
            "const ignored = process.env[key];\n"
        ),
        ".env.example",
        "DATABASE_URL=postgres://local\nVITE_API_URL=http://localhost\n",
    )

    reads = extract_env_reads(index)

    assert [(read.file, read.line, read.name) for read in reads] == [
        ("a.py", 2, "OPENAI_API_KEY"),
        ("a.py", 3, "DATABASE_URL"),
        ("web.ts", 1, "VITE_API_URL"),
        ("web.ts", 2, "STRIPE_KEY"),
    ]
    assert all(isinstance(read, EnvRead) for read in reads)
    assert all(len(read.expression) <= 120 for read in reads)
    assert "AKIA1234567890B3VC" not in reads[0].expression
    assert documented_env_names(index) == frozenset(
        {"DATABASE_URL", "VITE_API_URL"}
    )
    reference_tokens = list(iter_env_references(iter_tokens("process.env.DATABASE_URL;")))
    assert [token.value for token in reference_tokens] == ["env", "DATABASE_URL"]


def test_auth_guards_identify_auth_and_rate_limit_evidence() -> None:
    index = files_with(
        "app.py",
        (
            "@app.post('/x')\n"
            "@login_required\n"
            "@rate_limit('10/minute')\n"
            "def x():\n"
            "    return None\n"
        ),
        "web.ts",
        (
            "app.post('/x', requireAuth, rateLimiter, async (req, res) => {\n"
            "  if (req.user) return;\n"
            "});\n"
        ),
    )

    guards = extract_auth_guards(index)

    assert {(guard.file, guard.name, guard.kind) for guard in guards} == {
        ("app.py", "login_required", "auth"),
        ("app.py", "rate_limit", "rate_limit"),
        ("web.ts", "requireAuth", "auth"),
        ("web.ts", "rateLimiter", "rate_limit"),
        ("web.ts", "user", "auth"),
    }
    assert all(isinstance(guard, GuardEvidence) for guard in guards)
    assert normalize_guard_name("require-auth") == "requireauth"
    assert is_guard_name("requireAuth")
    assert is_guard_name("login_required")
    assert not is_guard_name("handler")

    tree = parse_python(index.all_files[0])
    assert tree is not None
    assert {guard.kind for guard in python_guards(tree.body[-1], file="app.py")} == {
        "auth",
        "rate_limit",
    }
    tokens = list(iter_tokens(index.all_files[1].text))
    assert {guard.kind for guard in js_guards(tokens, file="web.ts")} == {
        "auth",
        "rate_limit",
    }


def test_js_guard_evidence_requires_guard_positions() -> None:
    source = (
        "const apiKey = process.env.OPENAI_API_KEY;\n"
        "const config = { requireAuth: true, authMiddleware: handler };\n"
        "const env = process.env.REQUIRE_AUTH;\n"
        "config.requireAuth;\n"
        "res.json(session);\n"
        "app.use(authMiddleware);\n"
        "app.post('/x', requireAuth, async (req, res) => {\n"
        "  jwt.verify();\n"
        "});\n"
        "function wrap(requireAuth) { return requireAuth(); }\n"
        "@UseGuards(AuthGuard)\n"
        "class Guarded {}\n"
    )

    guards = js_guards(list(iter_tokens(source)), file="server.ts")

    assert {guard.name for guard in guards} == {
        "AuthGuard",
        "authMiddleware",
        "jwt",
        "requireAuth",
    }
    assert not is_guard_name("api_key")
    assert not is_guard_name("apikey")


def test_service_and_external_calls_capture_timeouts_and_hosts() -> None:
    index = files_with(
        "a.py",
        (
            "import openai\n"
            "openai.ChatCompletion.create(timeout=30)\n"
        ),
        "web.ts",
        (
            "fetch(apiUrl, { timeout: 5 });\n"
            'fetch("https://api.example.com/x", { timeout: 9 });\n'
            'client.responses.create({ model: "x" });\n'
        ),
        "client.js",
        "const client = new OpenAI();\n",
    )

    calls = extract_service_calls(index)
    external = extract_external_calls(index)

    assert [
        (
            call.file,
            call.line,
            call.service,
            call.callee,
            call.timeout_seconds,
            call.confidence,
        )
        for call in calls
    ] == [
        ("a.py", 2, "openai", "openai.ChatCompletion.create", 30, Confidence.HIGH),
        ("client.js", 1, "openai", "OpenAI", None, Confidence.HIGH),
        ("web.ts", 1, "http", "fetch", 5, Confidence.LOW),
        (
            "web.ts",
            2,
            "api.example.com",
            "fetch",
            9,
            Confidence.MEDIUM,
        ),
    ]
    assert all(isinstance(call, ServiceCall) for call in calls)
    assert all(isinstance(call, ExternalCall) for call in external)
    assert [call.host for call in external if call.service == "api.example.com"] == [
        "api.example.com"
    ]
    tree = parse_python(index.all_files[0])
    assert tree is not None
    assert python_provider_aliases(tree) == set()
    js_tokens = list(iter_tokens(index.read("client.js").text))
    assert "client" in js_provider_aliases(js_tokens)
    assert len(js_service_calls(js_tokens, {"client"})) == 1
    assert first_service_line(
        list(iter_tokens('openai.responses.create();')), set()
    ) == 1


def test_database_tables_and_queries_cover_sql_prisma_and_supabase() -> None:
    index = files_with(
        "migrations/001.sql",
        (
            "-- users table\n"
            "CREATE TABLE users (id int);\n"
            "ALTER TABLE users ENABLE ROW LEVEL SECURITY;\n"
            "CREATE TABLE audit_log (id int);\n"
        ),
        "prisma/schema.prisma",
        "model User {\n  id Int @id\n}\n",
        "db.py",
        'db.execute("SELECT * FROM users LIMIT 5")\n',
        "web.ts",
        (
            'supabase.from("users").select("*");\n'
            'supabase.from("users").select("*").limit(10);\n'
            "prisma.user.findMany();\n"
        ),
    )

    tables = extract_db_tables(index)
    queries = extract_db_queries(index)

    assert [(table.name, table.source, table.rls_enabled) for table in tables] == [
        ("users", "sql", True),
        ("audit_log", "sql", False),
        ("User", "prisma", None),
    ]
    assert all(isinstance(table, DbTable) for table in tables)
    assert [
        (query.file, query.operation, query.tables, query.bounded, query.source)
        for query in queries
    ] == [
        ("db.py", "select", ("users",), True, "sql"),
        ("web.ts", "select", ("users",), False, "supabase"),
        ("web.ts", "select", ("users",), True, "supabase"),
        ("web.ts", "select", ("user",), False, "prisma"),
    ]
    assert all(isinstance(query, DbQuery) for query in queries)
    assert strip_sql_comments("-- x\nSELECT 1;") == "\nSELECT 1;"
    assert sql_statements("SELECT 1;\nCREATE TABLE x (id int);")[0][0] == 1
    assert line_at("a\nb", 2) == 2
    assert normalize_identifier('"Users"') == "users"


def test_baas_policies_cover_firebase_and_realtime_rules() -> None:
    index = files_with(
        "firestore.rules",
        (
            "rules_version = '2';\n"
            "service cloud.firestore {\n"
            "  match /users/{id} {\n"
            "    allow read, write: if true;\n"
            "    allow delete: if request.auth != null;\n"
            "  }\n"
            "}\n"
        ),
        "database.rules.json",
        '{".read": true, "users": {".write": true}, "safe": {".read": false}}\n',
    )

    policies = extract_baas_policies(index)

    assert [(policy.file, policy.open) for policy in policies] == [
        ("database.rules.json", True),
        ("database.rules.json", True),
        ("firestore.rules", True),
        ("firestore.rules", False),
    ]
    assert all(isinstance(policy, BaasPolicy) for policy in policies)
    assert strip_rules_comments("// comment\nallow read: if true;") == (
        "\nallow read: if true;"
    )
    assert json_true_lines('{".read": true}') == {".read": [1]}
    assert walk_true_rules({"users": {".write": True}}) == [
        (("users", ".write"), ".write")
    ]


def test_deploy_and_ci_extractors_cover_docker_github_and_hosts() -> None:
    index = files_with(
        "Dockerfile",
        (
            "FROM python:3.11 AS build\n"
            "EXPOSE 8000 8080\n"
            "USER appuser\n"
        ),
        ".github/workflows/ci.yml",
        (
            "name: CI\n"
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  test:\n"
            "    runs-on: ubuntu-latest\n"
            "    env:\n"
            "      TOKEN: ${{ secrets.API_KEY }}\n"
        ),
        "vercel.json",
        "{}\n",
        ".gitlab-ci.yml",
        "test:\n  script: pytest\n",
    )

    configs = extract_deploy_configs(index)
    rules = extract_github_rules(index)
    ci = extract_ci_configs(index)

    assert [(config.file, config.kind) for config in configs] == [
        (".github/workflows/ci.yml", "github-actions"),
        ("Dockerfile", "dockerfile"),
        ("vercel.json", "vercel"),
    ]
    assert configs[1].runtime_user == "appuser"
    assert configs[1].exposed_ports == (8000, 8080)
    assert all(isinstance(config, DeployConfig) for config in configs)
    assert rules == (
        GithubRule(
            file=".github/workflows/ci.yml",
            workflow="ci",
            triggers=("pull_request", "push"),
            jobs=("test",),
            secret_refs=("API_KEY",),
        ),
    )
    assert [(config.file, config.kind) for config in ci] == [
        (".github/workflows/ci.yml", "github-actions"),
        (".gitlab-ci.yml", "other"),
    ]
    assert docker_instructions("FROM python:3.11\nUSER app\n") == (
        DockerInstruction(line=1, instruction="FROM python:3.11", keyword="FROM"),
        DockerInstruction(line=2, instruction="USER app", keyword="USER"),
    )
    assert is_dockerfile("deploy/prod.Dockerfile")
    assert strip_docker_quoted('echo "hello world"') == "echo "
    assert docker_from_image("FROM --platform=linux/amd64 python:3.11") == "python:3.11"
    assert docker_image_is_pinned("python:3.11")
    assert not docker_image_is_pinned("python:latest")


def test_ambiguous_python_imports_return_none() -> None:
    index = files_with(
        "pkg/mod.py",
        "",
        "pkg/mod/__init__.py",
        "",
        "app.py",
        "import pkg.mod\n",
    )

    resolved = resolve_python_import(
        ImportRef(module="pkg.mod", file="app.py", line=1),
        index,
    )

    assert resolved is None


def test_dynamic_route_paths_are_not_emitted_as_unknown_routes() -> None:
    index = files_with(
        "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.post(dynamic_path)\n"
            "def save():\n"
            "    return None\n"
        ),
        "server.js",
        (
            "const app = express();\n"
            "app.get(dynamicPath, handler);\n"
            "function handler(req, res) { return res.end(); }\n"
        ),
        "inline.js",
        (
            "const app = express();\n"
            "app.get(dynamicPath, async (req, res) => { res.send('ok'); });\n"
            "fastify.route({\n"
            "  method: ['POST'],\n"
            "  url: dynamicUrl,\n"
            "  handler: async (req, reply) => { reply.send('ok'); },\n"
            "});\n"
        ),
    )

    assert extract_routes(index) == ()


def test_required_guard_names_are_recognized_and_extracted() -> None:
    index = files_with(
        "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.post('/session')\n"
            "@session\n"
            "def session_route():\n"
            "    return None\n"
            "@app.post('/jwt')\n"
            "@jwt\n"
            "def jwt_route():\n"
            "    return None\n"
            "@app.post('/admin')\n"
            "@permission_required('admin')\n"
            "def admin_route():\n"
            "    return None\n"
        ),
    )

    assert all(is_guard_name(name) for name in ("session", "jwt", "permission_required"))
    routes = extract_routes(index)
    assert {route.path: route.guards for route in routes} == {
        "/admin": ("permission_required",),
        "/jwt": ("jwt",),
        "/session": ("session",),
    }
    assert {
        guard.name
        for guard in extract_auth_guards(index)
    } == {"session", "jwt", "permission_required"}
    assert {
        guard.name
        for guard in js_guards(
            list(iter_tokens("session(); jwt.verify();")),
            file="web.ts",
        )
    } == {"session", "jwt"}


def test_provider_detection_requires_exact_roots_or_imported_bindings() -> None:
    index = files_with(
        "helpers.py",
        (
            "from google.cloud import storage\n"
            "call_openai_helper()\n"
            "genai.helper()\n"
            "storage.Client()\n"
        ),
        "helpers.ts",
        (
            "callOpenaiHelper();\n"
            "genai.helper();\n"
            "const storage = new google.cloud.storage.Client();\n"
        ),
        "explicit.py",
        (
            "from openai import OpenAI\n"
            "import google.generativeai as genai\n"
            "client = OpenAI()\n"
            "client.responses.create()\n"
            "genai.GenerativeModel('gemini')\n"
        ),
        "explicit.ts",
        (
            'import OpenAI from "openai";\n'
            "const client = new OpenAI();\n"
            "client.responses.create();\n"
        ),
    )

    calls = extract_service_calls(index)

    assert {(call.file, call.service, call.callee) for call in calls} == {
        ("explicit.py", "gemini", "genai.GenerativeModel"),
        ("explicit.py", "openai", "OpenAI"),
        ("explicit.py", "openai", "client.responses.create"),
        ("explicit.ts", "openai", "OpenAI"),
        ("explicit.ts", "openai", "client.responses.create"),
    }


def test_supabase_queries_require_a_client_binding_or_query_chain() -> None:
    index = files_with(
        "web.ts",
        (
            'import { createClient } from "@supabase/supabase-js";\n'
            "const db = createClient(url, key);\n"
            'const xs = Array.from("not_a_table");\n'
            'const buf = Buffer.from("not_a_table");\n'
            'supabase.from("users").select("*");\n'
            'db.from("audit");\n'
        ),
    )

    queries = extract_db_queries(index)

    assert [
        (query.operation, query.tables, query.source)
        for query in queries
    ] == [
        ("select", ("users",), "supabase"),
        ("unknown", ("audit",), "supabase"),
    ]


def test_next_app_routes_preserve_method_lines_and_handlers() -> None:
    index = files_with(
        "app/api/ai/route.ts",
        (
            "export async function GET() {\n"
            "  return openai.responses.create({ input: 'x' });\n"
            "}\n"
            "export async function POST() {\n"
            "  return stripe.checkout.sessions.create({});\n"
            "}\n"
        ),
    )

    routes = extract_routes(index)

    assert [
        (route.path, route.methods, route.line, route.end_line, route.handler_symbol)
        for route in routes
    ] == [
        ("/api/ai", ("GET",), 1, 3, "GET"),
        ("/api/ai", ("POST",), 4, 6, "POST"),
    ]


def test_prisma_many_operations_keep_their_semantics() -> None:
    index = files_with(
        "web.ts",
        "prisma.user.updateMany({});\nprisma.user.deleteMany({});\n",
    )

    queries = extract_db_queries(index)

    assert [(query.operation, query.tables) for query in queries] == [
        ("update", ("user",)),
        ("delete", ("user",)),
    ]
