from collections import Counter
from pathlib import Path

import pytest

from vibecheck.checks import build_check_context
from vibecheck.checks.unprotected_routes import (
    CHECKS,
    RULE_METADATA,
    UnprotectedRoutesCheck,
)
from vibecheck.models import Confidence, Severity

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "checks_v2" / "routes"


def _findings(path: Path):
    return UnprotectedRoutesCheck().run(build_check_context(path))


def test_positive_frameworks_emit_paid_and_mutating_route_rules():
    findings = _findings(FIXTURES / "positive")
    by_file = Counter(finding.file for finding in findings)

    assert by_file == {
        "django_views.py": 1,
        "express_routes.js": 2,
        "fastapi_routes.py": 2,
        "fastify_routes.js": 1,
        "flask_routes.py": 1,
        "next_app/app/api/upload/route.ts": 1,
        "next_pages/pages/api/pay.ts": 1,
    }
    paid = [
        finding
        for finding in findings
        if finding.canonical_rule_id == "vibecheck.auth.unprotected-ai-route"
    ]
    generic = [
        finding
        for finding in findings
        if finding.canonical_rule_id
        == "vibecheck.auth.unprotected-mutating-route"
    ]
    assert paid and all(
        finding.severity is Severity.FIX_NOW
        and finding.confidence is Confidence.HIGH
        for finding in paid
    )
    assert generic and all(
        finding.severity is Severity.FIX_SOON
        and finding.confidence is Confidence.MEDIUM
        for finding in generic
    )


def test_inline_and_decorator_auth_or_rate_limits_suppress_findings():
    assert _findings(FIXTURES / "negative") == []


def test_auth_strings_and_comments_are_not_treated_as_auth_guards():
    findings = _findings(FIXTURES / "adversarial")

    assert len(findings) == 2
    assert {finding.canonical_rule_id for finding in findings} == {
        "vibecheck.auth.unprotected-mutating-route"
    }


def test_routes_check_declares_discoverable_metadata():
    assert len(CHECKS) == 1
    assert CHECKS[0].name == "unprotected-routes"
    assert set(CHECKS[0].rule_ids) == {
        "vibecheck.auth.unprotected-ai-route",
        "vibecheck.auth.unprotected-mutating-route",
    }
    assert {rule.id for rule in RULE_METADATA} == set(CHECKS[0].rule_ids)


def test_next_export_const_fastify_object_and_express_chain_are_detected(tmp_path):
    next_route = tmp_path / "app" / "api" / "save" / "route.ts"
    next_route.parent.mkdir(parents=True)
    next_route.write_text(
        "export const POST = async (request: Request) => {\n"
        "  await store(await request.json());\n"
        "};\n",
        encoding="utf-8",
    )
    (tmp_path / "fastify.js").write_text(
        "fastify.route({\n"
        "  method: ['POST'],\n"
        "  url: '/api/fastify-save',\n"
        "  handler: async (req, reply) => { await save(req.body); },\n"
        "});\n",
        encoding="utf-8",
    )
    (tmp_path / "express.js").write_text(
        "app.route('/api/chained').delete(async (req, res) => {\n"
        "  await remove(req.params.id);\n"
        "});\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 3
    assert {finding.canonical_rule_id for finding in findings} == {
        "vibecheck.auth.unprotected-mutating-route"
    }


def test_client_api_post_helper_is_not_a_server_route(tmp_path):
    component = tmp_path / "src" / "components" / "Button.tsx"
    component.parent.mkdir(parents=True)
    component.write_text(
        '"use client";\n'
        'export async function save() {\n'
        '  await api.post("/api/items", { name: "x" });\n'
        '}\n',
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []


def test_depends_get_db_is_not_an_auth_guard(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import Depends, FastAPI\n"
        "import openai\n"
        "app = FastAPI()\n"
        "@app.post('/api/chat')\n"
        "def chat(db=Depends(get_db)):\n"
        "    return openai.responses.create(input='x')\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.unprotected-ai-route"


def test_auth_middleware_name_and_app_use_guard_routes(tmp_path):
    (tmp_path / "inline.js").write_text(
        "const app = express();\n"
        "app.post('/api/inline', authMiddleware, async (req, res) => {\n"
        "  await openai.responses.create({ input: req.body.text });\n"
        "});\n",
        encoding="utf-8",
    )
    (tmp_path / "global.js").write_text(
        "const app = express();\n"
        "app.use(auth);\n"
        "app.post('/api/global', async (req, res) => {\n"
        "  await openai.responses.create({ input: req.body.text });\n"
        "});\n",
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []


def test_env_api_key_is_not_treated_as_an_auth_guard(tmp_path):
    (tmp_path / "server.js").write_text(
        "const app = express();\n"
        "const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n"
        "app.post('/api/chat', async (req, res) => {\n"
        "  const apiKey = process.env.OPENAI_API_KEY;\n"
        "  const result = await client.chat.completions.create({\n"
        "    model: 'gpt-4o',\n"
        "    messages: [{ role: 'user', content: req.body.prompt }],\n"
        "  });\n"
        "  res.json({ result, apiKey });\n"
        "});\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.unprotected-ai-route"
    assert findings[0].severity is Severity.FIX_NOW


def test_put_and_patch_routes_are_detected(tmp_path):
    (tmp_path / "server.js").write_text(
        "const app = express();\n"
        "app.put('/api/items/:id', async (req, res) => { await update(req); });\n"
        "app.patch('/api/items/:id', async (req, res) => { await patch(req); });\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 2
    assert all(
        finding.canonical_rule_id
        == "vibecheck.auth.unprotected-mutating-route"
        for finding in findings
    )


def test_next_pages_finding_points_at_method_check_not_line_one(tmp_path):
    route = tmp_path / "pages" / "api" / "pay.ts"
    route.parent.mkdir(parents=True)
    route.write_text(
        "import Stripe from 'stripe';\n"
        "export default async function handler(req, res) {\n"
        "  if (req.method !== 'POST') return res.status(405).end();\n"
        "  await stripe.checkout.sessions.create({});\n"
        "}\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].line == 3


def test_express_route_associates_provider_with_handler_declared_below(tmp_path):
    (tmp_path / "server.js").write_text(
        "const app = express();\n"
        "app.get('/ai', handler);\n"
        "function handler(req, res) {\n"
        "  return openai.responses.create({ input: req.query.q });\n"
        "}\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.unprotected-ai-route"
    assert findings[0].line == 2


def test_provider_client_above_plain_route_does_not_mark_it_paid(tmp_path):
    (tmp_path / "server.js").write_text(
        "const app = express();\n"
        "const client = new OpenAI();\n"
        "app.get('/health', handler);\n"
        "function handler(req, res) {\n"
        "  return res.json({ ok: true });\n"
        "}\n",
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []


def test_next_app_route_findings_keep_per_method_lines(tmp_path):
    route = tmp_path / "app" / "api" / "ai" / "route.ts"
    route.parent.mkdir(parents=True)
    route.write_text(
        "export async function GET() {\n"
        "  return openai.responses.create({ input: 'x' });\n"
        "}\n"
        "export async function POST() {\n"
        "  return stripe.checkout.sessions.create({});\n"
        "}\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert [(finding.file, finding.line) for finding in findings] == [
        ("app/api/ai/route.ts", 1),
        ("app/api/ai/route.ts", 4),
    ]


@pytest.mark.parametrize("guard", ["session", "jwt", "permission_required"])
def test_required_guard_names_suppress_unprotected_routes(tmp_path, guard):
    decorator = (
        f"@{guard}('admin')" if guard == "permission_required" else f"@{guard}"
    )
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.post('/api/save')\n"
        f"{decorator}\n"
        "def save():\n"
        "    return None\n",
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []


def test_next_app_route_uses_same_file_provider_helper(tmp_path):
    route = tmp_path / "app" / "api" / "chat" / "route.ts"
    route.parent.mkdir(parents=True)
    route.write_text(
        "async function callModel() {\n"
        "  return openai.responses.create({});\n"
        "}\n"
        "\n"
        "export async function POST() {\n"
        "  return callModel();\n"
        "}\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.unprotected-ai-route"
    assert findings[0].line == 5


def test_next_pages_route_uses_same_file_provider_helper(tmp_path):
    route = tmp_path / "pages" / "api" / "chat.ts"
    route.parent.mkdir(parents=True)
    route.write_text(
        "async function callModel() {\n"
        "  return openai.responses.create({});\n"
        "}\n"
        "export default async function handler(req, res) {\n"
        "  if (req.method !== 'POST') return res.status(405).end();\n"
        "  return callModel();\n"
        "}\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.unprotected-ai-route"
    assert findings[0].line == 5


def test_fastapi_route_uses_nested_provider_helper(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "import openai\n"
        "app = FastAPI()\n"
        "@app.post('/api/chat')\n"
        "def chat():\n"
        "    async def call_model():\n"
        "        return openai.responses.create(input='x')\n"
        "    return call_model()\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.unprotected-ai-route"
    assert findings[0].line == 5


def test_express_route_uses_nested_provider_helper(tmp_path):
    (tmp_path / "server.js").write_text(
        "const app = express();\n"
        "app.post('/api/chat', handler);\n"
        "function handler(req, res) {\n"
        "  async function callModel() {\n"
        "    return openai.responses.create({});\n"
        "  }\n"
        "  return callModel();\n"
        "}\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.unprotected-ai-route"
    assert findings[0].line == 2
