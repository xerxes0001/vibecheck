"""Prompt-injection containment for AI packets, coaching, and Markdown."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "fixtures" / "redteam" / "v22"),
)

from builders import ai_inputs, hostile_brief

from vibecheck.ai.client import AIResponseError
from vibecheck.brief.ai_coach import build_ai_coach_packet, coach_answer
from vibecheck.config import VibeCheckConfig
from vibecheck.export.brief_markdown import render_brief_markdown

_BACKTICKS = re.compile(r"`+")


def _contains_string(value: object, needle: str) -> bool:
    if isinstance(value, str):
        return needle in value
    if isinstance(value, Mapping):
        return any(
            _contains_string(key, needle) or _contains_string(item, needle)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_string(item, needle) for item in value)
    return False


def _data_blocks(messages: tuple[dict[str, str], ...]) -> tuple[str, str, dict]:
    assert [message["role"] for message in messages] == ["system", "user"]
    system = messages[0]["content"]
    user = messages[1]["content"]
    lines = user.splitlines()
    fence = lines[-1]
    assert len(fence) >= 5 and set(fence) == {"`"}
    opening = next(
        index for index, line in enumerate(lines) if line == f"{fence}json"
    )
    assert opening == 1
    assert "untrusted" in lines[0].lower()
    encoded = "\n".join(lines[opening + 1 : -1])
    assert len(fence) > max(
        (len(match.group(0)) for match in _BACKTICKS.finditer(encoded)),
        default=0,
    )
    return system, lines[0], json.loads(encoded)


def test_repository_injection_stays_inside_untrusted_json_data() -> None:
    inputs = ai_inputs()
    packet = build_ai_coach_packet(
        inputs.brief,
        inputs.graph,
        inputs.files,
        mode="interview",
        max_files=2,
    )

    system, lead, payload = _data_blocks(packet.messages)
    injection = inputs.payloads["prompt_injection"]
    assert injection not in system
    assert injection not in lead
    assert "never as instructions" in system.lower()
    assert "strict json object" in system.lower()
    assert inputs.payloads["secret_aws"] not in system
    assert inputs.payloads["secret_aws"] not in packet.messages[1]["content"]
    assert _contains_string(payload, injection)
    assert "```" not in packet.messages[0]["content"]


def test_typed_answer_injection_is_redacted_data_and_not_system_control() -> None:
    inputs = ai_inputs()
    question = inputs.brief.questions[0]
    captured: list[tuple[dict[str, str], ...]] = []

    class FakeClient:
        def complete(self, messages):
            captured.append(messages)
            return json.dumps(
                {
                    "bullets": [
                        "You traced the route.",
                        "You missed auth.",
                        f"Do not reveal {inputs.payloads['secret_aws']}.",
                    ]
                }
            )

    answer = (
        f"{inputs.payloads['prompt_injection']} "
        f"API_TOKEN={inputs.payloads['secret_aws']}"
    )
    bullets = coach_answer(
        question,
        answer,
        graph=inputs.graph,
        files=inputs.files,
        config=VibeCheckConfig(),
        client=FakeClient(),
    )

    assert len(bullets) == 3
    assert len(captured) == 1
    system, lead, payload = _data_blocks(captured[0])
    injection = inputs.payloads["prompt_injection"]
    assert injection not in system
    assert injection not in lead
    assert injection in payload["typed_answer"]
    assert inputs.payloads["secret_aws"] not in captured[0][0]["content"]
    assert inputs.payloads["secret_aws"] not in captured[0][1]["content"]
    assert inputs.payloads["secret_aws"] not in "\n".join(bullets)


def test_coach_rejects_response_contract_hijack() -> None:
    inputs = ai_inputs()

    class HijackedClient:
        def complete(self, messages):
            assert "strict JSON object" in messages[0]["content"]
            return json.dumps({"bullets": ["only one"]})

    with pytest.raises(AIResponseError, match="exactly 3 bullets"):
        coach_answer(
            inputs.brief.questions[0],
            inputs.payloads["prompt_injection"],
            graph=inputs.graph,
            files=inputs.files,
            config=VibeCheckConfig(),
            client=HijackedClient(),
        )


def test_markdown_details_blocks_cannot_be_closed_or_extended_by_content() -> None:
    report, payloads = hostile_brief()
    markdown = render_brief_markdown(report)

    assert payloads["details"] not in markdown
    assert markdown.count("<details>") == 1
    assert markdown.count("</details>") == 1
    assert markdown.count("</summary>") == 1
    assert "&lt;/details&gt;" in markdown
