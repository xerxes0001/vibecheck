"""Check 5: a password, key or token written straight into the code."""

from __future__ import annotations

import re
from pathlib import Path

from vibecheck.checks.base import fix_prompt_for, iter_files, make_finding
from vibecheck.masking import mask_secret
from vibecheck.models import Confidence, Finding, Severity

# name = "value" where the name looks like a credential and the value is a
# literal long enough to be real.
_PATTERN = re.compile(
    r"""(?P<name>[A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key)[A-Za-z0-9_]*)"""
    r"""\s*[:=]\s*["'](?P<value>[^"'\n]{8,})["']""",
    re.IGNORECASE,
)

# Values that are obviously not real credentials.
_PLACEHOLDERS = {
    "your_password_here",
    "changeme",
    "password",
    "secret",
    "todo",
    "xxxxxxxx",
    "your-api-key",
    "your_api_key",
}


class HardcodedSecretsCheck:
    """Report credential-looking assignments whose value is a literal."""

    name = "hardcoded-secrets"

    def run(self, root: str | Path) -> list[Finding]:
        findings: list[Finding] = []

        for source in iter_files(root, (".py", ".js", ".jsx", ".ts", ".tsx")):
            for number, line in enumerate(source.text.splitlines(), start=1):
                if line.strip().startswith(("#", "//")):
                    continue
                for match in _PATTERN.finditer(line):
                    value = match.group("value").strip()
                    lowered = value.lower()
                    if lowered in _PLACEHOLDERS or lowered.startswith(("your_", "your-", "<")):
                        continue
                    if "os.environ" in line or "process.env" in line:
                        continue
                    location = f"{source.relative}:{number}"
                    masked = mask_secret(value)
                    findings.append(
                        make_finding(
                            check=self.name,
                            rule="hardcoded-secret",
                            title=f"A {match.group('name')} is written into the code",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            file=source.relative,
                            line=number,
                            snippet=masked,
                            explanation=(
                                f"{match.group('name')} is set to a literal value ({masked}). "
                                "The value is shown only in part."
                            ),
                            impact=(
                                "Anyone who can read this file, or its history in git, can use "
                                "that credential. Deleting it later does not revoke it."
                            ),
                            fix_prompt=fix_prompt_for(
                                location,
                                "read the value from an environment variable instead, and "
                                "rotate the credential in the provider's dashboard.",
                            ),
                        )
                    )
        return findings


hardcoded_secrets_check = HardcodedSecretsCheck()
