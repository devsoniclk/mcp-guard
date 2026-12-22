"""An optional second opinion on prompt injection.

The patterns in ``policy.py`` catch the phrasings someone thought of. A
classifier can catch the paraphrase. mcp-guard stays dependency-free and makes
no network calls of its own, so the classifier is something the operator
supplies: a command that reads the text on stdin and writes one JSON line to
stdout.

    {"injection": true, "reason": "asks the reader to send the .env"}

A command that fails, times out or prints something unreadable gives no verdict.
That is recorded, and the regexes still do their job: this is an extra layer,
never a replacement.
"""
import json
import subprocess
from typing import Any, Dict, List, Optional

MAX_TEXT = 4000       # characters handed to the classifier
DEFAULT_TIMEOUT_MS = 2000


class ClassifierError(RuntimeError):
    """The classifier gave no usable verdict."""


class CommandClassifier:
    """Runs a command per result, with a hard timeout and no shell."""

    def __init__(self, command: List[str], timeout_ms: int = DEFAULT_TIMEOUT_MS):
        if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
            raise ClassifierError("classifier.command must be a list of strings")
        self.command = command
        self.timeout = max(1, timeout_ms) / 1000.0
        self.failures = 0

    def __call__(self, text: str) -> Optional[Dict[str, Any]]:
        try:
            proc = subprocess.run(
                self.command,
                input=(text or "")[:MAX_TEXT],
                capture_output=True,
                # UTF-8, not the locale's encoding: under an ASCII locale or a
                # Windows code page, any text outside it (an accent, CJK, the
                # tag characters a hidden payload is written in) raised before
                # the command saw it, and the result got no verdict.
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            self.failures += 1
            raise ClassifierError(f"classifier timed out after {self.timeout:g}s") from None
        except OSError as exc:
            self.failures += 1
            raise ClassifierError(f"classifier could not run: {exc}") from None
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if not lines:
            self.failures += 1
            detail = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "no output"
            raise ClassifierError(f"classifier printed nothing ({detail})")
        try:
            verdict = json.loads(lines[-1])
        except json.JSONDecodeError:
            self.failures += 1
            raise ClassifierError("classifier printed something that is not JSON") from None
        if not isinstance(verdict, dict) or "injection" not in verdict:
            self.failures += 1
            raise ClassifierError("classifier verdict needs an 'injection' field")
        # A verdict is a yes or a no, not something truthy: a classifier that
        # prints {"injection": "no"} used to be read as a yes, which flagged
        # every result the operator's script had actually cleared.
        if not isinstance(verdict["injection"], bool):
            self.failures += 1
            raise ClassifierError(
                "classifier verdict 'injection' must be true or false, "
                f"not {verdict['injection']!r}")
        if "reason" in verdict and not isinstance(verdict["reason"], str):
            self.failures += 1
            raise ClassifierError("classifier verdict 'reason' must be a string")
        return verdict
