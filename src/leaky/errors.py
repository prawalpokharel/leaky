"""One error type whose message is safe to show to someone who does not code."""

from __future__ import annotations


class LeakyError(Exception):
    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
