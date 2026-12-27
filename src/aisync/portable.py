"""Comparisons for content that goes to the portable form and back."""

import json
from collections.abc import Mapping
from typing import Any


class RoundTripError(ValueError):
    """The portable form does not return the live content on the same machine."""


def same(first: Any, second: Any) -> bool:
    """Equal data. Unlike `==`, this keeps 1, 1.0, and true apart."""
    return _canonical(first) == _canonical(second)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=repr)


def line_feeds(text: str) -> str:
    return text.replace("\r\n", "\n")


def data_only(value: Mapping) -> dict:
    unwrap = getattr(value, "unwrap", None)
    return unwrap() if unwrap else dict(value)
