"""Capture live content to the portable form, and render it for one machine."""

import json
from collections.abc import Mapping
from typing import Any

from .variables import Variables, map_strings


class RoundTripError(ValueError):
    """The portable form does not return the live content on the same machine."""


def same(first: Any, second: Any) -> bool:
    """Equal data. Unlike `==`, this keeps 1, 1.0, and true apart."""
    return _canonical(first) == _canonical(second)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=repr)


def line_feeds(text: str) -> str:
    return text.replace("\r\n", "\n")


def capture_text(text: str, variables: Variables) -> str:
    """Line endings become LF. This is the only byte change that is allowed."""
    text = line_feeds(text)
    portable = variables.capture(text)
    if variables.render(portable) != text:
        raise RoundTripError("the text does not return in the same form")
    return portable


def capture_value(value: Any, variables: Variables) -> Any:
    unwrap = getattr(value, "unwrap", None)  # tomlkit values
    value = unwrap() if unwrap else value
    portable = map_strings(value, variables.capture)
    if not same(render_value(portable, variables), value):
        raise RoundTripError("the value does not return in the same form")
    return portable


def render_value(value: Any, variables: Variables) -> Any:
    return map_strings(value, variables.render)


def data_only(value: Mapping) -> dict:
    unwrap = getattr(value, "unwrap", None)
    return unwrap() if unwrap else dict(value)
