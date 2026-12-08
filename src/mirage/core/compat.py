"""Compatibility shims so the codebase runs on Python 3.10+.

Only features that are missing from 3.10 belong here. Import ``StrEnum`` and
``UTC`` from this module instead of ``enum`` / ``datetime``.
"""

from __future__ import annotations

import sys
from datetime import timezone
from enum import Enum

UTC = timezone.utc

if sys.version_info >= (3, 11):
    from enum import StrEnum
else:

    class StrEnum(str, Enum):
        """Backport of :class:`enum.StrEnum` (3.11+).

        On 3.10 a plain ``(str, Enum)`` mixin renders ``str(member)`` as
        ``"Cls.NAME"``; we override ``__str__``/``__format__`` so members behave
        exactly like their string value, matching the 3.11 semantics.
        """

        def __new__(cls, *values: str) -> StrEnum:  # noqa: PYI034 - no typing.Self on 3.10
            if len(values) != 1 or not isinstance(values[0], str):
                raise TypeError(f"{cls.__name__} members must be a single str value: {values!r}")
            value = values[0]
            member = str.__new__(cls, value)
            member._value_ = value
            return member

        def __str__(self) -> str:
            return str.__str__(self)

        def __format__(self, format_spec: str) -> str:
            return str.__format__(str(self), format_spec)

        @staticmethod
        def _generate_next_value_(name: str, start: int, count: int, last_values: list) -> str:
            return name.lower()


__all__ = ["UTC", "StrEnum"]
