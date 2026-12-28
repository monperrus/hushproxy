"""Find secrets in a text without knowing them, from the records of unambient's broker.

A record describes one form of a secret: its length, the hash of 8 of its bytes (the anchor) and
their place, and a slow salted hash of the whole. The anchor is computed at every position of a
text, the slow hash only where an anchor matches. unambient's `_recognise.py` makes the records.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

import numpy as np

ANCHOR = 8
CHUNK = 1 << 16


class Recogniser:
    """Built from an answer of RecogniseForService. ValueError or KeyError when it is not one."""

    def __init__(self, answer: dict[str, Any]) -> None:
        self._salt = bytes.fromhex(answer["salt"])
        self._scrypt = {name: int(answer["scrypt"][name]) for name in ("n", "r", "p", "dklen")}
        self._multiplier = np.uint64(answer["multiplier"])
        self._records: dict[int, list[tuple[int, int, str, str]]] = {}
        for item in answer["items"]:
            for r in item["records"]:
                offset, length = int(r["offset"]), int(r["length"])
                if not 0 <= offset <= length - ANCHOR:
                    raise ValueError("a record's anchor is outside of its form")
                self._records.setdefault(int(r["anchor"]), []).append(
                    (offset, length, str(r["hash"]), str(item["id"]))
                )
        self.items = len(answer["items"])
        self.too_weak = int(answer["too_weak"])
        self._table = np.zeros(1 << 24, dtype=np.bool_)
        for anchor in self._records:
            self._table[anchor >> 16] = True

    def find(self, text: str) -> dict[str, str]:
        """The secrets that occur in the text, as they are written there, each with its item's id.

        Nothing is remembered between two texts: that would be a store of secrets.
        """
        if not self._records:
            return {}
        data = text.encode("utf-8", "surrogatepass")
        found: dict[str, str] = {}
        checked: dict[bytes, str] = {}
        for position, anchor in self._anchors(data):
            for offset, length, digest, item in self._records.get(anchor, ()):
                start = position - offset
                form = data[max(start, 0) : start + length]
                if start < 0 or len(form) < length:
                    continue
                if form not in checked:
                    checked[form] = hashlib.scrypt(form, salt=self._salt, **self._scrypt).hex()
                if checked[form] == digest:
                    found[form.decode("utf-8", "surrogatepass")] = item
        return found

    def _anchors(self, data: bytes) -> Iterable[tuple[int, int]]:
        """The positions whose anchor may be a known one."""
        for shift in range(min(ANCHOR, max(0, len(data) - ANCHOR + 1))):
            count = (len(data) - shift) // ANCHOR
            words = np.frombuffer(data, dtype="<u8", count=count, offset=shift)
            for first in range(0, count, CHUNK):
                anchors = (words[first : first + CHUNK] * self._multiplier) >> np.uint64(24)
                for i in np.flatnonzero(self._table[anchors >> np.uint64(16)]):
                    yield shift + (first + int(i)) * ANCHOR, int(anchors[i])
