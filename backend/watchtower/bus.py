"""Event bus (publish-subscribe). Pipeline stages talk only through events.

Streams used:
  asset.discovered   a new hostname/IP entered the inventory
  evidence.appended  a new observation was stored
  asset.attributed   an ownership verdict changed
  kev.added          a new CISA KEV entry arrived (Day 5)
"""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Callable

Handler = Callable[[dict[str, Any]], None]


class InMemoryBus:
    def __init__(self) -> None:
        self._subs: dict[str, list[Handler]] = defaultdict(list)
        self.log: list[tuple[str, dict[str, Any]]] = []

    def subscribe(self, stream: str, handler: Handler) -> None:
        self._subs[stream].append(handler)

    def publish(self, stream: str, event: dict[str, Any]) -> None:
        self.log.append((stream, event))
        for h in list(self._subs[stream]):
            h(event)

    def count(self, stream: str) -> int:
        return sum(1 for s, _ in self.log if s == stream)


class RedisStreamsBus:
    """Production bus. Consumers use consumer groups so work survives restarts."""

    def __init__(self, url: str, maxlen: int = 100_000) -> None:
        import redis  # lazy import

        self._r = redis.Redis.from_url(url)
        self._maxlen = maxlen

    def publish(self, stream: str, event: dict[str, Any]) -> None:
        self._r.xadd(stream, {"data": json.dumps(event, default=str)}, maxlen=self._maxlen, approximate=True)

    def consume(self, stream: str, group: str, consumer: str, handler: Handler, block_ms: int = 5000) -> None:
        try:
            self._r.xgroup_create(stream, group, id="0", mkstream=True)
        except Exception:
            pass  # group already exists
        while True:
            for _, entries in self._r.xreadgroup(group, consumer, {stream: ">"}, count=50, block=block_ms) or []:
                for entry_id, fields in entries:
                    handler(json.loads(fields[b"data"]))
                    self._r.xack(stream, group, entry_id)
