"""In-memory storage backend."""

from contextlib import contextmanager
from threading import RLock
from typing import Generic, Iterator, TypeVar

from vulnagent.storage.base import BaseStorage

T = TypeVar("T")


class InMemoryStorage(BaseStorage[T], Generic[T]):
    """Process-local storage intended for tests and V0.1 only."""

    def __init__(self) -> None:
        self._items: dict[str, T] = {}
        self._lock = RLock()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Roll back replacements on failure. Stored records are never edited in place."""
        with self._lock:
            before = self._items.copy()
            try:
                yield
            except BaseException:
                self._items = before
                raise

    def save(self, key: str, value: T) -> T:
        with self._lock:
            self._items[key] = value
        return value

    def get(self, key: str) -> T | None:
        with self._lock:
            return self._items.get(key)

    def list_all(self) -> list[T]:
        with self._lock:
            return list(self._items.values())

