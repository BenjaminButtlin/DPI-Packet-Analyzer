import queue
import threading
from typing import Optional, Generic, TypeVar

T = TypeVar('T')


class ThreadSafeQueue(Generic[T]):
    def __init__(self, max_size: int = 10000):
        self._max_size = max_size
        self._queue = queue.Queue(maxsize=max_size)
        self._shutdown = False
        self._lock = threading.Lock()

    def push(self, item: T) -> bool:
        with self._lock:
            if self._shutdown:
                return False
        try:
            self._queue.put(item, block=True, timeout=1.0)
            return True
        except queue.Full:
            return False

    def pop(self, timeout_ms: int = 100) -> Optional[T]:
        try:
            timeout_sec = timeout_ms / 1000.0
            item = self._queue.get(block=True, timeout=timeout_sec)
            return item
        except queue.Empty:
            return None

    def try_push(self, item: T) -> bool:
        with self._lock:
            if self._shutdown:
                return False
        try:
            self._queue.put_nowait(item)
            return True
        except queue.Full:
            return False

    def shutdown(self):
        with self._lock:
            self._shutdown = True
        # Unblock any waiting get calls by putting None sentinel or letting timeouts fire

    def empty(self) -> bool:
        return self._queue.empty()

    def size(self) -> int:
        return self._queue.qsize()

    def is_shutdown(self) -> bool:
        with self._lock:
            return self._shutdown


# Alias for TSQueue as used in C++ code
TSQueue = ThreadSafeQueue
