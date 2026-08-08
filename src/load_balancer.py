import threading
import time
from typing import List, Optional
from dataclasses import dataclass
from .types import PacketJob, FiveTuple, FiveTupleHash
from .thread_safe_queue import TSQueue


@dataclass
class LBStats:
    total_received: int = 0
    total_dispatched: int = 0


class LoadBalancer:
    def __init__(self, lb_id: int, fp_queues: List[TSQueue[PacketJob]]):
        self.id = lb_id
        self._fp_queues = fp_queues
        self._num_fps = len(fp_queues)
        self._input_queue = TSQueue[PacketJob](max_size=10000)
        self._running = False
        self._thread: Optional[threading.Thread] = None

        self.received_count = 0
        self.dispatched_count = 0
        self._hasher = FiveTupleHash()

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        self._input_queue.shutdown()
        if self._thread and self._thread.is_alive():
            self._thread.join()

    def get_input_queue(self) -> TSQueue[PacketJob]:
        return self._input_queue

    def select_fp(self, tuple_obj: FiveTuple) -> int:
        return self._hasher(tuple_obj) % self._num_fps

    def _run(self):
        while self._running or not self._input_queue.empty():
            job_opt = self._input_queue.pop(timeout_ms=100)
            if job_opt is None:
                continue

            self.received_count += 1
            target_fp = self.select_fp(job_opt.tuple)
            self._fp_queues[target_fp].push(job_opt)
            self.dispatched_count += 1


class LBManager:
    def __init__(self, num_lbs: int, fps_per_lb: int, all_fp_queues: List[TSQueue[PacketJob]]):
        self.num_lbs = num_lbs
        self.fps_per_lb = fps_per_lb
        self.lbs: List[LoadBalancer] = []
        self._hasher = FiveTupleHash()

        for lb in range(num_lbs):
            start_idx = lb * fps_per_lb
            lb_fps = all_fp_queues[start_idx : start_idx + fps_per_lb]
            self.lbs.append(LoadBalancer(lb, lb_fps))

    def start_all(self):
        for lb in self.lbs:
            lb.start()

    def stop_all(self):
        for lb in self.lbs:
            lb.stop()

    def get_lb_for_packet(self, tuple_obj: FiveTuple) -> LoadBalancer:
        idx = self._hasher(tuple_obj) % self.num_lbs
        return self.lbs[idx]

    def get_aggregated_stats(self) -> LBStats:
        rec = sum(lb.received_count for lb in self.lbs)
        disp = sum(lb.dispatched_count for lb in self.lbs)
        return LBStats(total_received=rec, total_dispatched=disp)
