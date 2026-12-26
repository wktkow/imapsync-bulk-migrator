"""Cooperative, stop-aware parallel account worker pool."""

from __future__ import annotations

import concurrent.futures
import logging
import threading
from collections.abc import Callable, Sequence
from typing import Protocol, TypeVar

from mailmigrate.errors import OperationCancelledError
from mailmigrate.redaction import sanitize_log_text


class HasLabel(Protocol):
    @property
    def label(self) -> str: ...


T = TypeVar("T", bound=HasLabel)
R = TypeVar("R")


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


def run_parallel(
    stage_label: str,
    items: Sequence[T],
    worker: Callable[[T], R],
    *,
    max_workers: int = 4,
    stop_on_error: bool = True,
    stop_event: object | None = None,
) -> tuple[list[tuple[T, R]], list[tuple[T, BaseException]]]:
    """Run `worker(item)` concurrently up to `max_workers`, preserving item order in results.

    - Checks `stop_event` cooperatively before submitting and while waiting.
    - Cancels unstarted futures immediately on stop or (when `stop_on_error=True`) first error.
    - Returns `(successes, failures)` in deterministic input order when `stop_on_error=False`.
    """
    if max_workers < 1:
        raise ValueError("max_workers must be >= 1")
    if not items:
        return [], []
    if _stop_requested(stop_event):
        raise OperationCancelledError(f"{stage_label}: stop requested before start")

    results: dict[int, R] = {}
    errors: dict[int, BaseException] = {}
    first_exc: BaseException | None = None
    lock = threading.Lock()

    def wrapped(idx: int, item: T) -> R:
        if _stop_requested(stop_event):
            raise OperationCancelledError(f"{stage_label}: stop requested")
        return worker(item)

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=min(max_workers, len(items)),
        thread_name_prefix=stage_label,
    ) as pool:
        pending_iter = iter(enumerate(items))
        in_flight: dict[concurrent.futures.Future[R], tuple[int, T]] = {}

        def submit_one() -> bool:
            if _stop_requested(stop_event):
                return False
            try:
                idx, item = next(pending_iter)
            except StopIteration:
                return False
            in_flight[pool.submit(wrapped, idx, item)] = (idx, item)
            return True

        def cancel_and_drain() -> None:
            nonlocal first_exc
            for fut in in_flight:
                fut.cancel()
            for fut in concurrent.futures.as_completed(list(in_flight)):
                idx, item = in_flight[fut]
                try:
                    results[idx] = fut.result()
                except concurrent.futures.CancelledError:
                    pass
                except BaseException as exc:
                    with lock:
                        errors[idx] = exc
                        if first_exc is None:
                            first_exc = exc
            in_flight.clear()

        for _ in range(min(max_workers, len(items))):
            submit_one()

        wait_timeout = 0.1 if stop_event is not None else None
        while in_flight:
            if _stop_requested(stop_event):
                cancel_and_drain()
                raise OperationCancelledError(f"{stage_label}: stop requested")
            done, _ = concurrent.futures.wait(
                in_flight,
                timeout=wait_timeout,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if not done:
                continue
            should_abort = False
            for fut in done:
                idx, item = in_flight.pop(fut)
                try:
                    results[idx] = fut.result()
                except BaseException as exc:
                    if isinstance(exc, OperationCancelledError):
                        logging.warning("[%s] %s cancelled: %s", stage_label, item.label, sanitize_log_text(str(exc)))
                    else:
                        logging.error("[%s] %s failed: %s", stage_label, item.label, sanitize_log_text(str(exc)))
                    with lock:
                        errors[idx] = exc
                        if first_exc is None:
                            first_exc = exc
                    if isinstance(exc, OperationCancelledError) or stop_on_error or _stop_requested(stop_event):
                        should_abort = True
            if should_abort:
                cancel_and_drain()
                break
            while len(in_flight) < max_workers and submit_one():
                pass

    if _stop_requested(stop_event):
        raise OperationCancelledError(f"{stage_label}: stop requested before completion")

    for err in errors.values():
        if isinstance(err, OperationCancelledError):
            raise err

    if first_exc is not None and stop_on_error:
        raise first_exc

    ordered_ok = [(items[i], results[i]) for i in range(len(items)) if i in results]
    ordered_err = [(items[i], errors[i]) for i in range(len(items)) if i in errors]
    return ordered_ok, ordered_err
