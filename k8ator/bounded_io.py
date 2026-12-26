"""Bounded I/O with ordered results. The owner alone consumes and commits results."""
import hashlib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


# Workers may finish reads out of order. Consume futures in input order so a streaming
# digest and the committed prefix describe the same bytes even under load.
@contextmanager
def io_pool(width):
    """Reuse threads across directories. Drain all work before returning borrowed fds."""
    if type(width) is not int or not 1 <= width <= 8:
        raise ValueError("Expected 1 to 8 I/O workers")
    pool = ThreadPoolExecutor(max_workers=width, thread_name_prefix="k8ator-io") if width > 1 else None

    def ordered(fn, items, *, limit=None):
        if pool is None:
            for item in items:
                yield fn(item)
            return
        pending = deque()
        try:
            for item in items:
                cap = min(width, limit(item)) if limit else width
                while len(pending) >= cap:
                    yield pending.popleft().result()
                pending.append(pool.submit(fn, item))
            while pending:
                yield pending.popleft().result()
        finally:
            for future in pending:
                future.cancel()
            for future in pending:
                if not future.cancelled():
                    future.exception()

    try:
        yield ordered
    finally:
        if pool:
            pool.shutdown(wait=True, cancel_futures=True)


@contextmanager
def ordered_sha256(total):
    """Overlap hashing immutable reads with I/O. Only one hash update can be pending."""
    digest = hashlib.sha256()
    if total < 4 << 20:
        yield digest, digest.update
        return
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="k8ator-sha") as pool:
        pending = None

        def update(data):
            nonlocal pending
            if pending is not None:
                pending.result()
            pending = pool.submit(digest.update, data)

        yield digest, update
        if pending is not None:
            pending.result()


def changed_ranges(old, new, unit):
    """Coalesce adjacent changed units. Full copies stay one sequential write."""
    size = len(new)
    if len(old) != size or unit <= 0:
        raise ValueError("Invalid comparison window")
    if old == new:
        return
    if size <= unit:
        yield 0, size
        return
    # If both ends differ, avoid fragmenting a bulk rewrite into many I/Os.
    if old[:unit] != new[:unit] and old[-unit:] != new[-unit:]:
        yield 0, size
        return
    start = None
    for pos in range(0, size, unit):
        if old[pos:pos+unit] != new[pos:pos+unit]:
            if start is None:
                start = pos
        elif start is not None:
            yield start, pos
            start = None
    if start is not None:
        yield start, size



def poll_delays():
    """React quickly to short transitions, then return to the normal polling interval."""
    yield from (0.25, 0.5, 0.75, 1, 1, 1, 1, 1, 1, 1)
    while True:
        yield 2
