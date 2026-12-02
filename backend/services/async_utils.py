"""
Shared helper for calling async service functions (n8n webhook, email, SMS)
from synchronous code paths - some of which run inside FastAPI's sync `def`
endpoints (executed in a worker thread, no event loop present, plain
asyncio.run() is fine), and some of which run inside an already-active
event loop (the live syslog receiver's periodic detection task, or any
future async caller) - where asyncio.run() raises "cannot be called from a
running event loop".

This makes every *_sync() wrapper in n8n_notify.py / email_service.py /
sms_service.py safe to call from either context without the caller needing
to know or care which one it's in.
"""
import asyncio
import concurrent.futures
from typing import Awaitable, Callable, TypeVar

T = TypeVar("T")


def run_async(coro_factory: Callable[[], Awaitable[T]]) -> T:
    """Run an async coroutine from sync code, safely, regardless of whether
    the calling thread already has a running event loop.

    `coro_factory` is a zero-arg callable returning the coroutine (not the
    coroutine itself), so it can be constructed fresh in whichever thread
    actually ends up running it - a coroutine object can only be awaited
    once, and constructing it too early (before we know which path we'll
    take) would risk creating it on the wrong thread or leaving it unused.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        # No loop running on this thread - safe to use asyncio.run() directly.
        return asyncio.run(coro_factory())
    else:
        # Already inside a running loop - run the coroutine in a separate
        # thread with its own fresh event loop instead, and block until done.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(asyncio.run, coro_factory())
            return future.result()
