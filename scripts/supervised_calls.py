"""Coalesce public, synchronous JSON calls in one asyncio loop and trust domain."""

import asyncio
from collections import deque
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
from typing import Any


_MAX_ARGUMENT = 64 * 1024


@dataclass(frozen=True)
class CallResult:
    value: Any
    receipt_path: Path
    index: int
    size: int


class CallError(RuntimeError):
    """The supervised run failed or did not return one result per input."""


class _SupervisorLost(CallError):
    """Further submissions must stop until the prior outcome is known."""


class SupervisedCalls:
    """One FIFO for a reviewed --calls artifact. Use inside async with.

    Every accepted call may execute even if its waiter is cancelled. Runs
    execute serially and never retry. No policy overrides are added. Arguments
    must be public because the batch travels as a single process argument.
    """

    def __init__(self, project, entry, *, binary="franken-node", batch_size=64,
                 capture_replay=False, graph_hash=None, env=None):
        if type(batch_size) is not int or not 1 <= batch_size <= 256:
            raise ValueError("batch_size must be an integer from 1 to 256")
        self._project = Path(project).resolve(strict=True)
        path = Path(entry)
        if path.is_absolute() or ".." in path.parts or path.suffix != ".cjs":
            raise ValueError("expected a project-relative .cjs entry")
        self._command = [binary, "run", "./" + str(path), "--runtime", "franken-engine",
                         "--frozen-modules", "--json"]
        if graph_hash is not None:
            self._command.extend(["--frozen-module-graph-hash", graph_hash])
        if capture_replay:
            self._command.append("--capture-replay")
        self._env = dict(os.environ if env is None else env)
        # Leave the native supervisor its full dispatch deadline (300s by
        # default) and extra time to admit, reap, and publish its evidence.
        self._timeout = max(300, int(self._env.get("FRANKEN_ENGINE_TIMEOUT_SECS", 300))) + 60
        self._size = batch_size
        self._queue = deque()
        self._loop = None
        self._worker = None
        self._closed = False

    async def __aenter__(self):
        if self._loop is not None:
            raise RuntimeError("calls context already entered")
        self._loop = asyncio.get_running_loop()
        return self

    async def __aexit__(self, *exc):
        self._closed = True
        if self._worker is not None:
            await asyncio.shield(self._worker)

    def submit(self, value) -> asyncio.Future[CallResult]:
        """Snapshot the input now. Reject excess work before accepting it."""
        if self._closed or self._loop is not asyncio.get_running_loop():
            raise RuntimeError("submit inside the active calls context")
        if len(self._queue) >= 256:
            raise asyncio.QueueFull
        item = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        length = len(item.encode("utf-8"))
        if length + 2 > _MAX_ARGUMENT:
            raise ValueError("call exceeds the 64 KiB argument limit")
        future = self._loop.create_future()
        self._queue.append((item, length, future))
        if self._worker is None or self._worker.done():
            self._worker = self._loop.create_task(self._drain())
        return future

    async def _drain(self):
        # Coalesce submissions made in this event-loop turn, even under an
        # eager task factory. No timer or minimum fill level delays a lone call.
        await asyncio.sleep(0)
        while self._queue:
            items, waiters = [], []
            used = 2  # brackets
            while self._queue and len(items) < self._size:
                item, length, waiter = self._queue[0]
                cost = length + int(bool(items))
                if used + cost > _MAX_ARGUMENT:
                    break
                self._queue.popleft()
                used += cost
                items.append(item)
                waiters.append(waiter)
            argument = "[" + ",".join(items) + "]"
            try:
                results = await asyncio.to_thread(self._run, argument, len(items))
            except (subprocess.TimeoutExpired, _SupervisorLost) as error:
                # The CLI has been killed. Without a known worker outcome we
                # cannot safely start another run in this queue.
                self._closed = True
                reason = (str(error) if isinstance(error, _SupervisorLost)
                          else "supervisor timed out")
                for waiter in waiters:
                    if not waiter.done():
                        waiter.set_exception(CallError(f"{reason}, outcome unknown"))
                while self._queue:
                    _, _, waiter = self._queue.popleft()
                    if not waiter.done():
                        waiter.set_exception(CallError("not started after supervisor loss"))
                return
            except Exception as error:
                # Each caller gets its own exception and traceback. A failure
                # after guest effects cannot safely be retried or bisected.
                for waiter in waiters:
                    if not waiter.done():
                        waiter.set_exception(CallError(str(error)))
            else:
                for waiter, result in zip(waiters, results, strict=True):
                    if not waiter.done():
                        waiter.set_result(result)

    def _run(self, argument, count):
        process = subprocess.run(
            [*self._command, "--", argument], cwd=self._project, env=self._env,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=self._timeout,
        )
        if process.returncode < 0:
            raise _SupervisorLost(f"supervisor stopped by signal {-process.returncode}")
        if process.returncode:
            try:
                detail = json.loads(process.stdout)["error"]
            except (ValueError, KeyError, TypeError):
                detail = process.stderr[:512].decode("utf-8", errors="replace")
            raise CallError(f"franken-node exited {process.returncode}: {detail}")
        try:
            report = json.loads(process.stdout)
            dispatch = report["dispatch"]
            receipt = report["receipt"]
        except (ValueError, KeyError, TypeError) as error:
            raise CallError("invalid native run report") from error
        if (report["success"] is not True or dispatch["used_fallback_runtime"] is not False
                or receipt["runtime_used"] != "franken_engine" or receipt["exit_code"] != 0):
            raise CallError("expected a successful native execution")
        output = dispatch["captured_output"]
        if output["stderr"]:
            raise CallError("unexpected guest diagnostics")
        try:
            response = json.loads(output["stdout"])
        except ValueError as error:
            raise CallError("expected only the --calls driver on stdout") from error
        if not isinstance(response, dict) or response.keys() != {"calls"}:
            raise CallError("expected a --calls response")
        rows = response["calls"]
        if not isinstance(rows, list) or len(rows) != count:
            raise CallError("expected one result per call")
        path = self._project / report["receipt_path"]
        return [CallResult(value, path, i, count) for i, value in enumerate(rows)]
