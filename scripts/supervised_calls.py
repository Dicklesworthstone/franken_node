"""Public JSON calls in a supervised batch or an explicit standalone engine session."""

import asyncio
from collections import deque
from dataclasses import dataclass
import hashlib
import json
import math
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
    """A run failed or did not return one verifiable result per input."""


class _SupervisorLost(CallError):
    """Further submissions must stop until the prior outcome is known."""


def _call_digest(*fields):
    """FrankenEngine extension_calls::chain_digest, with UTF-8 byte lengths."""
    digest = hashlib.sha256(b"franken-engine.extension-calls.v1")
    for field in fields:
        data = field.encode("utf-8")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise CallError("duplicate engine response field")
    return fields


def _invalid_constant(value):
    raise CallError(f"invalid JSON number {value}")


_REPLY_DECODER = json.JSONDecoder(object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)


def _public_answer(line, index, call, previous):
    # Keep the engine's exact JSON spelling. Python would reformat exponents
    # and escape strings differently, changing the recorded reply digest.
    try:
        text = line.decode("utf-8")
        # frankenctl/calls.rs writes this compact prefix and then a RawValue.
        # Decode a potentially large result once and parse only the small
        # envelope around it. Duplicate keys on either side still fail.
        prefix = f'{{"id":{index},"index":{index},"outcome":"returned","value":'
        if not text.startswith(prefix):
            raise CallError(f"invalid, failed or refused export at call {index}")
        start = len(prefix)
        value, end = _REPLY_DECODER.raw_decode(text, start)
        reply = _REPLY_DECODER.decode(prefix + "null" + text[end:])
        if (reply.keys() != {"id", "index", "outcome", "value", "label", "open",
                             "instructions", "head"} or reply["label"] != "Public"
                or reply["open"] is not True):
            raise CallError("expected an open public result without console output")
        instructions = reply["instructions"]
        if type(instructions) is not int or not 0 <= instructions <= call["instruction_budget"]:
            raise CallError("invalid call instruction count")
        digest = _call_digest("returned", text[start:end], "public")
        head = _call_digest(previous, str(index), call["export"], call["arguments"],
                            "public", str(call["instruction_budget"]), str(instructions), digest)
        if head != reply["head"]:
            raise CallError("engine call chain mismatch")
        record = dict(index=index, call=call, instructions=instructions,
                      reply_digest=digest, head=head)
        return value, record
    except (ValueError, KeyError, RecursionError) as error:
        raise CallError("malformed engine response") from error


class ResidentCalls:
    """One trusted CommonJS program in frankenctl, without the node supervisor.

    All arguments are public. Calls share module state, heap and timers.
    Answers are provisional until clean context exit checks the engine log.
    No retries. A timeout, cancellation in flight or bad reply ends the session.
    """

    def __init__(self, entry, report_dir, *, binary="frankenctl", timeout=30):
        self._entry = Path(entry).resolve(strict=True)
        if self._entry.suffix != ".cjs" or not self._entry.is_file():
            raise ValueError("expected a CommonJS .cjs file")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        self._directory = Path(report_dir).absolute()
        self.report_path = self._directory / "report.json"
        self.trust_path = self._directory / "trust.json"
        self._binary = binary
        self._timeout = timeout
        self._lock = asyncio.Lock()
        self._process = None
        self._closed = False
        self._aborted = False
        self._records = []
        self._bytes = 0
        self.completed = False

    async def __aenter__(self):
        if self._process is not None:
            raise RuntimeError("calls context already entered")
        self._directory.mkdir(mode=0o700)
        self._process = await asyncio.create_subprocess_exec(
            self._binary, "run", "--goal", "commonjs", "--input", str(self._entry),
            "--extension-id", "resident", "--calls", "-", "--out", str(self.report_path),
            "--emit-evidence-trust", str(self.trust_path),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            limit=1024 * 1024,
        )
        return self

    def _stop(self):
        self._closed = True
        self._aborted = True
        process = self._process
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        process.stdin.close()

    async def _abort(self):
        self._stop()
        process = self._process
        # Drain even a partial overlong frame so the pipe transport can close.
        while await process.stdout.read(64 * 1024):
            pass
        await process.wait()

    async def call(self, export, *args, budget=100_000):
        """Call a named export with JSON arguments and a per-call instruction budget."""
        if not isinstance(export, str) or not export:
            raise ValueError("expected a named export")
        if type(budget) is not int or not 1 <= budget <= 10_000_000_000:
            raise ValueError("invalid instruction budget")
        arguments = json.dumps(args, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        async with self._lock:
            if self._closed or self._process is None:
                raise RuntimeError("call inside an active engine session")
            index = len(self._records)
            header = json.dumps(dict(id=index, export=export, instruction_budget=budget),
                                ensure_ascii=False, separators=(",", ":"))
            line = (header[:-1] + ',"args":' + arguments + '}\n').encode("utf-8")
            if len(line) > _MAX_ARGUMENT:
                raise ValueError("call exceeds the 64 KiB argument limit")
            if index >= 4096 or self._bytes + len(line) > 4 * 1024 * 1024:
                raise CallError("session full, close and start a fresh session")
            call = dict(export=export, arguments=arguments, label="Public", instruction_budget=budget)
            previous = self._records[-1]["head"] if index else ""
            try:
                async with asyncio.timeout(self._timeout):
                    self._process.stdin.write(line)
                    await self._process.stdin.drain()
                    answer = await self._process.stdout.readline()
                if not answer.endswith(b"\n"):
                    raise CallError("engine closed before answering")
                value, record = _public_answer(answer, index, call, previous)
            except BaseException:
                await asyncio.shield(self._abort())
                raise
            self._bytes += len(line)
            self._records.append(record)
            return value

    async def __aexit__(self, *exc):
        self._closed = True
        try:
            async with self._lock:
                process = self._process
                if self._aborted:
                    return
                async with asyncio.timeout(self._timeout):
                    process.stdin.close()
                    if await process.stdout.read(1) or await process.wait() != 0:
                        raise CallError("unexpected engine termination or extra reply")
        except BaseException:
            # Cancellation can also arrive while a different task owns the
            # lock and is still reading a reply. Stop it before waiting.
            self._stop()
            async with self._lock:
                await asyncio.shield(self._abort())
            raise
        self._check_report()
        self.completed = True

    def _check_report(self):
        try:
            with self.report_path.open("rb") as stream:
                raw = stream.read(32 * 1024 * 1024 + 1)
            if len(raw) > 32 * 1024 * 1024:
                raise CallError("engine report exceeds 32 MiB")
            report = json.loads(raw, object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
            head = self._records[-1]["head"] if self._records else _call_digest()
            if (report["containment_action"] != "allow" or report["dropped_console_entries"] != 0
                    or report["console_output"] != [] or not self.trust_path.is_file()
                    or report["calls"] != dict(calls=len(self._records), head=head)
                    or report["replay_input"]["calls"] != dict(records=self._records)
                    # Python equality allows true == 1 and 0.0 == 0. A replay
                    # record requires actual integers in each counter field.
                    or type(report["calls"]["calls"]) is not int
                    or any(type(n) is not int
                           for row in report["replay_input"]["calls"]["records"]
                           for n in (row["index"], row["instructions"],
                                     row["call"]["instruction_budget"]))):
                raise CallError("engine report does not match the session")
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
            raise CallError("invalid final engine report") from error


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
