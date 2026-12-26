"""Aggregate direct package calls from the isolated npm probe's unscored Node pass."""

import argparse
import json
import re
from pathlib import Path

from scripts import project_compat_runner as runner
from scripts.runtime_invoke_watchdog import read_stdin_file


# Selected CommonJS exports and prototype methods, not an exhaustive Node surface.
METHODS = {
    "assert": "ok equal strictEqual deepEqual deepStrictEqual throws",
    "buffer": "Buffer.from Buffer.alloc Buffer.allocUnsafe Buffer.concat Buffer.isBuffer Buffer.byteLength",
    "child_process": "spawn spawnSync exec execFile execSync execFileSync fork",
    "crypto": "createHash createHmac randomBytes randomUUID randomFillSync timingSafeEqual",
    "events": "EventEmitter.prototype.on EventEmitter.prototype.once EventEmitter.prototype.emit "
              "EventEmitter.prototype.removeListener EventEmitter.prototype.addListener",
    "fs": "readFile readFileSync writeFile writeFileSync existsSync stat statSync lstatSync readdir "
          "readdirSync realpathSync open openSync close closeSync createReadStream createWriteStream",
    "http": "createServer request get ServerResponse.prototype.writeHead",
    "net": "createConnection connect createServer Server.prototype.listen isIP",
    "os": "cpus platform homedir tmpdir arch type release hostname",
    "path": "join resolve normalize relative dirname basename extname isAbsolute parse format",
    "stream": "pipeline finished Readable.prototype.pipe Readable.prototype.push Writable.prototype.write",
    "timers": "setTimeout clearTimeout setInterval clearInterval setImmediate clearImmediate",
    "url": "URL URLSearchParams parse format resolve pathToFileURL fileURLToPath",
    "util": "format inspect inherits promisify deprecate types.isTypedArray types.isRegExp types.isDate",
}
APIS = sorted(f"{family}.{name}" for family, methods in METHODS.items() for name in methods.split())
PRELOAD = Path(__file__).with_suffix(".cjs")


def validate_sites(rows: list) -> list:
    if not isinstance(rows, list) or len(rows) > 8192:
        raise ValueError("invalid site list")
    seen = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != 3:
            raise ValueError("invalid site record")
        api, site, count = row
        if (api not in APIS or not isinstance(site, str) or not re.fullmatch("[0-9a-f]{64}", site)
                or site in seen or type(count) is not int or not 1 <= count < 2**53):
            raise ValueError("invalid site or multiplicity")
        seen.add(site)
    return sorted(rows)


def profile_result(normal: dict, leg: dict, path: Path) -> dict:
    """Keep only complete observations that replay the uninstrumented Node output exactly."""
    result = {"outcome": leg["outcome"], "elapsed_ms": leg["elapsed_ms"], "exit_code": leg["exit_code"],
              "disagreements": runner.reference_disagreements(normal, leg), "sites": None}
    if (leg["outcome"] != "completed" or leg["exit_code"] != 0
            or not leg["output_complete"] or not leg["stdin_delivery_complete"]):
        result["status"] = "incomplete"
    elif result["disagreements"]:
        result["status"] = "reference_drift"
    else:
        try:
            result["sites"] = validate_sites(json.loads(read_stdin_file(path, 1024 * 1024)))
            result["status"] = "observed"
        except (OSError, ValueError, RecursionError):
            result["status"] = "invalid_counts"
    return result


def package_result(comparison: dict, profile: dict | None) -> dict:
    """Export no guest streams, argv, absolute paths or exception text."""
    record = comparison["record"]
    fields = ("outcome", "exit", "elapsed_ms", "output_complete", "stdin_delivery_complete")
    runtimes = {name: {k: record[name + "_" + k] for k in fields} for name in ("node", "bun", "franken")}
    if record["match"]:
        verdict = "matched"
    elif (record["reference_disagreements"] or not comparison["valid_references"]
          or not record["franken_output_complete"] or not record["franken_stdin_delivery_complete"]
          or record["native_receipt"]["status"] != "matched"
          or record["native_ledger"]["status"] not in ("matched", "execution_denied")):
        verdict = "inconclusive"
    else:
        verdict = "mismatched"
    ledger = record["native_ledger"]
    return {"package": record["probe"], "workload": verdict, "runtimes": runtimes,
            "reference_disagreements": record["reference_disagreements"],
            "receipt": record["native_receipt"]["status"], "ledger": ledger["status"],
            "ledger_head": ledger.get("head_hash"), "ledger_key_sha256": ledger.get("public_key_sha256"),
            "profile": profile}


def aggregate(packages: list[dict], expected: list[str]) -> dict:
    """A shared transitive site counts once, but each invocation contributes its own calls."""
    sites = {}
    by_api = {}
    missing = set(expected)
    seen = set()
    for package in packages:
        name = package["package"]
        if name in seen or name not in expected:
            raise ValueError("duplicate or unselected workload")
        seen.add(name)
        profile = package["profile"]
        if profile["status"] != "observed":
            continue
        missing.remove(name)
        if package["workload"] not in ("matched", "mismatched", "inconclusive"):
            raise ValueError("unexpected workload verdict")
        for api, site, count in validate_sites(profile["sites"]):
            stat = by_api.setdefault(api, {"calls": 0, "matched": 0, "mismatched": 0, "inconclusive": 0})
            sites.setdefault(api, set()).add(site)
            stat["calls"] += count
            stat[package["workload"]] += count
    for api, stat in by_api.items():
        stat["sites"] = len(sites[api])
    total = sum(stat["calls"] for stat in by_api.values())
    # A whole application's output is insufficient evidence about any single API.
    return {"by_api_and_workload": dict(sorted(by_api.items())), "missing_profiles": sorted(missing),
            "distinct_sites": sum(len(ids) for ids in sites.values()),
            "api_weights": {"total": total, "covered": 0, "conformant": 0, "diverged": 0, "unknown": total},
            "denominator_bounded": False, "frequency_claim_passed": False}


def sign(payload: dict, key) -> dict:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return {"payload": payload, "public_key": key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
            "ed25519": key.sign(runner.encoded(payload)).hex()}


def verify(receipt: dict, public_key: str) -> dict:
    """Check both signatures against the operator's separately retained key and recount."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))

    def checked(envelope, schema):
        if (set(envelope) != {"payload", "public_key", "ed25519"} or envelope["public_key"] != public_key
                or envelope["payload"]["schema_version"] != schema):
            raise ValueError("unexpected npm usage envelope")
        key.verify(bytes.fromhex(envelope["ed25519"]), runner.encoded(envelope["payload"]))
        return envelope["payload"]

    report = checked(receipt, "franken-node/npm-usage/v1")
    selection = checked(report["selection"], "franken-node/npm-selection/v1")
    summary = aggregate(report["packages"], sorted(selection["packages"]))
    if runner.encoded(summary) != runner.encoded(report["summary"]):
        raise ValueError("inconsistent usage summary")
    return summary


if __name__ == "__main__":
    from cryptography.exceptions import InvalidSignature

    parser = argparse.ArgumentParser(description="Verify and recount a signed npm usage receipt")
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--public-key", required=True)
    args = parser.parse_args()
    try:
        signed = json.loads(args.receipt.read_bytes(), object_pairs_hook=runner.unique_pairs)
        print(json.dumps(verify(signed, args.public_key), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, InvalidSignature):
        parser.error("invalid npm usage receipt or signing key")
