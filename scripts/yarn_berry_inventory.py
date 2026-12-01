"""Read-only dependency observations from Yarn 4 lockfile format 8."""
from __future__ import annotations

import re

if __package__:
    from . import dependency_inventory as core
    from . import yarn_dependency_inventory as yarn
    from .pnpm_dependency_inventory import _Yaml
else:
    import dependency_inventory as core
    import yarn_dependency_inventory as yarn
    from pnpm_dependency_inventory import _Yaml


def _parse(raw):
    # Yarn and pnpm both emit this bounded subset of YAML. Keep the public
    # error tied to the selected manager when its lockfile cannot be decoded.
    try:
        return _Yaml(raw).parse()
    except core.InventoryError as error:
        raise core.InventoryError(str(error).replace("pnpm", "Yarn")) from error


def _identity(name, request):
    if request.startswith("npm:"):
        reference = request[4:]
        if "@" in reference:
            return core._alias(name, request)
        return name, core._string(reference, "Yarn registry request")
    return name, request


def _dependency_meta(record, field):
    result = {}
    for descriptor, flags in yarn._mapping(record.get(field, {}), field).items():
        core._string(descriptor, "Yarn metadata descriptor")
        allowed = {"optional"} if field == "peerDependenciesMeta" else {"optional", "built", "unplugged"}
        if (not isinstance(flags, dict) or set(flags) - allowed
                or any(type(value) is not bool for value in flags.values())):
            raise core.InventoryError(f"unsupported Yarn {field} flags")
        result[descriptor] = flags
    return result


def _normalized_request(request):
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", request) and "/" not in request:
        return f"npm:{request}"
    return request


def _matches_project_root(name, locator, descriptors, record, manifest):
    # Yarn's Workspace resolver uses the project-relative "." even for an
    # anonymous root. Its generated name ends with the first six hex digits
    # of SHA-512("."). Other soft links always remain dependency observations.
    if (manifest is None or name != manifest.get("name", "root-workspace-0b6124")
            or locator != f"{name}@workspace:." or descriptors != [locator]
            or record.get("linkType") != "soft" or record.get("version") != "0.0.0-use.local"):
        return False

    # Lock generation merges ordinary and optional dependencies, then overlays
    # dev dependencies. Peer requests are stored without registry normalization.
    # Compare here, since a descriptor present for a different consumer cannot
    # establish that the project root still declares the same dependency.
    dependencies = {}
    optional_meta = {k: dict(v) for k, v in _dependency_meta(manifest, "dependenciesMeta").items()}
    for section in ("dependencies", "optionalDependencies", "devDependencies"):
        for alias, request in yarn._mapping(manifest.get(section, {}), section).items():
            alias = core._name(alias)
            dependencies[alias] = _normalized_request(core._string(request, "Yarn dependency request"))
            if section == "optionalDependencies":
                optional_meta.setdefault(alias, {})["optional"] = True
    return (dependencies == record.get("dependencies", {})
            and manifest.get("peerDependencies", {}) == record.get("peerDependencies", {})
            and optional_meta == record.get("dependenciesMeta", {})
            and _dependency_meta(manifest, "peerDependenciesMeta") == record.get("peerDependenciesMeta", {}))


def inventory(raw, native, manifests, config=None):
    if config is not None:
        settings = _parse(config)
        if set(settings) != {"nodeLinker"} or settings["nodeLinker"] not in ("pnp", "pnpm", "node-modules"):
            raise core.InventoryError("Yarn configuration requires explicit review")
    lock = _parse(raw)
    metadata = lock.pop("__metadata", None)
    if (not isinstance(metadata, dict) or metadata.get("version") != 8
            or set(metadata) - {"version", "cacheKey"} or not lock):
        raise core.InventoryError("expected a nonempty Yarn format 8 lockfile")
    if len(lock) > core.MAX_PACKAGES:
        raise core.InventoryError("Yarn package budget exceeded")
    rows, selectors, sources = [], {}, []
    locators = set()
    edges = 0
    allowed = {"version", "resolution", "checksum", "languageName", "linkType", "conditions",
               "dependencies", "peerDependencies", "dependenciesMeta", "peerDependenciesMeta", "bin"}
    for group, record in lock.items():
        if set(yarn._mapping(record, "package")) - allowed:
            raise core.InventoryError("unsupported Yarn package metadata")
        locator = core._string(record.get("resolution"), "Yarn resolution")
        if locator in locators:
            raise core.InventoryError("duplicate Yarn package resolution")
        locators.add(locator)
        name, reference = yarn._descriptor(locator)
        version = core._string(record.get("version"), "Yarn version")
        descriptors = group.split(", ")
        edges += len(descriptors)
        if edges > core.MAX_DEPENDENCY_EDGES:
            raise core.InventoryError("Yarn dependency edge budget exceeded")
        aliases = set()
        for descriptor in descriptors:
            alias, request = yarn._descriptor(descriptor)
            if _identity(alias, request)[0] != name:
                raise core.InventoryError("Yarn descriptor and resolution identities disagree")
            if descriptor in selectors:
                raise core.InventoryError("duplicate Yarn dependency descriptor")
            selectors[descriptor] = name
            if alias != name:
                aliases.add(alias)
        link = record.get("linkType")
        if link not in ("hard", "soft"):
            raise core.InventoryError("invalid Yarn linkType")
        row = core._row(name, version, native, source="yarn.lock", location=locator, linked=link == "soft")
        row.update(location_kind="yarn-locator", lockfile_format="berry-v8",
                   descriptors=sorted(descriptors), install_script_status="not-recorded")
        if aliases:
            row["installed_aliases"] = sorted(aliases)
            if aliases & native:
                row["risk_level"], row["has_native_addon"] = "critical", True
        if link == "soft" or not reference.startswith("npm:"):
            yarn._review(row, "Local or non-registry Yarn target requires review")
        for field in ("checksum", "conditions", "languageName"):
            if field in record:
                row[field] = core._string(record[field], f"Yarn {field}")
        if "bin" in record:
            row["bin"] = {core._string(k, "Yarn bin name"): core._string(v, "Yarn bin target")
                          for k, v in yarn._mapping(record["bin"], "bin").items()}
        for field in ("dependenciesMeta", "peerDependenciesMeta"):
            if field in record:
                row[field] = _dependency_meta(record, field)
        sources.append((f"yarn.lock#{locator}", record, ("dependencies", "peerDependencies")))
        # The root's locked edges above are always scanned, including peers.
        # Omit only the captured project itself from the dependency count.
        if row["has_native_addon"] or not _matches_project_root(
                name, locator, descriptors, record, manifests.get("package.json")):
            rows.append(row)

    for source, manifest in sorted(manifests.items()):
        if manifest.get("resolutions"):
            raise core.InventoryError("Yarn resolutions require explicit inventory support")
        sources.append((source, manifest, core.SECTIONS))
    for source, record, sections in sources:
        for section in sections:
            for alias, request in yarn._mapping(record.get(section, {}), section).items():
                edges += 1
                if edges > core.MAX_DEPENDENCY_EDGES:
                    raise core.InventoryError("Yarn dependency edge budget exceeded")
                alias = core._name(alias)
                request = core._string(request, "Yarn dependency request")
                name, requested_version = _identity(alias, request)
                descriptor = f"{alias}@{_normalized_request(request)}"
                if section != "peerDependencies" and selectors.get(descriptor) == name:
                    continue
                if len(rows) >= core.MAX_PACKAGES:
                    raise core.InventoryError("Yarn inventory row budget exceeded")
                row = core._row(name, requested_version, native, source=source, location=None,
                                unresolved=True, alias=alias)
                kind = section
                if (section == "dependencies" and source.startswith("yarn.lock#")
                        and record.get("dependenciesMeta", {}).get(alias, {}).get("optional") is True):
                    kind = "optionalDependencies"
                row.update(dependency_kind=kind, declared_in=source, requested=request,
                           lockfile_format="berry-v8")
                yarn._review(row, "Peer provider depends on the consuming installation"
                             if section == "peerDependencies" else "No exact Yarn descriptor")
                rows.append(row)
    return sorted(rows, key=lambda row: (row["name"], row["version"] or "",
                                        row["package_path"] or "", row["source"]))
