"""Versioned schemas for the public, serialized guard artifacts."""

import hashlib
import json
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

from ._core import canonical_json

SCHEMA_VERSION = "1.0.0"
LATEST_SCHEMA_VERSION = "1.4.0"
SCHEMA_VERSIONS = (SCHEMA_VERSION, "1.1.0", "1.2.0", "1.3.0", LATEST_SCHEMA_VERSION)


def export_artifact_schemas(version: str = LATEST_SCHEMA_VERSION) -> dict[str, dict[str, object]]:
    """Load a fresh copy of the release schemas, independent of the Pydantic version."""
    if version not in SCHEMA_VERSIONS:
        raise ValueError("Unsupported artifact schema version")
    schemas: dict[str, dict[str, object]] = {}
    for release in SCHEMA_VERSIONS:
        resource = files(__package__).joinpath(f"artifact-schemas-{release}.json")
        schemas.update(json.loads(resource.read_bytes()))
        if release == version:
            break
    return schemas


def write_schema_bundle(
    out_dir: str | Path, version: str = LATEST_SCHEMA_VERSION
) -> dict[str, object]:
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    checksums = {}
    with TemporaryDirectory(dir=directory) as tmp:
        stage = Path(tmp)
        for name, schema in sorted(export_artifact_schemas(version).items()):
            filename = name + ".schema.json"
            data = (canonical_json(schema) + "\n").encode("utf-8")
            (stage / filename).write_bytes(data)
            checksums[filename] = hashlib.sha256(data).hexdigest()
        index: dict[str, object] = {"schema_version": version, "schemas": checksums}
        (stage / "index.json").write_bytes((canonical_json(index) + "\n").encode("utf-8"))
        for filename in (*checksums, "index.json"):
            (stage / filename).replace(directory / filename)
    return index
