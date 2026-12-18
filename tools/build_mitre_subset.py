"""Build a compact Enterprise ATT&CK subset from official STIX 2.1 JSON."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import urlopen

SOURCE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
OUTPUT_PATH = Path(__file__).parents[1] / "data" / "mitre" / "attack_subset.json"
MAX_SOURCE_BYTES = 100 * 1024 * 1024
MAX_OUTPUT_BYTES = 1_000_000
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _read_source(path: Path | None) -> dict[str, object]:
    if path is None:
        if urlparse(SOURCE_URL).scheme != "https":
            raise ValueError("MITRE source URL must use HTTPS.")
        # Reviewed: constant official URL, with its scheme validated above.
        with urlopen(SOURCE_URL, timeout=45) as response:  # nosec B310
            raw = response.read(MAX_SOURCE_BYTES + 1)
    else:
        raw = path.read_bytes()
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("Source STIX document exceeds the 100 MiB safety limit.")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not isinstance(payload.get("objects"), list):
        raise ValueError("Input must be a STIX JSON document with an objects array.")
    return payload


def _attack_reference(obj: dict[str, object]) -> dict[str, str] | None:
    references = obj.get("external_references", [])
    if not isinstance(references, list):
        return None
    for reference in references:
        if (
            isinstance(reference, dict)
            and reference.get("source_name") == "mitre-attack"
            and isinstance(reference.get("external_id"), str)
            and isinstance(reference.get("url"), str)
        ):
            return {"id": reference["external_id"], "url": reference["url"]}
    return None


def build_subset(payload: dict[str, object], source_url: str = SOURCE_URL) -> dict[str, object]:
    """Select active Enterprise tactics and techniques with compact metadata."""
    objects = payload["objects"]
    if not isinstance(objects, list):
        raise ValueError("STIX objects must be a list.")
    collection = next(
        (
            obj for obj in objects
            if isinstance(obj, dict) and obj.get("type") == "x-mitre-collection"
            and obj.get("name") == "Enterprise ATT&CK"
        ),
        None,
    )
    version = collection.get("x_mitre_version") if isinstance(collection, dict) else None
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Enterprise ATT&CK collection has no x_mitre_version.")

    active = [
        obj for obj in objects
        if isinstance(obj, dict) and not obj.get("revoked", False)
        and not obj.get("x_mitre_deprecated", False)
    ]
    tactics_by_short_name: dict[str, dict[str, str]] = {}
    tactics = []
    for obj in active:
        if obj.get("type") != "x-mitre-tactic":
            continue
        reference = _attack_reference(obj)
        short_name = obj.get("x_mitre_shortname")
        if (
            reference is None
            or not reference["id"].startswith("TA")
            or not isinstance(short_name, str)
        ):
            continue
        tactic = {
            "id": reference["id"],
            "name": str(obj.get("name", "")),
            "description": str(obj.get("description", ""))[:300],
            "url": reference["url"],
        }
        tactics.append(tactic)
        tactics_by_short_name[short_name] = {"id": tactic["id"], "name": tactic["name"]}

    techniques = []
    for obj in active:
        if obj.get("type") != "attack-pattern":
            continue
        reference = _attack_reference(obj)
        if reference is None or TECHNIQUE_ID.fullmatch(reference["id"]) is None:
            continue
        phases = obj.get("kill_chain_phases", [])
        tactic_ids = sorted(
            {
                tactics_by_short_name[phase["phase_name"]]["id"]
                for phase in phases
                if isinstance(phase, dict)
                and phase.get("kill_chain_name") == "mitre-attack"
                and phase.get("phase_name") in tactics_by_short_name
            }
        ) if isinstance(phases, list) else []
        techniques.append(
            {
                "id": reference["id"],
                "name": str(obj.get("name", "")),
                "tactics": tactic_ids,
                "description": str(obj.get("description", ""))[:300],
                "url": reference["url"],
            }
        )
    techniques.sort(key=lambda item: item["id"])
    tactics.sort(key=lambda item: item["id"])
    if not techniques or not tactics:
        raise ValueError("No active Enterprise ATT&CK techniques or tactics were found.")
    return {
        "attack_version": version,
        "source_url": source_url,
        "tactics": tactics,
        "techniques": techniques,
    }


def write_subset(subset: dict[str, object], destination: Path = OUTPUT_PATH) -> int:
    raw = (json.dumps(subset, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(raw) >= MAX_OUTPUT_BYTES:
        raise ValueError(f"Generated ATT&CK subset must be <1 MB; got {len(raw):,} bytes.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(raw)
    return len(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stix_json", nargs="?", type=Path, help="Enterprise ATT&CK STIX JSON")
    parser.add_argument(
        "--source-url", default=SOURCE_URL, help="Source URL recorded in the subset"
    )
    args = parser.parse_args(argv)
    try:
        payload = _read_source(args.stix_json)
        subset = build_subset(payload, args.source_url)
        size = write_subset(subset)
    except (OSError, URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
        print(f"Could not build ATT&CK subset: {exc}", file=sys.stderr)
        if args.stix_json is None:
            print(
                "Manual step: download with `curl.exe -L "
                f"{SOURCE_URL} -o enterprise-attack.json`, then run "
                "`py -3.12 tools/build_mitre_subset.py enterprise-attack.json`.",
                file=sys.stderr,
            )
        return 1
    print(
        f"Wrote {len(subset['techniques']):,} techniques and "
        f"{len(subset['tactics']):,} tactics ({size:,} bytes), ATT&CK {subset['attack_version']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
