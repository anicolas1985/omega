from pathlib import Path

import yaml


# Review upstream action.yml and nested actions before adding a new pin.
APPROVED = {
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56",
    "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab",
}


def violations(node):
    if isinstance(node, list):
        for value in node:
            yield from violations(value)
    elif isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and not str(value).startswith("./") and value not in APPROVED:
                yield f"Unreviewed action reference: {value}"
            if key == "using" and str(value).lower() == "node20":
                yield "Node.js 20 runtime"
            yield from violations(value)


if __name__ == "__main__":
    root = Path(".")
    errors = []
    for suffix in ("yml", "yaml"):
        paths = [*root.rglob(f".github/workflows/*.{suffix}"), *root.rglob(f"action.{suffix}")]
        for path in sorted(paths):
            errors.extend(f"{path}: {error}" for error in violations(yaml.safe_load(path.read_text())))
    if errors:
        raise SystemExit("\n".join(errors))
