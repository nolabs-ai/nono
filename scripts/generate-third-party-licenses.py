#!/usr/bin/env python3
"""Generate the third-party notices shipped with nono-cli release artifacts."""

import argparse
import json
import re
import subprocess
from pathlib import Path
from textwrap import fill


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "target" / "release-licenses" / "THIRD_PARTY_LICENSES.txt"
CRATES_IO_SOURCES = {
    "registry+https://github.com/rust-lang/crates.io-index",
    "registry+https://index.crates.io",
    "sparse+https://index.crates.io",
}
NOTICE_NAME = re.compile(
    r"(?:NOTICE|THIRD[-_]PARTY[-_]NOTICES?)(?:\.(?:txt|md|rst))?", re.I
)
# cargo-about cannot classify these multi-licence files as individual licence
# texts. Keep the upstream attributions in full alongside the SPDX texts.
ADDITIONAL_LICENCE_FILES = {
    "aws-lc-rs": ("LICENSE",),
    "aws-lc-sys": ("LICENSE",),
}


def crate_label(package):
    return f"{package['name']} {package['version']}"


def corresponding_source(package):
    source = package["source"]
    if source and source.rstrip("/") in CRATES_IO_SOURCES:
        name, version = package["name"], package["version"]
        return f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    raise ValueError(
        f"No corresponding source URL configured for {crate_label(package)}"
    )


def render(report):
    packages = [entry["package"] for entry in report["crates"]]
    cli = next(
        package
        for package in packages
        if package["name"] == "nono-cli" and package["source"] is None
    )
    crates = {
        package["id"]: package for package in packages if package["source"] is not None
    }
    if not crates:
        raise ValueError("cargo-about returned no third-party dependencies")

    ordered_crates = sorted(crates.values(), key=crate_label)
    licenses = {}
    crate_licenses = {crate_id: [] for crate_id in crates}
    for license_entry in report["licenses"]:
        key = (license_entry["id"], license_entry["text"].rstrip())
        users = licenses.setdefault(key, set())
        for entry in license_entry["used_by"]:
            crate_id = entry["crate"]["id"]
            if crate_id in crates:
                users.add(crate_label(crates[crate_id]))
                crate_licenses[crate_id].append(license_entry["id"])

    title = f"Third-party licences for nono {cli['version']}"
    lines = [
        title,
        "=" * len(title),
        "",
        "This bundle covers Cargo dependencies of the nono CLI.",
        "The licence texts and upstream notices follow the dependency list.",
        "",
    ]
    for package in ordered_crates:
        identifiers = sorted(set(crate_licenses[package["id"]]))
        if not identifiers:
            raise ValueError(f"No licence text generated for {crate_label(package)}")
        lines.append(f"{crate_label(package)} — {', '.join(identifiers)}")
        if "MPL-2.0" in identifiers:
            lines.append(f"  Corresponding source: {corresponding_source(package)}")

    lines.extend(["", "Licence texts", "============="])
    for (identifier, text), users in sorted(licenses.items()):
        if users:
            applies_to = fill(
                ", ".join(sorted(users)),
                width=88,
                initial_indent="Applies to: ",
                subsequent_indent="  ",
            )
            lines.extend(["", identifier, applies_to, "", text])

    lines.extend(["", "Upstream notices", "================"])
    for package in ordered_crates:
        root = Path(package["manifest_path"]).parent
        notices = {
            path
            for path in root.rglob("*")
            if NOTICE_NAME.fullmatch(path.name) and path.is_file()
        }
        notices.update(
            root / name for name in ADDITIONAL_LICENCE_FILES.get(package["name"], ())
        )
        for path in sorted(notices):
            relative_path = path.relative_to(root).as_posix()
            try:
                notice = path.read_text(encoding="utf-8").rstrip()
            except (OSError, UnicodeError) as error:
                raise ValueError(
                    f"Cannot include upstream notice {relative_path} for {crate_label(package)}: {error}"
                ) from error
            lines.extend(
                [
                    "",
                    f"{crate_label(package)} — {relative_path}",
                    "",
                    notice,
                ]
            )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", action="append", default=[])
    parser.add_argument("--no-default-features", action="store_true")
    args = parser.parse_args()

    command = [
        "cargo",
        "about",
        "generate",
        "--locked",
        "--fail",
        "--format",
        "json",
        "--manifest-path",
        "crates/nono-cli/Cargo.toml",
    ]
    for target in args.target:
        command.extend(["--target", target])
    if args.no_default_features:
        command.append("--no-default-features")

    result = subprocess.run(
        command,
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
    )
    bundle = render(json.loads(result.stdout))
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(bundle, encoding="utf-8")
    print(OUTPUT)


if __name__ == "__main__":
    main()
