#!/usr/bin/env python3
"""Print the generator's work list from ``models/manifest.json`` — the single
source of truth for which services are generated (#364 broad rollout).

Each line is three tab-separated fields:

    <service>\t<api_version>\t<package>

where ``service``/``api_version`` locate the pinned model under
``models/<service>/<api_version>/service-2.json`` and ``package`` is the zenv
package name + ``generated/<package>/`` directory. The package is the service
name with ``-`` mapped to ``_`` so it is a valid Zap identifier/module name
(``application-autoscaling`` -> ``application_autoscaling``); for the services
that have no hyphen (every client that predates the broad rollout) the two are
identical, so this is a no-op for them. A package name that would collide with a
Zap keyword gets a trailing ``_`` (``lambda`` -> ``lambda_``), matching the
generator's identifier escaping (``src/naming.rs``), so a consumer's
``import <package>`` parses (zaplang-io/aws-codegen#24).

The Makefile ``generate`` target, the CI "generated output is current" step, and
the Rust determinism test all consume this list, so adding or removing a service
is a one-line manifest edit and nothing else drifts.

Pure standard library; reads only the checked-in manifest (no network).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MANIFEST = Path(__file__).resolve().parent.parent / "models" / "manifest.json"

# Zap hard keywords, kept in sync with ``ZAP_KEYWORDS`` in ``src/naming.rs``
# (itself a mirror of ``Keyword::from_ident`` in zaplang-io/zap
# ``crates/syntax/src/token.rs``). A package name equal to one of these cannot be
# used as a module identifier, so it is escaped with a trailing ``_``. Only names
# that are whole-token keywords collide; ``lambda`` is the one live case across
# the manifest, but the full set keeps this robust as the manifest grows.
ZAP_KEYWORDS = frozenset(
    {
        "def", "return", "if", "elif", "else", "while", "for", "in", "range",
        "comptime", "break", "continue", "auto", "const", "raise", "assert",
        "try", "except", "finally", "with", "as", "yield", "lambda", "import",
        "channel", "close", "struct", "interface", "enum", "annotation",
        "decorator", "True", "False", "None", "and", "or", "not", "is",
        "int32", "int64", "float32", "float64", "i32", "i64", "f32", "f64",
        "uint8", "uint16", "uint32", "uint64", "u8", "u16", "u32", "u64",
        "usize", "bool", "char", "str", "bytes", "bigint", "complex", "list",
        "dict", "set", "heap", "array",
        # soft keywords lexed as idents today, escaped defensively (as in naming.rs)
        "do", "when", "match", "case", "spawn", "unsafe", "python", "select",
        "scope", "self",
    }
)


def package_name(service: str) -> str:
    """Map a botocore service name to a valid Zap package/module identifier."""
    pkg = service.replace("-", "_")
    if pkg in ZAP_KEYWORDS:
        pkg += "_"
    return pkg


def main() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    out = []
    for entry in manifest["services"]:
        svc = entry["service"]
        ver = entry["api_version"]
        out.append(f"{svc}\t{ver}\t{package_name(svc)}")
    sys.stdout.write("\n".join(out) + ("\n" if out else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
