#!/usr/bin/env bash
# Whole-SDK compile gate: compile EVERY generated Zap service package against the
# pinned in-repo aws_core, under the published Zap toolchain image
# (zaplang-io/aws-codegen#24).
#
# Each generated client is a real zenv package that `import aws_core.<module>`s
# its runtime + codecs (zaplang-io/zap#283) and declares a path dependency on the
# vendored aws_core (vendor/aws_core). This script, for every package under
# generated/, materializes a throwaway consumer project that imports the service
# package + aws_core, creates the zenv, and runs `zap ir` on it — the full
# lex -> parse -> sema -> lowering pipeline, which elaborates every imported
# module including its `@derive(Json)` codecs. `zap ir` PASS is the compile
# contract the generated SDK must hold (it is what the post-wave audit treated as
# build-equivalent); it catches the ZAP3010/ZAP3003/ZAP2001/ZAP7003 classes
# without the cost of 400+ native LLVM link steps.
#
# HARD GATE: any package that fails to compile fails the script (exit 1). The
# per-package verdicts and a final summary are printed so a failure names the
# offending services.
#
# Usage:  scripts/compile_all.sh [glob]
#   glob        optional shell glob over generated/ dir names (default: all),
#               e.g. scripts/compile_all.sh 'account' or 's3*'
#   ZAP         the zap binary (default: zap — on PATH inside the image)
#   ZAP_STAGE   compile stage to run (default: ir; e.g. `build` for full native)
#   JOBS        parallel compiles (default: number of CPUs)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
zap="${ZAP:-zap}"
stage="${ZAP_STAGE:-ir}"
glob="${1:-*}"
jobs="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

core="$root/vendor/aws_core"
if [ ! -f "$core/zap.toml" ]; then
  echo "compile_all: no vendored aws_core at $core" >&2
  exit 2
fi

"$zap" version || { echo "compile_all: '$zap' not runnable" >&2; exit 2; }

workroot="$(mktemp -d)"
trap 'rm -rf "$workroot"' EXIT

# Compile one generated package. Writes "<pkg>\tPASS" / "<pkg>\tFAIL" to stdout
# and, on failure, the compiler output to <workroot>/<pkg>.log.
compile_one() {
  local pkgdir="$1" pkg
  pkg="$(basename "$pkgdir")"
  [ -f "$pkgdir/zap.toml" ] || return 0
  # The package's root module is src/<pkg>.zap (D-0001); confirm it exists.
  if [ ! -f "$pkgdir/src/$pkg.zap" ]; then
    echo -e "$pkg\tFAIL"
    echo "no src/$pkg.zap in $pkgdir" > "$workroot/$pkg.log"
    return 0
  fi
  local work="$workroot/$pkg"
  mkdir -p "$work/src"
  # A minimal consumer: a path dep on the service package and a main that imports
  # the client. Importing fully elaborates the service module (sema + @derive
  # expansion) — enough to prove it compiles. aws_core is NOT declared here: the
  # service package already path-depends on it (../../vendor/aws_core), so zenv
  # resolves it transitively with a single source. Declaring it again with a
  # different spec (e.g. an absolute path) makes zenv see two sources for the
  # module `aws_core` and fail ZAP6104 — this is exactly how a real downstream
  # consumer of a generated client depends on it.
  printf 'import %s\n\ndef main():\n    pass\n' "$pkg" > "$work/src/main.zap"
  cat > "$work/zap.toml" <<TOML
[package]
name = "compile_$pkg"
version = "0.0.0"

[dependencies]
$pkg = { path = "$pkgdir" }
TOML
  if ( cd "$work" \
        && "$zap" zenv create \
        && source zenv/activate \
        && "$zap" "$stage" src/main.zap ) > "$workroot/$pkg.log" 2>&1; then
    echo -e "$pkg\tPASS"
    rm -f "$workroot/$pkg.log"
  else
    echo -e "$pkg\tFAIL"
  fi
}
export -f compile_one
export workroot zap stage core

mapfile -t pkgdirs < <(find "$root/generated" -maxdepth 1 -mindepth 1 -type d -name "$glob" | sort)
total=${#pkgdirs[@]}
echo "compile_all: compiling $total generated package(s) with '$zap $stage' (jobs=$jobs)"

results="$workroot/results.tsv"
printf '%s\n' "${pkgdirs[@]}" \
  | xargs -P "$jobs" -I{} bash -c 'compile_one "$@"' _ {} \
  | sort > "$results"

pass=$(grep -c $'\tPASS$' "$results" || true)
fail=$(grep -c $'\tFAIL$' "$results" || true)

# Best-effort one-line error for a package: its first `error[ZAPxxxx]` / `error:`
# line, else (harness failures print neither) the last non-empty log line.
pkg_error() {
  local log="$workroot/$1.log"
  [ -f "$log" ] || { echo "<no log>"; return; }
  local e
  e="$(grep -m1 -E 'error\[ZAP[0-9]+\]|error:' "$log" 2>/dev/null)"
  [ -n "$e" ] || e="$(grep -vE '^\s*$' "$log" | tail -1)"
  echo "${e:-<empty log>}"
}

echo
echo "================ whole-SDK compile summary ================"
echo "  packages: $total    PASS: $pass    FAIL: $fail"
if [ "$fail" -gt 0 ]; then
  # Full log of the first failure, so a systematic harness/toolchain problem
  # (not a per-client compile error) is visible in CI without flooding the log.
  first_fail="$(awk -F'\t' '$2=="FAIL"{print $1; exit}' "$results")"
  if [ -n "$first_fail" ] && [ -f "$workroot/$first_fail.log" ]; then
    echo "  --- full log of first failing package ($first_fail) ---"
    sed 's/^/    | /' "$workroot/$first_fail.log"
    echo "  --- end log ---"
  fi
  echo "  failing packages (first error each):"
  while IFS=$'\t' read -r pkg verdict; do
    [ "$verdict" = FAIL ] || continue
    printf '    %-40s %s\n' "$pkg" "$(pkg_error "$pkg")"
  done < "$results"
fi
echo "==========================================================="

[ "$fail" -eq 0 ]
