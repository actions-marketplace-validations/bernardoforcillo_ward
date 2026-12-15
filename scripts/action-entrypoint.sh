#!/bin/sh
set -eu

# GitHub Actions Docker entrypoint for Ward.
# Builds argv safely without shell evaluation or word-splitting of user inputs.
set -- scan "${INPUT_TARGET:-.}"

# Monorepos are detected automatically; "false" forces a single-project scan.
if [ "${INPUT_WORKSPACE:-auto}" = "false" ]; then
  set -- "$@" --no-workspace
fi

# Scope: comma-separated lists become repeated flags (items may contain spaces, never commas).
OLD_IFS="$IFS"
IFS=','
for item in ${INPUT_EXCLUDE:-}; do
  item="$(printf '%s' "$item" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  [ -n "$item" ] && set -- "$@" --exclude "$item"
done
for item in ${INPUT_PROJECT:-}; do
  item="$(printf '%s' "$item" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  [ -n "$item" ] && set -- "$@" --project "$item"
done
IFS="$OLD_IFS"

# With both inputs set, the format applies to the file (not to stdout), as before.
if [ -n "${INPUT_OUTPUT:-}" ] && [ -n "${INPUT_FORMAT:-}" ] && [ "$INPUT_FORMAT" != "table" ]; then
  set -- "$@" --output "$INPUT_FORMAT=$INPUT_OUTPUT"
else
  if [ -n "${INPUT_FORMAT:-}" ] && [ -z "${INPUT_OUTPUT:-}" ]; then
    set -- "$@" --format "$INPUT_FORMAT"
  fi
  if [ -n "${INPUT_OUTPUT:-}" ]; then
    set -- "$@" --output "$INPUT_OUTPUT"
  fi
fi

if [ -n "${INPUT_FAIL_ON:-}" ]; then
  set -- "$@" --fail-on "$INPUT_FAIL_ON"
fi

if [ -n "${INPUT_CDX_VERSION:-}" ]; then
  set -- "$@" --spec-version "$INPUT_CDX_VERSION"
fi

if [ -n "${INPUT_BUNDLE:-}" ]; then
  set -- "$@" --bundle "$INPUT_BUNDLE"
fi

if [ -n "${INPUT_LICENSE_DENY:-}" ]; then
  set -- "$@" --license-deny "$INPUT_LICENSE_DENY"
fi

if [ "${INPUT_ALLOW_PARTIAL:-false}" = "true" ]; then
  set -- "$@" --allow-partial
fi

# One --enrich list: the provider input plus the license and hash toggles.
ENRICH="${INPUT_ENRICH:-}"
[ "$ENRICH" = "none" ] && ENRICH=""
if [ "${INPUT_LICENSE_LOOKUP:-false}" = "true" ]; then
  ENRICH="${ENRICH:+$ENRICH,}licenses"
fi
if [ "${INPUT_HASH_DOWNLOAD:-false}" = "true" ]; then
  ENRICH="${ENRICH:+$ENRICH,}hashes"
fi
if [ -n "$ENRICH" ]; then
  set -- "$@" --enrich "$ENRICH"
fi

if [ "${INPUT_QUIET:-false}" = "true" ]; then
  set -- "$@" --quiet
fi

if [ "${INPUT_VERBOSE:-false}" = "true" ]; then
  set -- "$@" --verbose
fi

exec ward "$@"
