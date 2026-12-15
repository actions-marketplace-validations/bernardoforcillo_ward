#!/bin/sh
set -eu

# GitHub Actions Docker entrypoint for Ward.
# Builds argv safely without shell evaluation or word-splitting of user inputs.
set -- scan "${INPUT_TARGET:-.}"

if [ "${INPUT_WORKSPACE:-false}" = "true" ]; then
  set -- "$@" --workspace
fi

if [ -n "${INPUT_FORMAT:-}" ]; then
  set -- "$@" --format "$INPUT_FORMAT"
fi

if [ -n "${INPUT_OUTPUT:-}" ]; then
  set -- "$@" --output "$INPUT_OUTPUT"
fi

if [ -n "${INPUT_FAIL_ON:-}" ]; then
  set -- "$@" --fail-on "$INPUT_FAIL_ON"
fi

if [ -n "${INPUT_CDX_VERSION:-}" ]; then
  set -- "$@" --cdx-version "$INPUT_CDX_VERSION"
fi

if [ -n "${INPUT_BUNDLE:-}" ]; then
  set -- "$@" --bundle "$INPUT_BUNDLE"
fi

if [ "${INPUT_LICENSE_LOOKUP:-false}" = "true" ]; then
  set -- "$@" --license-lookup
fi

if [ -n "${INPUT_LICENSE_DENY:-}" ]; then
  set -- "$@" --license-deny "$INPUT_LICENSE_DENY"
fi

if [ "${INPUT_HASH_DOWNLOAD:-false}" = "true" ]; then
  set -- "$@" --hash-download
fi

if [ "${INPUT_ALLOW_PARTIAL:-false}" = "true" ]; then
  set -- "$@" --allow-partial
fi

if [ -n "${INPUT_ENRICH:-}" ]; then
  set -- "$@" --enrich "$INPUT_ENRICH"
fi

if [ "${INPUT_QUIET:-false}" = "true" ]; then
  set -- "$@" --quiet
fi

if [ "${INPUT_VERBOSE:-false}" = "true" ]; then
  set -- "$@" --verbose
fi

exec ward "$@"
