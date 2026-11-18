#!/bin/sh
# Build the VAI records image from this folder (linux/amd64, like the base) and print its id.
# The labels let the capture runner check that the image holds this folder's patch and helper.
set -eu
cd "$(dirname "$0")"
TAG="${1:-vai-env0:0.2.0-records2}"
# No provenance/SBOM attestations: they turn the image into an index with no entry for the host
# platform, and task builds FROM it then fail with "no match for platform in manifest".
docker build --platform linux/amd64 --provenance=false --sbom=false \
  --label "vai.records.patch_sha256=$(shasum -a 256 records.patch | cut -d' ' -f1)" \
  --label "vai.records.helper_sha256=$(shasum -a 256 vai_env0_records.py | cut -d' ' -f1)" \
  -t "$TAG" .
docker image inspect "$TAG" --format '{{.Id}}'
