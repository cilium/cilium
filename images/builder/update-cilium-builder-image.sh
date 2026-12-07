#!/usr/bin/env bash

# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

set -o xtrace
set -o errexit
set -o pipefail
set -o nounset

image_full=${1}
if [[ ! "${image_full}" =~ ^[A-Za-z0-9][A-Za-z0-9./_-]*:[A-Za-z0-9_][A-Za-z0-9._-]*(@sha256:[0-9a-f]{64})?$ ]]; then
  echo "Invalid image reference: ${image_full}"
  exit 1
fi
root_dir="$(git rev-parse --show-toplevel)"

cd "${root_dir}"

# Rewrite a tracked regular file through a temporary file so that symbolic links are never followed.
update_file() {
  local expr="${1}" file="${2}" mode tmp
  mode="$(git ls-files --stage -- "${file}" | awk '{ print $1 }')"
  if [[ "${mode}" != "100644" && "${mode}" != "100755" ]] || [[ ! -f "${file}" || -L "${file}" ]]; then
    echo "Skipping ${file}: not a tracked regular file"
    return
  fi
  tmp="$(mktemp)"
  sed -E -e "${expr}" -- "./${file}" > "${tmp}"
  cat "${tmp}" > "./${file}"
  rm -f "${tmp}"
}

image="quay.io/cilium/cilium-builder"

used_by=()
while IFS= read -r -d '' file; do
  used_by+=("${file}")
done < <(find . -type f -name 'Dockerfile*' -print0 | xargs -0 git grep -lz -e CILIUM_BUILDER_IMAGE= --)

for i in "${used_by[@]}" ; do
  update_file "s#(CILIUM_BUILDER_IMAGE=|image: )${image}:.*\$#\1${image_full}#" "${i}"
done

devcontainer=(".devcontainer/devcontainer.json")

for i in "${devcontainer[@]}" ; do
  update_file "s#(\"image\": \")${image}:.*\",\$#\1${image_full}\",#" "${i}"
done

do_check="${CHECK:-false}"
if [ "${do_check}" = "true" ] ; then
  git diff --exit-code -- "${used_by[@]}" "${devcontainer[@]}" || (echo "Builder images out of date, " \
    "see https://docs.cilium.io/en/latest/contributing/development/images/#update-cilium-builder-runtime-images." && \
    exit 1)
fi
