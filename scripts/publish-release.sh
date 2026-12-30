#!/usr/bin/env bash
# File purpose: Publishes complete draft releases while preserving published releases.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

set -euo pipefail

: "${GITHUB_REF_NAME:?release tag required}"
: "${RELEASE_TAG_OBJECT:?verified tag object required}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
release_version="${GITHUB_REF_NAME#v}"
python3 "${SCRIPT_DIR}/check-release-assets.py" release-assets --version "${release_version}" --manifest
assets=(release-assets/*.deb release-assets/*.rpm release-assets/*.sha256 release-assets/SHA256SUMS)

prerelease=false
release_core="${release_version%%+*}"
if [[ "${release_core}" == *-* ]]; then
    prerelease=true
fi

require_verified_tag() {
    local remote
    remote=$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/${GITHUB_REF_NAME}" --jq 'select(.object.type == "tag") | .object.sha')
    if [[ "${remote}" != "${RELEASE_TAG_OBJECT}" ]]; then
        echo 'Release tag changed after verification.' >&2
        exit 1
    fi
}

draft_identity() {
    gh release view "${GITHUB_REF_NAME}" --json isDraft,isPrerelease,tagName \
        --jq '"\(.isDraft) \(.isPrerelease) \(.tagName)"'
}

require_draft() {
    if [[ "$1" != "true ${prerelease} ${GITHUB_REF_NAME}" ]]; then
        echo 'Refusing to modify a published release or a draft with a different tag or release channel.' >&2
        exit 1
    fi
}

# A lookup failure cannot authorize an upload. Creation must succeed, followed
# by an independent draft check. API/network errors therefore fail closed.
if ! draft=$(draft_identity); then
    require_verified_tag
    gh release create "${GITHUB_REF_NAME}" --draft --verify-tag --notes-from-tag \
        --title "NeoDSE ${GITHUB_REF_NAME}" --prerelease="${prerelease}"
    draft=$(draft_identity)
fi
require_draft "${draft}"
# Immutable releases must also be enabled in repository settings, protecting
# against concurrent publication between the draft check and this upload.
require_verified_tag
gh release upload "${GITHUB_REF_NAME}" --clobber "${assets[@]}"
# A resumed draft can contain assets from an earlier attempt or manual upload.
# Verify the complete remote set before making any of it public.
gh release view "${GITHUB_REF_NAME}" --json assets | \
    python3 "${SCRIPT_DIR}/check-release-assets.py" release-assets --version "${release_version}" --published-assets
draft=$(draft_identity)
require_draft "${draft}"
require_verified_tag
gh release edit "${GITHUB_REF_NAME}" --draft=false --verify-tag --prerelease="${prerelease}"
