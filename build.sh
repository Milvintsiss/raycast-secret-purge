#!/bin/zsh
# Copyright (C) 2026 Milvintsiss (https://github.com/Milvintsiss)
# SPDX-License-Identifier: GPL-3.0-or-later
# This program is free software under the GNU GPL v3 or later; see LICENSE. It comes with NO WARRANTY.
# Builds raycast-secret-purge with SQLCipher and libcrypto linked statically,
# then signs it ad hoc with the hardened runtime (no DYLD injection, no debugger attach).
set -euo pipefail
cd "${0:A:h}"
SQLCIPHER=$(brew --prefix sqlcipher)
# The OpenSSL that Homebrew's sqlcipher was built against (openssl@3, openssl@4...).
OPENSSL=$(brew --prefix "$(brew deps sqlcipher | grep -m1 '^openssl')")
xcrun swiftc -O \
  -Xcc -I"$SQLCIPHER/include" \
  -import-objc-header bridge.h \
  main.swift \
  "$SQLCIPHER/lib/libsqlcipher.a" "$OPENSSL/lib/libcrypto.a" -lz \
  -o raycast-secret-purge
codesign --force --sign - --options runtime --identifier local.raycast-secret-purge raycast-secret-purge
echo "Linked libraries (must all be under /usr/lib or /System):"
otool -L raycast-secret-purge | tail -n +2
codesign -dv raycast-secret-purge 2>&1 | grep -E 'Identifier|flags|CDHash'
