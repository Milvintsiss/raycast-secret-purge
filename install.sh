#!/bin/zsh
# Copyright (C) 2026 Milvintsiss (https://github.com/Milvintsiss)
# SPDX-License-Identifier: GPL-3.0-or-later
# This program is free software under the GNU GPL v3 or later; see LICENSE. It comes with NO WARRANTY.
# Installs raycast-secret-purge and a LaunchAgent that runs it every 10 minutes.
#   ./install.sh            install (or update) and start
#   PERSONAL=1 ./install.sh  same, also removing links that hold personal data (--personal)
#   ./install.sh uninstall  stop and remove the LaunchAgent and the binary
set -euo pipefail
cd "${0:A:h}"
LABEL=local.raycast-secret-purge
BIN="$HOME/.local/bin/raycast-secret-purge"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG="$HOME/Library/Logs/raycast-secret-purge.log"
MIN_AGE=${MIN_AGE:-60}
EXTRA=()
EXTRA_XML=""
if [[ "${PERSONAL:-0}" == "1" ]]; then EXTRA=(--personal); EXTRA_XML="<string>--personal</string>"; fi

launchctl bootout "gui/$UID/$LABEL" 2>/dev/null || true

if [[ "${1:-}" == "uninstall" ]]; then
  rm -f "$PLIST" "$BIN"
  echo "Uninstalled. Log kept at $LOG. Keychain access stays granted until removed in Keychain Access (item 'Raycast', tab Access Control)."
  exit 0
fi

mkdir -p "${BIN:h}" "${PLIST:h}" "${LOG:h}"
install -m 755 raycast-secret-purge "$BIN"

# First run in the foreground, so macOS asks here for Keychain access ("Always Allow").
"$BIN" check --min-age "$MIN_AGE" "${EXTRA[@]}"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN</string><string>purge</string><string>--min-age</string><string>$MIN_AGE</string>$EXTRA_XML
  </array>
  <key>StartInterval</key><integer>600</integer>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
EOF
launchctl bootstrap "gui/$UID" "$PLIST"
echo "Installed: runs every 10 min, removes secret-like entries older than $MIN_AGE min${EXTRA_XML:+, personal-data links too}. Log: $LOG"
