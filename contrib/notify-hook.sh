#!/bin/sh
# Example --exec hook: append one line per accepted event to a file.
# Event details arrive in SIA_* environment variables (already escaped) and
# as a JSON object on stdin. Replace the last line with your notifier.
set -eu
cat > /dev/null
printf '%s account=%s code=%s zone=%s %s\n' \
    "$(date -u +%FT%TZ)" "$SIA_ACCOUNT" "$SIA_CODE" "$SIA_ZONE" "$SIA_SUMMARY" \
    >> "${SIA_HOOK_LOG:-./sia-events.log}"
