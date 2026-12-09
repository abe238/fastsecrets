#!/bin/bash
# Test stand-in for curl: answers the updater's "latest release" lookup with the redirect in
# SHIM_REDIRECT and logs the call. Any other use fails, so nothing can be downloaded.
echo "curl $*" >> "$SHIM_LOG"
case "$*" in
  *"-w %{redirect_url}"*"/releases/latest"*) printf '%s' "$SHIM_REDIRECT"; exit 0 ;;
esac
exit 22
