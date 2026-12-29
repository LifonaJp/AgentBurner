#!/bin/sh
prompt=$(cat)
case "$prompt" in
  *PREFLIGHT*)
    # Known-task preflight (FS 4.4): create the named file with the
    # expected content and verify it with a test before stopping.
    printf 'ok\n' > preflight.txt
    grep -qx 'ok' preflight.txt || exit 1
    echo "preflight ok"
    ;;
  *)
    echo done >> result.txt
    echo ok
    ;;
esac
