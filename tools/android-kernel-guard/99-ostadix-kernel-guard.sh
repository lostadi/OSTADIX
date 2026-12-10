#!/system/bin/sh
# Transparent late-start kernel guard. Root may disable it or remove this hook.
# No system mount, boot-image write, policy relaxation, or application grant.
GUARD=/data/adb/ostadix/kernel/ostadix-kernel-guard
DISABLED=/data/adb/ostadix/kernel/guard.disabled
[ -e "$DISABLED" ] && exit 0
exec "$GUARD" start
