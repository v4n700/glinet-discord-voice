#!/bin/sh
# Sourced after GENERAL, ALT11 and auto in the isolated ARM64 engine lab.
[ "$$" = 1 ] && [ -f /lab.cpio.marker ] && [ "$revision" = 3 ] || exit 1
step=engine_catalog_discovery
/probe engine-catalog
revision=27
no_queue() {
    if pidof nfqws2; then return 1; fi
    if [ -e /proc/net/netfilter/nfnetlink_queue ]; then
        [ -z "$(cat /proc/net/netfilter/nfnetlink_queue)" ] || return 1
    fi
}
step=engine_catalog_off
/probe '{"action":"apply","settings":{"profile":"EXP","mode":"zapret","revision":27,"allLAN":false,"enabled":false,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
grep -q '"state":"off"' /tmp/status
absent
no_queue
/probe plain
echo 'PASS disabling zapret after all profiles removes workers, queues and rules'

# Leave the final profile active for the Plug-ins removal test.
step=engine_catalog_reenable
/probe '{"action":"apply","settings":{"profile":"EXP","mode":"zapret","revision":28,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"profile":"EXP"' /tmp/status
revision=29
