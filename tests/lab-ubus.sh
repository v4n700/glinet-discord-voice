#!/bin/sh
[ -f /lab.cpio.marker ] || exit 1
case "$*" in
    '-t 2 call network.interface.lan status') echo '{"up":true,"l3_device":"br-lan","ipv4-address":[{"address":"192.168.9.1","mask":24}]}' ;;
    *) exec /bin/ubus "$@" ;;
esac
