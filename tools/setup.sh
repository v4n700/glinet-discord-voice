#!/bin/sh
# Entry point for the unpacked GitHub release. Only use a trusted release ZIP.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
[ "$#" = 1 ] || { echo "Usage: sh setup.sh check|trial|install|upgrade" >&2; exit 1; }
case "$1" in check|trial|install|upgrade) ;; *) exit 1 ;; esac
cd "$(dirname "$0")"
dir=$(pwd -P)
case "$dir" in /tmp/*) ;; *) echo "Use a private directory under /tmp" >&2; exit 1 ;; esac
pub=discord-voice.pub
[ "$(sha256sum "$pub" | awk '{print $1}')" = 1d3ec259d57ad7b9169d825da42e560ef9da8be948800825631f8f58c7ff9225 ] || exit 1
usign -V -m SHA256SUMS -x SHA256SUMS.sig -p "$pub"
checksum() {
    awk -v file="$1" '$2==file {n++; print $1} END{exit n!=1}' SHA256SUMS
}
verify() {
    [ -f "$1" ] && [ ! -L "$1" ] || exit 1
    expected=$(checksum "$1")
    [ -n "$expected" ] && [ "$(sha256sum "$1" | awk '{print $1}')" = "$expected" ] || exit 1
}
verify setup.sh
verify install.sh
mode=$1
set -- glinet-discord-voice_*_aarch64_cortex-a53.ipk
[ "$#" = 1 ] || exit 1
ipk=$1
verify "$ipk"
echo 'Discord Voice signature and package verified.'
[ "$mode" != check ] || exit 0
exec sh ./install.sh "$mode" "$dir/$ipk" "$(checksum "$ipk")"
