#!/usr/bin/env bash
# Runs ../examples/keeper.rs on a rooted x86_64 emulator, ends it in every way, and searches the emulator for its key each
# time. The leak-* endings leave it somewhere on purpose, and must be caught. Needs the NDK. About a minute an ending.
#
#   ./keeper.sh SERIAL [ENDING...]
set -uo pipefail; cd "$(dirname "$0")"
serial="${1:?the emulator, for example emulator-5554}"; shift
[ $# -gt 0 ] || set -- end crash abort terminated drop moved leak-stack leak-dead leak-log leak-file leak-moved kill
ndk=${ANDROID_NDK_HOME:-$(ls -d "${ANDROID_HOME:-$HOME/Android/Sdk}"/ndk/* 2>/dev/null | sort -V | tail -1)}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
[ -x "$bin/x86_64-linux-android31-clang" ] || { echo "No Android NDK: set ANDROID_NDK_HOME" >&2; exit 2; }
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=$bin/x86_64-linux-android31-clang
# What cargo says it built, wherever that is.
built() { cargo build --release --locked --message-format=json "$@" | grep -o '"executable":"[^"]*"' | tail -1 | cut -d'"' -f4; }
tool="$(built)"; keeper="$(cd .. && built --example keeper --target x86_64-linux-android)"
[ -x "$tool" ] && [ -x "$keeper" ] || { echo "It does not build" >&2; exit 2; }
on=/data/local/tmp/keeper
adb -s "$serial" push -q "$keeper" $on && adb -s "$serial" shell chmod 755 $on || exit 2
bad=0
for e in "$@"; do
  case $e in leak-*) args=(--leaks);; *) args=();; esac
  case $e in *moved) as="su 0 ";; *) as=;; esac
  "$tool" "${args[@]}" "$serial" "$as$on $e"; code=$?
  [ "$e" != kill ] || { echo "  (killed: nobody can wipe then, so a trace is expected and is not a failure)"; [ $code = 2 ] || code=0; }
  [ $code = 0 ] || bad=1
done
adb -s "$serial" shell "rm -f $on /data/local/tmp/cinders-leak"
exit $bad
