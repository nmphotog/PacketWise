#!/bin/bash
# PacketWise build watcher (adapted from Thesi's thesi-watch.sh).
#
# Start:  cd ~/git/PacketWise && ./packetwise-watch.sh        Stop: Ctrl-C
#
# What it does: when the file .watch/request changes, it runs ONE fixed xcodebuild
# command for the iOS Simulator and saves the output to .watch/full.log.
# The request file is only a trigger. Its text is never executed; the single word
# "test" in it means "build and run the unit tests", "core" means "run the
# PacketEngine package tests on macOS", anything else means "build".
#
# What it does not do: no signing, no install on a device, no git, no deleting,
# nothing outside this folder except its own build cache in ~/Library/Caches/PacketWiseWatch.

set -u
cd "$(dirname "$0")" || exit 1

DIR=".watch"
REQ="$DIR/request"
STATUS="$DIR/status"
LOG="$DIR/full.log"
DERIVED="$HOME/Library/Caches/PacketWiseWatch"

mkdir -p "$DIR"

# Ignore a request left over from before this start.
last=""
[ -f "$REQ" ] && last=$(stat -f %m "$REQ")

echo "PacketWise watcher running. Waiting for build requests. Ctrl-C to stop."

while true; do
    if [ -f "$REQ" ]; then
        stamp=$(stat -f %m "$REQ")
        if [ "$stamp" != "$last" ]; then
            last="$stamp"
            word=$(head -c 16 "$REQ" | tr -cd 'a-z')

            if [ "$word" = "core" ]; then
                echo "$(date '+%H:%M:%S')  core tests started"
                echo "running core $stamp" > "$STATUS"
                ( cd Packages/PacketEngine && xcodebuild -scheme PacketEngine-Package \
                    -destination "platform=macOS" -derivedDataPath "$DERIVED-core" test ) > "$LOG" 2>&1
                code=$?
                echo "done core exit=$code $stamp $(date '+%Y-%m-%d %H:%M:%S')" > "$STATUS"
                echo "$(date '+%H:%M:%S')  core tests finished (exit $code)"
                continue
            elif [ "$word" = "test" ]; then
                action="test"
                dest="platform=iOS Simulator,name=iPhone 17,OS=latest"
            else
                action="build"
                dest="generic/platform=iOS Simulator"
            fi

            echo "$(date '+%H:%M:%S')  $action started"
            echo "running $action $stamp" > "$STATUS"

            xcodebuild -project PacketWise.xcodeproj -scheme PacketWise \
                -destination "$dest" -derivedDataPath "$DERIVED" \
                CODE_SIGNING_ALLOWED=NO "$action" > "$LOG" 2>&1
            code=$?

            echo "done $action exit=$code $stamp $(date '+%Y-%m-%d %H:%M:%S')" > "$STATUS"
            echo "$(date '+%H:%M:%S')  $action finished (exit $code)"
        fi
    fi
    sleep 2
done
