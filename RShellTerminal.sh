#!/bin/sh
# RShellTerminal.sh — C2 bot console: live-streaming output, simple input
# usage:  docker compose exec C2 sh /work/RShellTerminal.sh

BOT_FIFO=/tmp/.c2cmd
LOG=/work/shells.log
ESC=$(printf '\033')

# announce based on history, then stream only NEW lines
if grep -q "\[CONNECTED\]\[RSHELL\]" "$LOG" 2>/dev/null; then
    echo "[i] session history found"
else
    echo "[.] no session yet - commands will queue for next connect"
fi
o=$(( $(wc -l < "$LOG") + 1 ))

echo "================ C2 RSHELL CONSOLE ================"
echo "  output streams live below; type commands at bot>"
echo "================================================="

# background streamer: pushes new log lines to the terminal as they appear
tail -n "+$o" -f "$LOG" &
STREAMER=$!
trap 'kill $STREAMER 2>/dev/null; exit 0' INT TERM EXIT

while true; do
    printf "bot> \n"
    read line || break
    case "$line" in
        *"$ESC"*|"") continue ;;   # ignore escape junk / empty lines
    esac
    echo "$line" > "$BOT_FIFO"
done