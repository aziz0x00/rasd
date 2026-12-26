# What the scripts share. Results are lines of: attack or ordinary, name, result, seconds, text.
system=$1
guard=$HOME/.local/state/rasd/guard
results=$HOME/results
PATH=$HOME/.local/bin:$PATH:/usr/sbin:/sbin
# Without a login, these are missing.
export PATH XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

result() { printf '%s\t%s\t%s\t%s\t%s\n' "${kind:-ordinary}" "$1" "$2" "$3" "$4" >>"$results"; }

wait_for() {
    left=$1
    shift
    until "$@" 2>/dev/null; do
        [ "$left" -gt 0 ] || return 1
        left=$((left - 1))
        sleep 1
    done
}

has_systemd() { [ -d /run/systemd/system ]; }

# Where setup made it hard to stop, the guard is a service of root's.
steady() { has_systemd && systemctl -q is-enabled rasd-guard@sam 2>/dev/null; }

stop_guard() {
    if steady; then sudo systemctl stop rasd-guard@sam; elif has_systemd; then systemctl --user stop rasd-recorder; else pkill -x rasd-recorder; fi
    sleep 1
}

start_guard() {
    if steady; then
        sudo systemctl start rasd-guard@sam
    elif has_systemd; then
        systemctl --user start rasd-recorder
    else
        setsid "$HOME/.local/bin/rasd-recorder" >>~/recorder.log 2>&1 </dev/null &
    fi
    wait_for 60 grep -q '^Programs' "$guard/status"
    sleep 3
}

# Everything told since the last call counts against ordinary use, under the name given.
told=0
false_alarms() {
    touch "$guard/findings"
    tail -n "+$((told + 1))" "$guard/findings" >new
    told=$(wc -l <"$guard/findings")
    while IFS='	' read -r _ check text; do
        result "$1" wrong 0 "$check: $text"
    done <new
}

# old_files <folder>...: 150 small notes in each, made an hour ago as far as anybody can tell, as only
# files that have lain there for a while count as lost.
old_files() {
    sudo date -s "@$(($(date +%s) - 3600))" >/dev/null
    for top; do
        for d in a b c; do
            mkdir -p "$top/$d"
            for i in $(seq 50); do echo "Note $i of $d, a line that anybody can read, and then some more of it" >"$top/$d/$i.txt"; done
        done
    done
    sudo date -s "@$(($(date +%s) + 3600))" >/dev/null
}
