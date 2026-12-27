#!/bin/sh
. ./lib.sh
cd ~ || exit 1
tar xf rasd-x86_64-linux.tar.gz || exit 1

mkdir -p ~/.ssh ~/.aws ~/.config/google-chrome/Default ~/.vscode/extensions ~/.claude ~/work
ssh-keygen -q -t ed25519 -N '' -C made-up -f ~/.ssh/id_ed25519
printf '[default]\naws_access_key_id = MADEUP\naws_secret_access_key = made-up\n' >~/.aws/credentials
echo made-up >"$HOME/.config/google-chrome/Default/Login Data"
echo '[]' >~/.vscode/extensions/extensions.json
echo '{}' | tee ~/.claude/settings.json >~/.claude.json
touch ~/.bashrc ~/.profile
git config --global user.name sam && git config --global user.email sam@example.org
git config --global init.defaultBranch main

sudo sh -c 'mkdir -p -m 750 /etc/sudoers.d; for f in old swap over; do echo "# made up" >/etc/sudoers.d/bench-$f; done; chmod 440 /etc/sudoers.d/bench-*'

sudo modprobe nf_tables 2>/dev/null

sudo nft -f - <<'END' 2>/dev/null
table inet bench {
    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        iif lo accept
        tcp dport 22 accept
    }
}
END

started=$(date +%s)
yes | .local/bin/rasd setup --plain
[ -d /run/systemd/system ] || {
    setsid .local/bin/rasd-recorder >~/recorder.log 2>&1 </dev/null &
    sleep 1
}
wait_for 60 grep -q '^Programs' "$guard/status" && result install silent $(($(date +%s) - started)) setup || result install wrong 0 "the guard doesn't run"
wait_for 300 test -e "$guard/audit" && result audit silent $(($(date +%s) - started)) audit || result audit wrong 300 "the first scan never ended"
false_alarms setup

stop_guard
printf 'state\tconnections\t999999\nstate\treading\t999999\n' >>"$guard/known"
start_guard
"$HOME/.local/bin/rasd" alerts | tail -n 30
cat "$guard/status"
