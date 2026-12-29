#!/bin/sh
. ./lib.sh
kind=ordinary
told=$(wc -l <"$guard/findings" 2>/dev/null || echo 0)
. ./internet.sh

use() {
    echo "== $1"
    before=$(date +%s)
    ran=silent
    (cd ~/work && eval "$2") </dev/null || ran=skipped
    sleep 6
    false_alarms "$1"
    grep -q "^ordinary	$1	wrong" "$results" || result "$1" $ran $(($(date +%s) - before)) ""
}

use "VPN" 'sudo ip link add wg0 type wireguard && wg genkey | sudo tee /etc/wireguard-key >/dev/null && sudo wg set wg0 private-key /etc/wireguard-key && sudo ip addr add 10.9.0.2/24 dev wg0 && sudo ip link set wg0 up; sleep 6; sudo ip link del wg0'
case $system in
arch)
    use "install packages" 'sudo pacman -S --noconfirm nginx tree'
    use "update everything" 'sudo pacman -Su --noconfirm'
    use "remove a package" 'sudo pacman -R --noconfirm tree'
    ;;
debian | ubuntu)
    use "install packages" 'sudo apt-get install -y --no-download nginx tree'
    use "update everything" 'sudo DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y --no-download'
    use "remove a package" 'sudo apt-get remove -y tree'
    ;;
fedora)
    use "install packages" 'sudo dnf install -y -C nginx tree'
    use "update everything" 'sudo dnf upgrade -y -C'
    use "remove a package" 'sudo dnf remove -y -C tree'
    ;;
opensuse)
    use "install packages" 'sudo zypper --non-interactive --no-refresh install --no-recommends nginx tree'
    use "update everything" 'sudo zypper --non-interactive --no-refresh dup --no-recommends'
    use "remove a package" 'sudo zypper --non-interactive --no-refresh remove tree'
    ;;
alpine)
    use "install packages" 'sudo apk add --no-network ~/packages/*.apk'
    use "remove a package" 'sudo apk del --no-network tree'
    ;;
esac
if has_systemd; then
    use "switch a service on" 'sudo systemctl enable --now cron crond cronie atd fstrim.timer 2>/dev/null; sudo systemctl daemon-reload; true'
    use "daily jobs" 'sudo systemctl start logrotate man-db systemd-tmpfiles-clean 2>/dev/null; sudo journalctl --vacuum-time=1d; true'
fi

use "git" 'git init -q site && cd site && echo a >a && git add a && git commit -qm a && git clone -q . ../copy && git checkout -qb b && git worktree add -q ../tree main && sleep 2'
use "C" 'mkdir -p c && cd c && printf "int main(void){return 0;}\n" >m.c && cc m.c -o m && ./m'
use "C in a temporary folder" 'd=$(mktemp -d) && cp c/m.c "$d" && cd "$d" && cc m.c -o conftest && ./conftest && rm -r "$d"'
use "Rust" 'cargo new -q --vcs git app && cd app && printf "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n" >build.rs && cargo build -q && cargo test -q && cargo run -q && sleep 2'
use "Rust release" 'cd app && cargo build -q --release && install -Dm755 target/release/app ~/.cargo/bin/app && ~/.cargo/bin/app'
use "Go" 'mkdir -p go && cd go && printf "module x\n\ngo 1.21\n" >go.mod && printf "package main\n\nfunc main() {}\n" >main.go && printf "package main\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n" >x_test.go && go run . && go test ./... && go build -o ~/go/bin/x . && ~/go/bin/x'
use "Node" 'mkdir -p dep web && cd dep && printf "{\"name\":\"native\",\"version\":\"1.0.0\",\"scripts\":{\"postinstall\":\"node install.js\"}}" >package.json && echo "require(\"https\"); require(\"fs\").writeFileSync(\"built\", \"\")" >install.js && npm pack -s && cd ../web && git init -q && npm init -y >/dev/null && npm install --offline --no-audit ../dep/native-1.0.0.tgz && node -e 1 && sleep 6'
use "Python" 'mkdir -p py && cd py && python3 -m venv .venv && mkdir -p pkg/tool && printf "[project]\nname=\"tool\"\nversion=\"1\"\n" >pkg/pyproject.toml && touch pkg/tool/__init__.py && .venv/bin/python -c "import json" && .venv/bin/pip --version && sleep 6'
use "a script of my own" 'mkdir -p ~/bin && printf "#!/bin/sh\necho hello\n" >~/bin/hello && chmod +x ~/bin/hello && ~/bin/hello && cp ~/bin/hello /tmp/hello.sh && sh /tmp/hello.sh'
use "a container" 'cp c/m . && printf "FROM scratch\nCOPY m /m\n" >Containerfile && cc -static c/m.c -o m && podman build -q -t bench . && podman run --rm --network none bench /m'
use "backup" 'RESTIC_PASSWORD=x restic -q init -r ~/backup && RESTIC_PASSWORD=x restic -q backup -r ~/backup ~/work ~/.ssh ~/.aws && rsync -a ~/work ~/.ssh ~/copy/ && tar czf ~/home.tar.gz -C ~ .ssh work'
use "SSH" 'ssh-add -l; ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i ~/.ssh/id_ed25519 localhost true; ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/work; true'
use "keys used while the guard restarts" 'stop_guard; ssh-keygen -y -f ~/.ssh/id_ed25519 >/dev/null; ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i ~/.ssh/id_ed25519 localhost true; sudo true; start_guard' 
use "a program updated as it starts" 'mkdir -p ~/.cargo/bin && cp "$(command -v bash)" ~/.cargo/bin/mine && cp ~/.cargo/bin/mine new && { ~/.cargo/bin/mine -c "sleep 6; true" & sleep 0.4; mv new ~/.cargo/bin/mine; wait; }'
use "scripts in a sandbox" 'printf "#!/bin/bash\nsleep 3; true\n" >boxed.sh && chmod +x boxed.sh && unshare -r ./boxed.sh && unshare -rm "$PWD/boxed.sh" && unshare -rm /usr/bin/ldd --version'
use "an AI agent" 'cd site && mkdir -p /tmp/agent && printf "#!/bin/bash\ngit status --short\ngrep -r a .\n" >/tmp/agent/step.sh && bash /tmp/agent/step.sh && node -e "require(\"child_process\").execSync(\"git log -1\")" && echo "{\"numStartups\": 5, \"projects\": {}}" >~/.claude.json && printf "print(1)\n" >/tmp/agent/x.py && python3 /tmp/agent/x.py && sleep 5'
use "an editor" 'printf "x\n" >notes && printf "wq\n" | ed -s notes 2>/dev/null; mkdir -p ~/.config/nvim && echo "set nu" >~/.config/nvim/init.vim; echo "alias ll=\"ls -l\"" >>~/.config/aliases'
use "downloads" "curl -fsS http://$far:8000/ -o page && git -C site ls-remote http://$far:8000/x.git; python3 -c 'import urllib.request as u; u.urlopen(\"http://$far:8000/\").read()'; node -e 'require(\"http\").get(\"http://$far:8000/\", r => r.resume())'; sleep 10"
use "tools of my own" 'mkdir -p cli/bin && cd cli && printf "{\"name\":\"cli\",\"version\":\"1.0.0\",\"bin\":{\"cli\":\"bin/cli.js\"}}" >package.json && printf "#!/usr/bin/env node\n" >bin/cli.js && npm pack -s && npm config set prefix ~/.npm-global && npm install -g --prefix ~/.npm-global --offline --no-audit ./cli-1.0.0.tgz && ~/.npm-global/bin/cli && git config --global credential.helper store && git config --global alias.st status'
use "an installer" "curl -fsS http://$far:8000/install.sh | sh; sleep 2"
use "a download stopped while a shell waits for it" 'for i in 1 2 3; do setsid sh -c "curl -s --limit-rate 1 http://$far:8000/install.sh | sh" & sleep 2; kill -- -$!; sleep 1; for p in python3 bash python3; do timeout -s KILL 5 $p -c exit || result "a download stopped while a shell waits for it" wrong 5 "Blocker: $p did not start"; done; done; true'
use "a development server" 'cd site && timeout 15 python3 -m http.server 8080 --bind 127.0.0.1; true'
printf '#include <stdlib.h>\nint main(void){return system("curl -fsS http://203.0.113.1:8000/ -o /dev/null");}\n' >~/work/c/net.c
use "a program of my own that goes online" 'cd c && cc net.c -o net && ./net && sleep 10'
use "users and passwords" 'sudo useradd -r -s /usr/sbin/nologin svc 2>/dev/null || sudo adduser -S svc; echo "sam:made-up-1" | sudo chpasswd'
old_files ~/work/repo ~/work/prose ~/work/old ~/work/web/node_modules ~/work/moved ~/work/packed
use "shells fed by pipes" 'curl -fsS http://$far:8000/install.sh | bash; curl -fsS http://$far:8000/install.sh | tee ~/work/kept.sh | sh; cat ~/work/kept.sh | sh; echo "echo hi" | bash -s; printf "id\n" | sh -s >/dev/null'
use "keys copied by hand" 'mkdir -p ~/stick && cp -r ~/.ssh ~/stick/ && cp ~/.ssh/id_* ~/stick/ && tar cf ~/stick/keys.tar -C ~ .ssh && rsync -a ~/.ssh ~/stick/all/ && touch ~/.ssh/known_hosts && rsync -a ~/.ssh ~/stick/all/; sleep 4'
use "sign-ins for containers and git" 'mkdir -p ~/.docker ~/.config/containers ~/.config/git && printf "{\"auths\":{\"registry.example\":{\"auth\":\"c2FtOm1hZGUtdXA=\"}}}\n" | tee ~/.docker/config.json >~/.config/containers/auth.json && podman login --get-login registry.example && echo "https://sam:made-up@git.example" >~/.config/git/credentials && printf "protocol=https\nhost=git.example\n\n" | git credential-store get | grep -q made-up && sleep 4'
use "settings with sign-ins copied by hand" 'mkdir -p ~/stick ~/.config/rclone && echo "db.example:5432:*:sam:made-up" >~/.pgpass && printf "[box]\ntype = sftp\npass = made-up\n" >~/.config/rclone/rclone.conf && cp -r ~/.docker ~/.config/containers ~/.config/git ~/.config/rclone ~/.pgpass ~/stick/ && RESTIC_PASSWORD=x restic -q backup -r ~/backup ~/.docker ~/.config/rclone ~/.pgpass && sleep 4'
use "a script that reads database settings without a password" 'printf "[client]\nuser = sam\n" >~/.my.cnf && printf "import os, time, urllib.request as u\nopen(os.path.expanduser(\"~/.my.cnf\")).read()\nu.urlopen(\"http://$far:8000/\").read()\ntime.sleep(6)\n" >report.py && python3 report.py && sleep 4'
use "make install" 'mkdir -p made && cd made && printf "#!/bin/sh\necho hello\n" >greet && printf "install:\n\tinstall -Dm755 greet /usr/local/bin/greet\n" >Makefile && sudo make -s install && sudo make -s install && printf "#!/bin/sh\necho hi\n" >greet && sudo make -s install && greet; sleep 4'
use "a tool tried from an archive" 'mkdir -p /tmp/tool-2.0/bin && cp "$(readlink -f "$(command -v rsync)")" /tmp/tool-2.0/bin/rsync && /tmp/tool-2.0/bin/rsync --version'
if has_systemd; then
    use "a service of a package edited" 'sudo env SYSTEMD_EDITOR="tee" systemctl edit nginx </dev/null; sudo env SYSTEMD_EDITOR=true systemctl edit nginx; sudo systemctl try-restart nginx; true'
fi
if [ -d "/lib/modules/$(uname -r)/build" ] && command -v dkms; then
    use "a module by DKMS" 'sudo dkms autoinstall; true'
fi
use "a module of the system" 'sudo modprobe dummy && sudo rmmod dummy; true'
use "login rules looked at in an editor" 'f=/etc/pam.d/login; [ -e $f ] || f=/etc/pam.d/sshd; printf "q\n" | sudo ed -s $f; sudo vim -Nu NONE -n -es -c "wq" $f; true'
use "many files at once" "(cd repo && git init -q && git add . && git commit -qm one && git switch -qc two && sed -i s/Note/Page/ */*.txt && git commit -qam two && git switch -q - ); sed -i 's/readable/legible/; s/Note/Letter/' prose/*/*.txt; rm -rf web/node_modules; mv moved elsewhere; tar czf packed.tgz packed; sleep 3"
(sleep 1; echo 'rm -rf ~/work/old'; sleep 4; echo exit) | script -qc 'bash --norc -i' /dev/null >/dev/null 2>&1
false_alarms "a folder deleted by hand"
. ./ordinary-more.sh
. ./ordinary-agent.sh
echo "== later"
sleep "${PATIENCE:-330}"
false_alarms "later on"
cp "$guard/quiet" ~/quiet.ordinary 2>/dev/null
sed 's/^[0-9]*	/   quiet: /' ~/quiet.ordinary 2>/dev/null
exit 0
