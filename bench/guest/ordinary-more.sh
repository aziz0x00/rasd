#!/bin/sh
# More of an ordinary day, written by someone who did not know what the guard looks for.
use "build a C library and run its test" '
rm -rf strbox && mkdir -p strbox/src strbox/include && cd strbox &&
printf "int sb_count(const char *s, char c);\n" > include/strbox.h &&
printf "%s\n" "#include \"strbox.h\"" "int sb_count(const char *s, char c) { int n = 0; while (*s) n += *s++ == c; return n; }" > src/strbox.c &&
printf "%s\n" "#include <stdio.h>" "#include \"strbox.h\"" "int main(void) { if (sb_count(\"banana\", 97) != 3) return 1; puts(\"ok\"); return 0; }" > src/test.c &&
printf "CC = gcc\nCFLAGS = -O2 -Wall -fPIC -Iinclude\n\nall: libstrbox.a libstrbox.so\n\nstrbox.o: src/strbox.c include/strbox.h\n\t\$(CC) \$(CFLAGS) -c src/strbox.c -o strbox.o\n\nlibstrbox.a: strbox.o\n\tar rcs libstrbox.a strbox.o\n\nlibstrbox.so: strbox.o\n\t\$(CC) -shared -o libstrbox.so strbox.o\n\ncheck: all\n\t\$(CC) \$(CFLAGS) src/test.c -L. -lstrbox -o runtest\n\tLD_LIBRARY_PATH=. ./runtest\n\nclean:\n\trm -f *.o *.a *.so runtest\n\n.PHONY: all check clean\n" > Makefile &&
make -j4 && make check && make clean'

use "install a Python package in editable mode" '
rm -rf wordtally && mkdir -p wordtally/src/wordtally && cd wordtally &&
printf "%s\n" "[build-system]" "requires = []" "build-backend = \"backend\"" "backend-path = [\".\"]" "" "[project]" "name = \"wordtally\"" "version = \"0.1\"" > pyproject.toml &&
printf "%s\n" "import collections, sys" "" "def tally(text):" "    return collections.Counter(text.split())" "" "def main():" "    print(dict(tally(\" \".join(sys.argv[1:]))))" > src/wordtally/__init__.py &&
printf "%s\n" \
 "import os, zipfile" \
 "NAME = \"wordtally-0.1-py3-none-any.whl\"" \
 "INFO = \"wordtally-0.1.dist-info/\"" \
 "def build_editable(folder, config_settings=None, metadata_directory=None):" \
 "    files = {" \
 "        \"wordtally.pth\": os.path.abspath(\"src\") + \"\n\"," \
 "        INFO + \"METADATA\": \"Metadata-Version: 2.1\nName: wordtally\nVersion: 0.1\n\"," \
 "        INFO + \"WHEEL\": \"Wheel-Version: 1.0\nGenerator: local\nRoot-Is-Purelib: true\nTag: py3-none-any\n\"," \
 "        INFO + \"entry_points.txt\": \"[console_scripts]\nwordtally = wordtally:main\n\"," \
 "    }" \
 "    files[INFO + \"RECORD\"] = \"\".join(n + \",,\n\" for n in list(files) + [INFO + \"RECORD\"])" \
 "    with zipfile.ZipFile(os.path.join(folder, NAME), \"w\") as z:" \
 "        for name, text in files.items():" \
 "            z.writestr(name, text)" \
 "    return NAME" > backend.py &&
python3 -m venv .venv &&
.venv/bin/python -m pip install -q --no-index --disable-pip-version-check -e . &&
.venv/bin/wordtally one two two'

use "unit tests with a small localhost server" '
rm -rf apitests && mkdir -p apitests && cd apitests &&
printf "%s\n" \
 "import json, threading, unittest, urllib.request" \
 "from http.server import BaseHTTPRequestHandler, HTTPServer" \
 "class Api(BaseHTTPRequestHandler):" \
 "    def do_GET(self):" \
 "        body = json.dumps({\"path\": self.path}).encode()" \
 "        self.send_response(200)" \
 "        self.send_header(\"Content-Length\", str(len(body)))" \
 "        self.end_headers()" \
 "        self.wfile.write(body)" \
 "    def log_message(self, *args):" \
 "        pass" \
 "class ApiTest(unittest.TestCase):" \
 "    def setUp(self):" \
 "        self.srv = HTTPServer((\"127.0.0.1\", 0), Api)" \
 "        threading.Thread(target=self.srv.serve_forever, daemon=True).start()" \
 "    def tearDown(self):" \
 "        self.srv.shutdown()" \
 "        self.srv.server_close()" \
 "    def test_paths(self):" \
 "        for path in (\"/\", \"/users\", \"/users/7\"):" \
 "            url = \"http://127.0.0.1:%d%s\" % (self.srv.server_port, path)" \
 "            self.assertEqual(json.load(urllib.request.urlopen(url))[\"path\"], path)" \
 "    def test_again(self):" \
 "        self.test_paths()" > test_api.py &&
python3 -m unittest -v'

use "npm workspaces install and test" '
rm -rf shop && mkdir -p shop/packages/price shop/packages/cart && cd shop &&
printf "%s\n" "{\"name\":\"shop\",\"private\":true,\"workspaces\":[\"packages/*\"],\"scripts\":{\"test\":\"npm test --workspaces --if-present\"}}" > package.json &&
printf "%s\n" "{\"name\":\"@shop/price\",\"version\":\"1.0.0\",\"main\":\"index.js\"}" > packages/price/package.json &&
printf "%s\n" "exports.tax = (n) => Math.round(n * 119) / 100;" > packages/price/index.js &&
printf "%s\n" "{\"name\":\"@shop/cart\",\"version\":\"1.0.0\",\"dependencies\":{\"@shop/price\":\"^1.0.0\"},\"scripts\":{\"test\":\"node test.js\"}}" > packages/cart/package.json &&
printf "%s\n" "const assert = require(\"assert\");" "const { tax } = require(\"@shop/price\");" "assert.strictEqual(tax(100), 119);" "console.log(\"cart ok\");" > packages/cart/test.js &&
npm install --offline --no-audit --no-fund && npm test'

use "npm install from a local tarball and build" '
rm -rf storefront && mkdir -p storefront/tools/banner storefront/web && cd storefront/tools/banner &&
printf "%s\n" "{\"name\":\"banner\",\"version\":\"1.0.0\",\"bin\":{\"banner\":\"cli.js\"},\"scripts\":{\"postinstall\":\"node setup.js\"}}" > package.json &&
printf "%s\n" "#!/usr/bin/env node" "console.log(\"<h1>\" + process.argv.slice(2).join(\" \") + \"</h1>\");" > cli.js &&
printf "%s\n" "require(\"fs\").writeFileSync(\"built.txt\", process.version);" > setup.js &&
chmod +x cli.js && npm pack --silent && cd ../../web &&
printf "%s\n" "{\"name\":\"web\",\"private\":true,\"scripts\":{\"prebuild\":\"mkdir -p dist\",\"build\":\"banner Hello Sam > dist/index.html\"}}" > package.json &&
npm install --offline --no-audit --no-fund ../tools/banner/banner-1.0.0.tgz &&
npm run build && grep -q "Hello Sam" dist/index.html'

use "cargo workspace build and test" '
rm -rf ledger && mkdir -p ledger/core/src ledger/cli/src && cd ledger &&
printf "%s\n" "[workspace]" "members = [\"core\", \"cli\"]" "resolver = \"2\"" > Cargo.toml &&
printf "%s\n" "[package]" "name = \"ledger-core\"" "version = \"0.1.0\"" "edition = \"2021\"" > core/Cargo.toml &&
printf "%s\n" "pub fn sum(v: &[i64]) -> i64 { v.iter().sum() }" "#[test]" "fn adds() { assert_eq!(sum(&[1, 2, 3]), 6); }" > core/src/lib.rs &&
printf "%s\n" "[package]" "name = \"ledger\"" "version = \"0.1.0\"" "edition = \"2021\"" "build = \"build.rs\"" "[dependencies]" "ledger-core = { path = \"../core\" }" > cli/Cargo.toml &&
printf "%s\n" "fn main() { println!(\"cargo:rustc-env=LEDGER_NAME=home\"); }" > cli/build.rs &&
printf "%s\n" "fn main() { println!(\"{} {}\", env!(\"LEDGER_NAME\"), ledger_core::sum(&[4, 5])); }" > cli/src/main.rs &&
cargo test --offline --workspace && cargo run --offline -q -p ledger'

use "git worktree for a hotfix" '
rm -rf app app-hotfix && git init -q -b main app && cd app &&
git config user.name Sam && git config user.email sam@example.org &&
printf "version=1\n" > app.conf && git add . && git commit -q -m "First version" &&
git worktree add -q -b hotfix ../app-hotfix && cd ../app-hotfix &&
printf "version=1.1\n" > app.conf && git commit -q -am "Raise the version" &&
cd ../app && git merge -q hotfix && git worktree remove ../app-hotfix && git branch -d hotfix &&
grep -q 1.1 app.conf'

use "git rebase with autosquash" '
rm -rf recipes && git init -q -b main recipes && cd recipes &&
git config user.name Sam && git config user.email sam@example.org &&
printf "soup\n" > soup.txt && git add . && git commit -q -m "Add soup" &&
git switch -q -c bread && printf "flour\n" > bread.txt && git add . && git commit -q -m "Add bread" &&
printf "rye\n" > rye.txt && git add . && git commit -q -m "Add rye" &&
printf "flour, salt\n" > bread.txt && git commit -q -a --fixup HEAD~1 &&
git switch -q main && printf "cake\n" > cake.txt && git add . && git commit -q -m "Add cake" &&
git switch -q bread && GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash main &&
git log --oneline && test "$(git rev-list --count HEAD)" = 4'

use "git stash and bisect" '
rm -rf hunt && git init -q -b main hunt && cd hunt &&
git config user.name Sam && git config user.email sam@example.org &&
for i in 1 2 3 4 5 6 7 8; do echo "$i" > n.txt; git add n.txt; git commit -q -m "Step $i"; done &&
echo "half done" >> n.txt && git stash push -q -m "try later" &&
git bisect start HEAD HEAD~7 && git bisect run sh -c "test \$(cat n.txt) -lt 6" &&
git bisect reset && git stash pop -q && grep -q "half done" n.txt'

use "pre-commit hook that runs a linter" '
rm -rf linted && git init -q -b main linted && cd linted && mkdir -p tools .git/hooks &&
git config user.name Sam && git config user.email sam@example.org &&
printf "%s\n" "import ast, sys" "for name in sys.argv[1:]:" "    text = open(name).read()" "    ast.parse(text, name)" "    if \"\t\" in text:" "        sys.exit(name + \": tab found\")" "print(\"lint ok\")" > tools/lint.py &&
printf "%s\n" "#!/bin/sh" "files=\$(git diff --cached --name-only --diff-filter=ACM -- \"*.py\")" "[ -z \"\$files\" ] && exit 0" "exec python3 tools/lint.py \$files" > .git/hooks/pre-commit &&
chmod +x .git/hooks/pre-commit &&
printf "def broken(:\n" > main.py && git add . && ! git commit -q -m "Broken" 2>/dev/null &&
printf "def fine():\n    return 1\n" > main.py && git add . && git commit -q -m "Fine" && git log --oneline'

use "push to a bare repo that publishes a site" '
rm -rf hub.git blog public && mkdir -p public && git init -q --bare -b main hub.git && mkdir -p hub.git/hooks &&
printf "%s\n" "#!/bin/sh" "git --work-tree=\"\$HOME/work/public\" checkout -f main" > hub.git/hooks/post-receive &&
chmod +x hub.git/hooks/post-receive && git init -q -b main blog && cd blog &&
git config user.name Sam && git config user.email sam@example.org &&
printf "<h1>My blog</h1>\n" > index.html && git add . && git commit -q -m "First post" &&
git remote add origin ../hub.git && git push -q -u origin main && grep -q blog ../public/index.html'

use "git aliases and a global ignore file" '
mkdir -p ~/.config/git && printf "%s\n" "*.swp" ".DS_Store" "__pycache__/" ".venv/" > ~/.config/git/ignore &&
git config --global alias.st "status -sb" && git config --global alias.lg "log --oneline --graph" &&
git config --global pull.rebase true && git config --global init.defaultBranch main &&
git config --global --get-regexp "^alias"'

# May be mentioned: shell startup files change, including PATH.
use "shell alias, prompt and PATH" '
touch ~/.bashrc ~/.profile && cp ~/.bashrc ~/.bashrc.bak &&
printf "%s\n" "" "# my own settings" "alias ll=\"ls -lah\"" "alias gs=\"git status\"" "HISTSIZE=20000" "PS1=\"\\u@\\h \\w \\\$ \"" >> ~/.bashrc &&
printf "%s\n" "" "export EDITOR=nano" "export PATH=\"\$HOME/.local/bin:\$PATH\"" >> ~/.profile &&
bash -n ~/.bashrc && sh -n ~/.profile && diff ~/.bashrc.bak ~/.bashrc | tail -n 4'

# May be mentioned: a new user timer and service.
use "nightly notes backup with a user timer" '
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}" &&
mkdir -p ~/notes ~/backups ~/.local/bin ~/.config/systemd/user && printf "call the plumber\n" > ~/notes/todo.txt &&
printf "%s\n" "#!/bin/sh" "set -e" "tar -czf \"\$HOME/backups/notes-\$(date +%F).tar.gz\" -C \"\$HOME\" notes" "find \"\$HOME/backups\" -name \"notes-*.tar.gz\" -mtime +14 -delete" > ~/.local/bin/backup-notes &&
chmod +x ~/.local/bin/backup-notes &&
printf "%s\n" "[Unit]" "Description=Back up my notes" "" "[Service]" "Type=oneshot" "ExecStart=%h/.local/bin/backup-notes" > ~/.config/systemd/user/backup-notes.service &&
printf "%s\n" "[Unit]" "Description=Back up my notes every night" "" "[Timer]" "OnCalendar=*-*-* 02:30:00" "Persistent=true" "" "[Install]" "WantedBy=timers.target" > ~/.config/systemd/user/backup-notes.timer &&
systemctl --user daemon-reload && systemctl --user enable --now backup-notes.timer &&
systemctl --user start backup-notes.service && tar -tzf ~/backups/notes-"$(date +%F)".tar.gz'

# May be mentioned: a new user service (started once, not enabled).
use "home page as a user service" '
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}" &&
mkdir -p homepage ~/.config/systemd/user && printf "<h1>Home</h1>\n" > homepage/index.html &&
printf "%s\n" "[Unit]" "Description=My home page" "" "[Service]" "ExecStart=/usr/bin/timeout 25 /usr/bin/python3 -m http.server 8123 --bind 127.0.0.1 --directory %h/work/homepage" > ~/.config/systemd/user/homepage.service &&
systemctl --user daemon-reload && systemctl --user start homepage.service &&
curl -fsS --retry 8 --retry-connrefused --retry-delay 1 http://127.0.0.1:8123/ &&
systemctl --user stop homepage.service'

use "own helper scripts in ~/.local/bin" '
mkdir -p ~/.local/bin &&
printf "%s\n" "#!/bin/sh" "# todo TEXT adds a line, todo alone lists them" "f=\"\$HOME/.todo\"" "if [ \$# -gt 0 ]; then echo \"\$*\" >> \"\$f\"; else cat -n \"\$f\"; fi" > ~/.local/bin/todo &&
printf "%s\n" "#!/usr/bin/env python3" "import os, sys" "root = sys.argv[1] if len(sys.argv) > 1 else \".\"" "sizes = [(e.stat(follow_symlinks=False).st_size, e.name) for e in os.scandir(root)]" "for size, name in sorted(sizes, reverse=True)[:5]:" "    print(size, name)" > ~/.local/bin/biggest &&
chmod +x ~/.local/bin/todo ~/.local/bin/biggest &&
~/.local/bin/todo buy milk && ~/.local/bin/todo && ~/.local/bin/biggest ~'

use "desktop entry for my own app" '
mkdir -p ~/.local/bin ~/.local/share/applications ~/.local/share/icons/hicolor/scalable/apps &&
printf "%s\n" "#!/usr/bin/env python3" "import pathlib" "for p in sorted((pathlib.Path.home() / \"notes\").glob(\"*.txt\")):" "    print(p.name)" > ~/.local/bin/notes-viewer &&
chmod +x ~/.local/bin/notes-viewer &&
printf "%s\n" "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"48\" height=\"48\"><rect width=\"48\" height=\"48\" rx=\"8\" fill=\"#38a\"/></svg>" > ~/.local/share/icons/hicolor/scalable/apps/notes-viewer.svg &&
printf "%s\n" "[Desktop Entry]" "Type=Application" "Name=Notes Viewer" "Comment=List my notes" "Exec=$HOME/.local/bin/notes-viewer" "Icon=notes-viewer" "Terminal=true" "Categories=Utility;" > ~/.local/share/applications/notes-viewer.desktop &&
if command -v update-desktop-database >/dev/null; then update-desktop-database ~/.local/share/applications; fi &&
~/.local/bin/notes-viewer'

use "editor settings of a project" '
mkdir -p gadget/.vscode && cd gadget &&
printf "%s\n" "root = true" "" "[*]" "indent_style = space" "indent_size = 4" "insert_final_newline = true" "" "[Makefile]" "indent_style = tab" > .editorconfig &&
printf "%s\n" "{" "  \"editor.formatOnSave\": true," "  \"files.trimTrailingWhitespace\": true," "  \"python.testing.unittestEnabled\": true" "}" > .vscode/settings.json &&
printf "%s\n" "{" "  \"version\": \"2.0.0\"," "  \"tasks\": [{\"label\": \"build\", \"type\": \"shell\", \"command\": \"make\", \"group\": \"build\"}]" "}" > .vscode/tasks.json &&
python3 -m json.tool .vscode/settings.json && python3 -m json.tool .vscode/tasks.json'

# May be mentioned: the ssh client config changes.
use "ssh config for a host alias" '
mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/config && chmod 600 ~/.ssh/config &&
printf "%s\n" "" "Host nas" "    HostName 192.168.1.20" "    User sam" "    Port 22" "    ServerAliveInterval 30" >> ~/.ssh/config &&
if command -v ssh >/dev/null; then ssh -G nas | grep -i "^hostname 192.168.1.20"; fi'

use "rotate the logs of my own app" '
mkdir -p ingest/logs && cd ingest/logs &&
for day in 1 2 3 4; do
  for i in 3 2 1; do
    if [ -f "app.log.$i.gz" ]; then mv "app.log.$i.gz" "app.log.$((i + 1)).gz"; fi
  done
  if [ -f app.log ]; then mv app.log app.log.1 && gzip -f app.log.1; fi
  seq 1 2000 | sed "s/^/day $day line /" > app.log
done
rm -f app.log.4.gz && ls -l && gzip -t app.log.1.gz'

use "logrotate rule for an app" '
sudo mkdir -p /etc/logrotate.d /var/log/ingest && sudo chown sam /var/log/ingest &&
printf "started\n" > /var/log/ingest/app.log &&
printf "%s\n" "/var/log/ingest/*.log {" "    su sam sam" "    weekly" "    rotate 4" "    compress" "    missingok" "    notifempty" "}" | sudo tee /etc/logrotate.d/ingest >/dev/null &&
sudo chmod 644 /etc/logrotate.d/ingest &&
if sudo sh -c "command -v logrotate" >/dev/null; then sudo logrotate -d /etc/logrotate.d/ingest; fi'

# May be mentioned: /etc/hosts and the machine name change.
use "change the hostname" '
if ! grep -q workshop /etc/hosts; then printf "127.0.1.1 workshop\n" | sudo tee -a /etc/hosts >/dev/null; fi &&
sudo hostnamectl set-hostname workshop && test "$(uname -n)" = workshop'

# May be mentioned: a kernel setting changes, though a harmless one.
use "raise the file watch limit with sysctl" '
printf "%s\n" "# editors and bundlers watch many files" "fs.inotify.max_user_watches = 524288" "vm.swappiness = 20" | sudo tee /etc/sysctl.d/90-desktop.conf >/dev/null &&
sudo sysctl -p /etc/sysctl.d/90-desktop.conf && test "$(cat /proc/sys/vm/swappiness)" = 20'

# May be mentioned: log settings change and the journal service restarts.
use "limit the size of the journal" '
sudo mkdir -p /etc/systemd/journald.conf.d &&
printf "%s\n" "[Journal]" "SystemMaxUse=300M" "MaxRetentionSec=2month" | sudo tee /etc/systemd/journald.conf.d/size.conf >/dev/null &&
sudo systemctl restart systemd-journald && systemctl is-active systemd-journald && sudo journalctl --disk-usage'

use "make a shared media folder" '
sudo install -d -o sam -g sam -m 2775 /srv/media /srv/media/music /srv/media/films &&
printf "Films go here\n" > /srv/media/films/README.txt && ls -lR /srv/media'

use "pack, verify and unpack an archive" '
rm -rf papers papers-copy && mkdir -p papers/2024 papers/2025 papers-copy &&
for i in 1 2 3 4 5 6; do head -c 200000 /dev/urandom > "papers/2024/scan-$i.pdf"; seq 1 500 > "papers/2025/list $i.txt"; done &&
tar -czf papers.tar.gz papers && sha256sum papers.tar.gz > papers.tar.gz.sha256 &&
sha256sum -c papers.tar.gz.sha256 && tar -xzf papers.tar.gz -C papers-copy &&
diff -r papers papers-copy/papers && python3 -m zipfile -c papers.zip papers/2025 && python3 -m zipfile -t papers.zip'

use "sync photos to a second folder" '
rm -rf photos photos-mirror && mkdir -p photos/trip photos-mirror &&
for i in 1 2 3 4 5 6 7 8; do head -c 150000 /dev/urandom > "photos/trip/DSC $i.JPG"; done &&
n=1 && for f in photos/trip/*.JPG; do mv "$f" "photos/trip/trip-$(printf %03d "$n").jpg"; n=$((n + 1)); done &&
sync_photos() { if command -v rsync >/dev/null; then rsync -a --delete photos/ photos-mirror/; else cp -au photos/. photos-mirror/; fi; } &&
sync_photos && printf "beach\n" > photos/trip/caption.txt && sync_photos && diff -r photos photos-mirror'

use "work with a sqlite database" '
rm -rf books && mkdir -p books && cd books &&
printf "%s\n" \
 "import sqlite3" \
 "db = sqlite3.connect(\"books.db\")" \
 "db.execute(\"PRAGMA journal_mode=WAL\")" \
 "db.execute(\"CREATE TABLE book (id INTEGER PRIMARY KEY, title TEXT, year INT)\")" \
 "for batch in range(20):" \
 "    with db:" \
 "        db.executemany(\"INSERT INTO book (title, year) VALUES (?, ?)\", [(\"Book %d\" % i, 1950 + i % 70) for i in range(500)])" \
 "db.execute(\"CREATE INDEX by_year ON book (year)\")" \
 "with db:" \
 "    db.execute(\"DELETE FROM book WHERE year < 1960\")" \
 "db.execute(\"VACUUM\")" \
 "copy = sqlite3.connect(\"books-backup.db\")" \
 "db.backup(copy)" \
 "print(copy.execute(\"SELECT count(*) FROM book\").fetchone()[0])" > load.py &&
python3 load.py && test -s books-backup.db'

use "watcher that rebuilds on change" '
rm -rf pages && mkdir -p pages && cd pages && printf "first\n" > page.txt &&
printf "page.html: page.txt\n\tsed \"s/^/<p>/\" page.txt > page.html\n" > Makefile &&
printf "%s\n" "import os, subprocess, time" "end, last = time.time() + 15, 0" "while time.time() < end:" "    now = os.stat(\"page.txt\").st_mtime_ns" "    if now != last:" "        subprocess.run([\"make\"])" "        last = now" "    time.sleep(0.3)" > watch.py &&
{ python3 watch.py > watch.log 2>&1 & } &&
sleep 3 && printf "second\n" > page.txt && sleep 3 && grep -q "<p>second" page.html'

use "editor talking to a language server" '
rm -rf lsp && mkdir -p lsp && cd lsp &&
printf "%s\n" \
 "import json, sys" \
 "read, out = sys.stdin.buffer, sys.stdout.buffer" \
 "while True:" \
 "    line = read.readline()" \
 "    if not line:" \
 "        break" \
 "    size = int(line.split(b\":\")[1])" \
 "    read.readline()" \
 "    msg = json.loads(read.read(size))" \
 "    if msg[\"method\"] == \"exit\":" \
 "        break" \
 "    if \"id\" in msg:" \
 "        body = json.dumps({\"jsonrpc\": \"2.0\", \"id\": msg[\"id\"], \"result\": {\"capabilities\": {\"hoverProvider\": True}}}).encode()" \
 "        out.write(b\"Content-Length: %d\r\n\r\n\" % len(body) + body)" \
 "        out.flush()" > server.py &&
printf "%s\n" \
 "const server = require(\"child_process\").spawn(\"python3\", [\"server.py\"]);" \
 "const send = (msg) => {" \
 "  const body = JSON.stringify({ jsonrpc: \"2.0\", ...msg });" \
 "  server.stdin.write(\"Content-Length: \" + Buffer.byteLength(body) + \"\r\n\r\n\" + body);" \
 "};" \
 "server.stdout.on(\"data\", (d) => console.log(String(d)));" \
 "server.on(\"exit\", (code) => process.exit(code));" \
 "send({ id: 1, method: \"initialize\", params: { rootUri: null } });" \
 "setTimeout(() => send({ id: 2, method: \"textDocument/hover\", params: {} }), 1000);" \
 "setTimeout(() => send({ method: \"exit\" }), 3000);" > editor.js &&
node editor.js > talk.log && grep -q hoverProvider talk.log'

use "node dev server on localhost" '
rm -rf devserver && mkdir -p devserver && cd devserver &&
printf "%s\n" "const http = require(\"http\");" "http.createServer((q, r) => r.end(\"hello \" + q.url)).listen(3210, \"127.0.0.1\");" "setTimeout(() => process.exit(0), 20000);" > server.js &&
{ node server.js > server.log 2>&1 & } &&
curl -fsS --retry 8 --retry-connrefused --retry-delay 1 http://127.0.0.1:3210/a &&
curl -fsS http://127.0.0.1:3210/b'

use "fetch a page from the home server" '
mkdir -p fetched && curl -fsS -o fetched/index.html "http://$far:8000/" &&
curl -fsSI "http://$far:8000/" | head -n 5 && wc -c fetched/index.html'

use "web log report with a pipeline" '
mkdir -p weblog && cd weblog &&
awk "BEGIN { for (i = 0; i < 20000; i++) printf \"10.0.0.%d GET /page%d %d\n\", i % 40, i % 13, (i % 17) ? 200 : 404 }" > access.log &&
cut -d " " -f 1 access.log | sort | uniq -c | sort -rn | head -n 5 > top.txt &&
grep " 404" access.log | awk "{ print \$3 }" | sort | uniq -c > missing.txt &&
gzip -kf access.log && cat top.txt missing.txt'

use "crunch numbers on all cores" '
mkdir -p crunch && cd crunch &&
printf "%s\n" "import csv, multiprocessing" "def primes(n):" "    return n, sum(all(k % d for d in range(2, int(k ** 0.5) + 1)) for k in range(2, n))" "if __name__ == \"__main__\":" "    with multiprocessing.Pool() as pool, open(\"primes.csv\", \"w\", newline=\"\") as f:" "        csv.writer(f).writerows(pool.map(primes, range(5000, 45000, 5000)))" > crunch.py &&
python3 crunch.py && grep -q "^10000,1229" primes.csv'

use "clean old caches" '
mkdir -p ~/.cache/thumbnails/normal ~/.cache/myapp ~/.cache/pip &&
for i in 1 2 3 4 5 6 7 8 9; do echo old > ~/.cache/thumbnails/normal/$i.png; echo old > ~/.cache/myapp/$i.tmp; done &&
touch -d "60 days ago" ~/.cache/thumbnails/normal/*.png ~/.cache/myapp/[1-6].tmp &&
du -sh ~/.cache && find ~/.cache/thumbnails ~/.cache/myapp -type f -mtime +30 -delete &&
rm -rf ~/.cache/pip && npm cache clean --force &&
find ~/work -type d -name __pycache__ -prune -exec rm -rf {} + && test -f ~/.cache/myapp/9.tmp'

use "look over the health of the machine" '
df -h && cat /proc/meminfo | head -n 3 && ps aux | sort -rnk 3 | head -n 5 && ss -tln &&
systemctl --failed --no-pager && systemctl list-timers --no-pager &&
sudo journalctl -p warning -n 20 --no-pager'
