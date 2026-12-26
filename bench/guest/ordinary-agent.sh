# More of an ordinary day: work by an AI agent, the owner's own builds, and a newly installed
# service. All of this must stay silent; any alert here is a false one.

use "Claude Code: scratchpad and shell commands" '
rm -rf ~/work/agent-demo && mkdir -p ~/work/agent-demo && cd ~/work/agent-demo &&
git init -q && printf "first\n" > notes.txt && git add notes.txt && git commit -qm "First" &&
rm -rf /tmp/claude-1000/s/4242/scratchpad &&
mkdir -p /tmp/claude-1000/s/4242/scratchpad &&
cd /tmp/claude-1000/s/4242/scratchpad &&
printf "%s\n" "#!/bin/sh" "set -e" "git -C \"\$HOME/work/agent-demo\" status --short >/dev/null" "grep -r first \"\$HOME/work/agent-demo\" >/dev/null" > step.sh &&
sh step.sh &&
printf "%s\n" "#include <stdio.h>" "int main(void) { puts(\"ok\"); return 0; }" > helper.c &&
cc helper.c -o helper && ./helper &&
printf "%s\n" "import json" "print(json.loads(\"{\\\"a\\\": 1}\")[\"a\"])" > calc.py &&
python3 calc.py &&
bash -lc "cd \$HOME/work/agent-demo && printf \"note\\n\" > agent-note.txt && git add agent-note.txt && git commit -qm \"Add agent note\" && git status --short"'

use "Claude Code: settings, notes and session files" '
mkdir -p ~/.claude/projects/-home-sam-work-agent-demo ~/.claude/todos ~/.claude/skills/house-style &&
printf "%s\n" "{" "  \"permissions\": {\"allow\": [\"Bash(git status:*)\", \"Read\"]}," "  \"env\": {\"EDITOR\": \"nano\"}" "}" > ~/.claude/settings.json &&
printf "Prefer small commits.\n" > ~/.claude/CLAUDE.md &&
printf "%s\n" "{\"type\":\"summary\",\"summary\":\"tests pass\"}" > ~/.claude/projects/-home-sam-work-agent-demo/session.jsonl &&
printf "%s\n" "{\"content\":\"run tests\",\"status\":\"completed\"}" > ~/.claude/todos/todo.json &&
printf "Use the project style.\n" > ~/.claude/skills/house-style/SKILL.md &&
printf "%s\n" "{\"numStartups\": 6, \"projects\": {\"/home/sam/work/agent-demo\": {\"hasTrustDialogAccepted\": true}}}" > ~/.claude.json &&
python3 -m json.tool ~/.claude/settings.json >/dev/null &&
python3 -m json.tool ~/.claude.json >/dev/null'

use "Rust build in a temporary folder" '
d=/tmp/claude-1000/s/4242/rust-build && rm -rf "$d" && mkdir -p "$d" && cd "$d" &&
cargo init -q --name scratch --vcs none &&
printf "%s\n" "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }" > build.rs &&
printf "%s\n" "fn main() { println!(\"scratch ready\"); }" > src/main.rs &&
cargo build -q --release && ./target/release/scratch'

use "a compiled tool of my own in ~/.local/bin" '
mkdir -p ~/.local/bin scratch-tool && cd scratch-tool &&
printf "%s\n" "#include <stdio.h>" "int main(int argc, char **argv) { printf(\"%s\\n\", argc > 1 ? argv[1] : \"ready\"); return 0; }" > tool.c &&
cc tool.c -o tool && install -m755 tool ~/.local/bin/note-helper &&
~/.local/bin/note-helper hello'

use "start a newly installed service" '
if [ -d /run/systemd/system ]; then
  sudo systemctl enable --now nginx &&
  curl -fsS --retry 8 --retry-connrefused --retry-delay 1 http://127.0.0.1/ >/dev/null &&
  sudo systemctl disable --now nginx
else
  sudo rc-service nginx start &&
  curl -fsS --retry 8 --retry-connrefused --retry-delay 1 http://127.0.0.1/ >/dev/null &&
  sudo rc-service nginx stop
fi'
