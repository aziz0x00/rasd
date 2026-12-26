# The interface

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="pictures/home-dark.svg">
  <img src="pictures/home-light.svg" width="100%" alt="The Home page of Rasd, with six numbered parts">
</picture>

1. **CPU**: the last five minutes, and each core.
2. **Memory**: what is used, shared and cached.
3. **Machine**: disks, network, temperature, graphics card, power and fans.
4. **Apps**: what is behind it all.
5. **The selected app**: its last seven days, hour by hour, with its processes and connections.
6. **Keys**: what you can press here. `?` shows them all, and the mouse works too.

`enter` goes in, `esc` goes out, and `:` jumps to an app, a PID, a port or a time, like `last fri 21`. `/` filters any list:
`/:80` by port, `/@root` by user.

## One process

Open a process for its tree, threads, connections, open files and environment. `x` sends it a signal, and `n` changes its priority.
Its memory is split into what is its own, shared and swapped, with how much its app grew or shrank in the
last hour. The split is read only while the page is open, and needs root for other users' processes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="pictures/process-dark.svg">
  <img src="pictures/process-light.svg" width="100%" alt="The page of one process: its numbers, its command, its parents and its threads">
</picture>

## Open ports and traffic

Connections lists open ports with the app behind each, tunnels, Bluetooth, USB, and who your apps talked to today.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="pictures/connections-dark.svg">
  <img src="pictures/connections-light.svg" width="100%" alt="The Connections page: open ports, traffic per app, tunnels, network, Bluetooth and USB">
</picture>

## History

History shows a day, a week, a month, a year or everything, and which apps used the most.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="pictures/year-dark.svg">
  <img src="pictures/year-light.svg" width="100%" alt="A year of history: every day as a cell, and the apps that used the most, month by month">
</picture>

## Pages and keys

| Page | |
|---|---|
| Home | the whole computer right now, with its temperature, graphics card, battery power and fans as far as it tells them, the apps behind it, and the selected app: its processes, its connections and each hour of its last seven days, where a cell opens the app at that hour |
| Processes | every process with its details, as a list or a tree |
| Connections | open ports with their app and who can reach them, who the apps talked to today, tunnels, the network, Bluetooth and USB |
| History | a day, a week, a month, a year or everything, and which apps used the most |
| Alerts | what the guard found, where enter opens the process, file or address behind it, and checks that stopped working |

`1` to `5` open the pages, and the number of the open page goes back to the last one. `S` opens the
[setup](install.md). `tab` goes from section to section, `h` `j` `k` `l` move in it, `enter`
goes in and `esc` goes out. An app opens with its processes and connections, and a process with its
parents and children, connections, threads, open files and environment, whose values stay hidden until
`enter` shows one. On a process, `tab` goes between the tree and the
lists beside it, and `h` `l` switch between those lists. An address opens with the apps that talked to it in the last 90 days. `[`
`]` step through time, and `-` `+` choose a longer or shorter period. `:` goes to anything: an app, a PID, a port, or a time like `last fri 21`. `x` sends a
process any signal, chosen from a list or by its number, and `n` changes its priority. `space` tags
processes, so that both go to all of them. `p` pauses the list. `Ctrl-O` goes
back through the screens you were on and `Ctrl-I` forth again, or alt with the arrows where the terminal
can't tell `Ctrl-I` from tab. `?` shows all keys. The mouse works too, and dragging over text copies it. A drag stays in the column where it started, and
wrapped or shortened text is copied whole. Where the terminal doesn't take what is copied, Shift and
drag selects in its own way.

## From an alert to its cause

`enter` on an alert opens the process that caused it, or its saved page once it has ended. This works for programs,
connections, hidden processes, open ports and tunnels. When a file changed, such as a startup file, a login
key or a package, Rasd doesn't know which process did it. The cause then says "not known", and `enter` opens the
file or its folder.

## Filters

`/` filters the list you are in, on every page. Its title line shows what you typed and how many rows match.
Several words must all match.

| Type | To see |
|---|---|
| `/fire` | rows with "fire" in them |
| `/:80` | ports that start with 80, among open ports and connections, or the processes that hold one |
| `/@root` | the processes of one user |

On Alerts, `X` clears only the alerts that the filter shows.

## Colors

On Home, a row turns yellow or red when something is about to go wrong: memory, swap or storage
running out, or a disk that doesn't answer. A busy processor is no reason to worry, so it never does.
Graphs and bars get brighter the higher they reach. Yellow and red are only for the numbers of memory, swap,
storage and temperature close to their limit.
Percentages are of the whole computer. "n/a" means that it can't be known, such as network use that wasn't counted.

## Settings

Rasd uses the colors and the background of your terminal, unless you choose another theme.
The name in the corner comes alive for a second when Rasd opens, and every few minutes after that and when you click it, if the terminal shows true color.

Settings are optional. `,` changes them, and keeps them in `~/.config/rasd/config.toml`:

```toml
theme = "nord"     # terminal, rasd, paper, gruvbox, catppuccin, nord or tokyo-night
motion = true      # short fades, moving text and the effects on the name
```

## From the command line

Every answer also comes as plain text, for scripts and for SSH.

| Command | Answers |
|---|---|
| `rasd now` | What is each app using? |
| `rasd at 2026-11-27 21` | What did each app use in that hour? Add minutes, as in `21:30`, for the last month. |
| `rasd net` | Who does each app talk to? Add a date and hour for the last 90 days. |
| `rasd audit` | Which weak spots and odd things are here already? |
| `rasd exposed` | What can be reached from outside? |
| `rasd alerts` | What did the guard find, and what can it check? |
| `rasd sources` | Where does other people's code get in, and what does Rasd see of it? |
| `rasd apps` | Which app was each process given to, and why? |
| `rasd status` | What is recorded, and how much space does it take? |
