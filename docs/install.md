# Install, update and remove

The [README](../README.md#install) has the short way: get the programs, then run `rasd setup`. In a script, `rasd setup --plain` asks the same
as text, and reads one answer per line.

## On a server

Run `loginctl enable-linger` too, so that the recorder keeps running after you log out.

## Update

Repeat step 1 of the [install](../README.md#install). If you downloaded it, run `./rasd setup` again: it copies the new
programs and restarts the recorder. If you built it, run `systemctl --user restart rasd-recorder`. The part in
the kernel and a guard that is hard to stop belong to root, so `rasd setup` asks about them again.

## By hand

These are the steps of `rasd setup`, from a clone of this repository:

```sh
# The recorder
mkdir -p ~/.config/systemd/user
cp contrib/rasd-recorder.service ~/.config/systemd/user/
systemctl --user enable --now rasd-recorder

# Network use and program starts. Needs Linux 5.19 or later with BTF, which the usual distributions have.
# Owned by root, so that nothing running as you can replace a program that root runs.
sudo install -m 755 ~/.cargo/bin/rasd-setup /usr/local/bin/
sudo cp contrib/rasd-setup@.service /etc/systemd/system/
sudo systemctl enable --now rasd-setup@$USER

# Or, in place of the recorder above, one that only root can stop or replace. Again after each update.
sudo install -m 755 ~/.cargo/bin/rasd-recorder ~/.cargo/bin/rasd /usr/local/bin/
sudo cp contrib/rasd-guard@.service /etc/systemd/system/
systemctl --user disable --now rasd-recorder
sudo systemctl enable --now rasd-guard@$USER

# Two fake keys that the guard watches.
rasd bait on

# Names of connections. Needs systemd-resolved, and polkit 0.106 or later.
sed "s/USER/$USER/" contrib/49-rasd.rules | sudo tee /etc/polkit-1/rules.d/49-rasd.rules >/dev/null
```

The last rule lets every program that runs as you hear the names that are looked up. Programs that look names up by
themselves, as browsers can, still show only addresses. Disk use per app is only known for your own processes.

## Try it with a made-up history

From a clone:

```sh
cargo run --release --example demo -- /tmp/rasd-demo
RASD_DIR=/tmp/rasd-demo rasd
```

## Remove it

`rasd setup` turns each part off again. Or by hand, all of it:

```sh
systemctl --user disable --now rasd-recorder
rm ~/.config/systemd/user/rasd-recorder.service
rasd bait off
sudo systemctl disable --now rasd-guard@$USER rasd-setup@$USER rasd-vet    # what you turned on
sudo rm -f /etc/systemd/system/rasd-guard@.service /usr/local/bin/rasd-recorder /usr/local/bin/rasd
sudo rm -f /etc/systemd/system/rasd-vet.service /usr/local/bin/rasd-vet /etc/systemd/system/rasd-setup@.service /usr/local/bin/rasd-setup /etc/polkit-1/rules.d/49-rasd.rules
cargo uninstall rasd                             # or: rm ~/.local/bin/rasd{,-recorder,-setup,-vet}
```

Your history stays in `~/.local/state/rasd` until you delete it.
