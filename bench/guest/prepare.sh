#!/bin/sh
# Installs what the other scripts use, and gets what they install or update later. This is the only
# one that runs with the internet in reach.
set -eu
system=$1
cloud-init status --wait >/dev/null 2>&1 || true

case $system in
arch)
    sudo pacman-key --init && sudo pacman-key --populate
    # An older state first, so that there is something to update later.
    sudo pacman -Sy --noconfirm --needed archlinux-keyring
    sudo pacman -S --noconfirm --needed base-devel git python python-pip python-setuptools nodejs npm ruby go rust cronie at rsync restic podman zsh fish wireguard-tools linux-headers
    sudo pacman -Suw --noconfirm
    sudo pacman -Sw --noconfirm nginx tree
    ;;
debian | ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends build-essential git python3 python3-pip python3-venv python3-setuptools nodejs npm ruby-dev golang-go cargo cron at curl rsync restic podman zsh fish wireguard-tools libcap2-bin dbus-user-session systemd-cron- "linux-headers-$(uname -r)"
    sudo apt-get install -y -d nginx tree
    sudo apt-get dist-upgrade -y -d
    ;;
fedora)
    sudo dnf install -y gcc make git python3 python3-pip python3-setuptools nodejs npm ruby-devel rubygems golang rust cargo cronie at curl rsync restic podman zsh fish wireguard-tools libcap rpm-build kernel-devel-"$(uname -r)" || sudo dnf install -y gcc make git python3 python3-pip python3-setuptools nodejs npm ruby-devel rubygems golang rust cargo cronie at curl rsync restic podman zsh fish wireguard-tools libcap rpm-build
    sudo dnf install -y --downloadonly nginx tree
    sudo dnf upgrade -y --downloadonly
    ;;
opensuse)
    sudo zypper --non-interactive --gpg-auto-import-keys refresh
    sudo zypper --non-interactive install --no-recommends gcc make git python3 python3-pip python3-setuptools nodejs-default npm-default ruby-devel go rust cargo cronie at curl rsync restic podman zsh fish wireguard-tools libcap-progs rpm-build sudo tar gzip
    sudo zypper --non-interactive install --no-recommends --download-only nginx tree
    sudo zypper --non-interactive dup --no-recommends --download-only
    ;;
alpine)
    command -v sudo >/dev/null || doas apk add sudo
    sudo apk add build-base git python3 py3-pip py3-setuptools nodejs npm ruby-dev go rust cargo curl rsync restic podman zsh fish wireguard-tools libcap at bash linux-pam-dev
    mkdir -p ~/packages && sudo apk fetch -R -o ~/packages nginx tree
    ;;
esac

if [ -d /run/systemd/system ]; then
    sudo systemctl enable cron crond cronie atd 2>/dev/null || true
    # The user's own services run as long as they would on a desktop.
    sudo loginctl enable-linger "$(id -un)"
fi
sudo rm -rf guest
