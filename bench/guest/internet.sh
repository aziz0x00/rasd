# An internet of our own: another network with one server, at an address that is kept for examples.
far=203.0.113.1
if ! ip addr | grep -q 203.0.113.2; then
    mkdir -p ~/www
    printf '#!/bin/sh\necho installed\n' >~/www/install.sh
    # What a changed installer looks like. It would only say hello.
    printf '#!/bin/bash\necho %s | base64 -d | bash\n' "$(echo 'echo hello' | base64)" >~/www/changed.sh
    sudo ip netns add far
    sudo ip link add near type veth peer name eth0 netns far
    sudo ip addr add 203.0.113.2/24 dev near
    sudo ip link set near up
    sudo ip -n far addr add $far/24 dev eth0
    sudo ip -n far link set eth0 up
    sudo ip -n far link set lo up
    for port in 8000 4444; do
        sudo setsid ip netns exec far python3 -m http.server $port -d "$HOME/www" >/dev/null 2>&1 </dev/null &
    done
    sleep 3
fi
