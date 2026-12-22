#!/bin/sh
# Entry point of the navia-tor-onion container: one onion service (hs_http, port 80) that answers
# every request with "hello-from-onion", run by C tor. Image: navia-tor-onion-test:local (tor,
# socat).
set -e
mkdir -p /var/lib/tor/hs_http /var/lib/tor/data
chmod 700 /var/lib/tor/hs_http /var/lib/tor/data
cat > /tmp/torrc <<TORRC
DataDirectory /var/lib/tor/data
SocksPort 0
Log notice stdout
HiddenServiceDir /var/lib/tor/hs_http
HiddenServicePort 80 127.0.0.1:8081
TORRC
socat TCP-LISTEN:8081,bind=127.0.0.1,fork,reuseaddr EXEC:/onion/http.sh &
sleep 1
exec tor -f /tmp/torrc
