# Image for the ignored network test in tests/network.rs: C tor and socat, nothing else.
# The test mounts run.sh and http.sh and starts the container itself.
#
#   docker build -t navia-tor-onion-test:local tests/support/onion
FROM alpine:3.20
RUN apk add --no-cache tor socat
