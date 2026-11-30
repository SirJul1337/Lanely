#!/bin/sh
# Starts Lanely in a container: `hub` (the default) or `runner`. Anything else is passed to `lanely`.
set -e

case "$1" in
  hub)
    if [ "$#" -eq 1 ] && [ -z "$LANELY_PUBLIC_URL" ]; then
      echo "Set LANELY_PUBLIC_URL to the https address people open, e.g. https://lanely.example.com" >&2
      exit 1
    fi
    # The image's builds for other systems go into the data volume, where the hub looks for downloads;
    # newer ones in the image replace older ones on the volume.
    mkdir -p "$LANELY_DATA_DIR/downloads"
    for f in /app/downloads/lanely-*; do
      [ -f "$f" ] && cp -f "$f" "$LANELY_DATA_DIR/downloads/" || true
    done
    ;;
  runner)
    # The first start pairs this container with a hub; after that the token in the config volume is enough.
    if [ "$#" -eq 1 ] && [ ! -f "$LANELY_RUNNER_DIR/runner.token" ]; then
      if [ -z "$LANELY_HUB" ] || [ -z "$LANELY_CODE" ]; then
        echo "Not paired yet. Set LANELY_HUB to the hub's address and LANELY_CODE to the code from Machines > Add a machine on the board." >&2
        exit 1
      fi
      exec lanely join "$LANELY_HUB" "$LANELY_CODE" --projects "$LANELY_PROJECTS" ${LANELY_NAME:+--name "$LANELY_NAME"}
    fi
    ;;
esac
exec lanely "$@"
