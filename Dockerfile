# Lanely in a container. One file, two images:
#
#   docker build -t lanely-hub .                         the hub: board, sign-in, /mcp, runner gateway (port 7420)
#   docker build -t lanely-runner --target runner .      a machine that runs agents for a hub
#
# Ready-made setups with docker compose are in examples/docker/. See docs/HOSTING.md.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY integrations ./integrations
RUN cargo build --release -p lanely

# --- A runner: takes tasks from a hub and runs the agents here, in the container.
# It holds git, Node and the agent CLIs named in AGENTS. Three folders matter:
#   /projects    your projects, one folder each (mount them)
#   /config      the pairing with the hub and the keys this machine trusts
#   /home/node   the agents' own sign-ins
FROM node:22-bookworm-slim AS runner
ARG AGENTS="@anthropic-ai/claude-code"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git openssh-client curl ripgrep \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g $AGENTS && npm cache clean --force \
    && mkdir -p /projects /config && chown node:node /projects /config
COPY --from=build /src/target/release/lanely /usr/local/bin/lanely
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh
ENV LANELY_RUNNER_DIR=/config \
    LANELY_PROJECTS=/projects
USER node
WORKDIR /projects
VOLUME ["/config", "/home/node"]
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["runner"]

# --- The hub (the default image). It never runs agents; people's machines connect out to it.
# Everything it keeps (the SQLite database, downloads for other systems) is in /data: mount a
# persistent volume there.
FROM debian:bookworm-slim AS hub
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data lanely \
    && mkdir -p /data /app/downloads && chown lanely /data
COPY --from=build /src/target/release/lanely /usr/local/bin/lanely
COPY site /app/site
# Builds for people's machines (from scripts/build-all.ps1 or a release), offered under Machines > Add
# a machine. Optional: without dist/, the hub offers only its own Linux build.
COPY docker-entrypoint.sh dis[t]/lanely-* /app/downloads/
RUN mv /app/downloads/docker-entrypoint.sh /usr/local/bin/ && chmod +x /usr/local/bin/docker-entrypoint.sh

ENV LANELY_LISTEN=0.0.0.0:7420 \
    LANELY_DATA_DIR=/data \
    LANELY_ACCOUNTS=multi \
    LANELY_SIGNUP=invite \
    LANELY_TRUST_LOCAL=false \
    LANELY_HOME=/app/site/index.html
USER lanely
VOLUME /data
EXPOSE 7420
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["hub"]
