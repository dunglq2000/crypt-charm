# One image for every crypt-charm service (docker-compose picks the module to
# run) and for the test runner. PBC and Charm are built from source once
# (Debian bookworm has no libpbc package).
#
#   docker build -f docker/Dockerfile -t crypt-charm .              # services
#   docker build -f docker/Dockerfile --target test -t crypt-charm-test .
#
ARG PYTHON_IMAGE=python:3.11-slim-bookworm

FROM ${PYTHON_IMAGE} AS charm-build
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        build-essential git wget ca-certificates flex bison libgmp-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
ARG PBC_VERSION=0.5.14
ARG PBC_SHA256=772527404117587560080241cedaf441e5cac3269009cdde4c588a1dce4c23d2
RUN wget -q https://crypto.stanford.edu/pbc/files/pbc-${PBC_VERSION}.tar.gz \
 && echo "${PBC_SHA256}  pbc-${PBC_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf pbc-${PBC_VERSION}.tar.gz \
 && cd pbc-${PBC_VERSION} \
 && ./configure --prefix=/usr/local \
 && make -j"$(nproc)" && make install && ldconfig \
 && cd .. && rm -rf pbc-${PBC_VERSION} pbc-${PBC_VERSION}.tar.gz
# Pin a Charm commit/tag for reproducible builds (default branch otherwise).
ARG CHARM_REF=
RUN pip install --no-cache-dir pyparsing
RUN git clone https://github.com/JHUISI/charm.git /src/charm \
 && cd /src/charm \
 && if [ -n "$CHARM_REF" ]; then git checkout "$CHARM_REF"; fi \
 && ./configure.sh --python="$(command -v python3)" \
 && make install \
 && python3 -c "from charm.toolbox.pairinggroup import PairingGroup; PairingGroup('SS512')"

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgmp10 libssl3 \
 && rm -rf /var/lib/apt/lists/*
# Same PYTHON_IMAGE in both stages, so /usr/local/lib only differs by PBC + Charm.
COPY --from=charm-build /usr/local/lib /usr/local/lib
RUN ldconfig
RUN pip install --no-cache-dir pyparsing
COPY pyproject.toml /opt/cryptcharm/pyproject.toml
COPY src /opt/cryptcharm/src
RUN pip install --no-cache-dir "/opt/cryptcharm[services]" \
 && python3 -c "import cryptcharm.services.devstack"

# Test runner: sources mounted at /work. tcpdump is for the compose capture
# test (docker-compose.test.yml), which runs it in a separate sniffer container.
FROM base AS test
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "pytest>=7"
WORKDIR /work
CMD ["python", "-m", "pytest", "-q"]

# Services: unprivileged user, state in /data, CA trust anchor in /pki.
FROM base AS app
COPY data/bank /app/data/bank
RUN useradd --system --uid 10001 --home-dir /data cryptcharm \
 && mkdir -p /data /pki \
 && chown cryptcharm /data /pki
USER cryptcharm
WORKDIR /data
