# One image for every crypt-charm service (docker-compose picks the module to
# run) and for the test runner. PBC comes from Debian, Charm is built once.
#
#   docker build -f docker/Dockerfile -t crypt-charm .              # services
#   docker build -f docker/Dockerfile --target test -t crypt-charm-test .
#
ARG PYTHON_IMAGE=python:3.11-slim-bookworm

FROM ${PYTHON_IMAGE} AS charm-build
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        build-essential git flex bison libgmp-dev libpbc-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
# Pin a Charm commit/tag for reproducible builds (default branch otherwise).
ARG CHARM_REF=
RUN git clone https://github.com/JHUISI/charm.git /src/charm \
 && cd /src/charm \
 && if [ -n "$CHARM_REF" ]; then git checkout "$CHARM_REF"; fi \
 && ./configure.sh --python="$(command -v python3)" \
 && make install \
 && python3 -c "from charm.toolbox.pairinggroup import PairingGroup; PairingGroup('SS512')"

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgmp10 libpbc1 libssl3 \
 && rm -rf /var/lib/apt/lists/*
# Same PYTHON_IMAGE in both stages, so /usr/local/lib only differs by Charm.
COPY --from=charm-build /usr/local/lib /usr/local/lib
RUN pip install --no-cache-dir pyparsing
COPY pyproject.toml /opt/cryptcharm/pyproject.toml
COPY src /opt/cryptcharm/src
RUN pip install --no-cache-dir "/opt/cryptcharm[services]" \
 && python3 -c "import cryptcharm.services.devstack"

# Test runner: sources mounted at /work.
FROM base AS test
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
