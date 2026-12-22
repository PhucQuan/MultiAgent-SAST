# Sandbox image for the Aegis PoC witness (AEGIS_POC=docker).
#
# The scanner mounts the project read-only at /src and runs the harness with --network none, a read-only root,
# 512 MB of memory, 128 pids, no capabilities and user 65534. This image only needs the project's own dependencies
# so that its imports resolve to real code; anything missing becomes a recording mock inside the harness.
#
# Build once per project (network is allowed only here, at build time):
#   docker build -f docker/poc.Dockerfile --build-arg REQUIREMENTS=path/in/context/requirements.txt -t aegis-poc:myproj <project dir>
# Then scan with:
#   AEGIS_POC=docker AEGIS_POC_IMAGE=aegis-poc:myproj python -m aegis serve
FROM python:3.12-slim

ARG REQUIREMENTS=requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

COPY ${REQUIREMENTS} /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt || echo "some requirements failed; the harness mocks what is missing" \
 && rm -f /tmp/requirements.txt

USER 65534:65534
WORKDIR /tmp
