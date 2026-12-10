# syntax=docker/dockerfile:1.7

FROM python:3.13-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

FROM python:3.13-slim
LABEL org.opencontainers.image.title="imap-migration-hub" \
      org.opencontainers.image.description="Bulk IMAP mailbox migrations (imapsync) and attachment archiving from the browser" \
      org.opencontainers.image.source="https://github.com/U4mAzot/imap-migration-hub" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IMH_DATA_DIR=/data \
    IMH_ARCHIVE_DIR=/archive \
    IMH_IMAPSYNC_PATH=/usr/local/bin/imapsync

# OS security updates + the Perl modules imapsync loads.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        ca-certificates perl \
        libauthen-ntlm-perl libdigest-hmac-perl libencode-imaputf7-perl libfile-copy-recursive-perl \
        libfile-tail-perl libio-compress-perl libio-socket-inet6-perl libio-socket-ssl-perl libio-tee-perl \
        libmail-imapclient-perl libproc-processtable-perl libreadonly-perl libregexp-common-perl \
        libsys-meminfo-perl libterm-readkey-perl libunicode-string-perl \
    && rm -rf /var/lib/apt/lists/*

# imapsync 2.314, pinned to a commit and verified by checksum (supply-chain safety).
ADD --checksum=sha256:89faed96f7c389723ddd7e78a00421b90d5b85bf79407fcf1b11209f3d4d7416 \
    https://raw.githubusercontent.com/imapsync/imapsync/93654c6025ff7814f983ab74dd300f9bed9282d9/imapsync \
    /usr/local/bin/imapsync
RUN chmod 0755 /usr/local/bin/imapsync && imapsync --version

COPY --from=build /dist/*.whl /tmp/
# The runtime never installs packages, so pip/setuptools (and their vendored libraries) are removed.
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl \
    && { pip uninstall -y pip setuptools wheel || true; } \
    && rm -rf /usr/local/lib/python3*/ensurepip /usr/local/bin/pip* \
    && find /usr/local/lib -type d -name "setuptools*" -prune -exec rm -rf {} + \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin hub \
    && mkdir -p /data /archive \
    && chown hub:hub /data /archive \
    && chmod 0700 /data

USER hub
WORKDIR /home/hub
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]
ENTRYPOINT ["imap-migration-hub"]
CMD ["serve"]
