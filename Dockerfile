# Python on Debian 13 "trixie" links against OpenSSL 3.5, so the full TLS
# handshake also works with ML-DSA-only servers (not just the raw probes).
FROM python:3.13-slim-trixie

WORKDIR /app
COPY pyproject.toml README.md ./
COPY qscan ./qscan
RUN pip install --no-cache-dir .

WORKDIR /scan
ENTRYPOINT ["qscan"]
CMD ["--help"]
