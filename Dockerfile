# Python on Debian 13 "trixie" links against OpenSSL 3.5, so the full TLS
# handshake also works with ML-DSA-only servers (not just the raw probes).
FROM python:3.13-slim-trixie

WORKDIR /app
COPY pyproject.toml README.md ./
COPY qscan ./qscan
RUN pip install --no-cache-dir ".[web]"

WORKDIR /scan
EXPOSE 8900
ENTRYPOINT ["qscan"]
CMD ["--help"]
# Dashboard: docker run --rm -p 127.0.0.1:8900:8900 qscan serve --host 0.0.0.0
