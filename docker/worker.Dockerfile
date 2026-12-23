# Worker: the only container that ever touches sample bytes. Run with no network (see docker-compose.yml).
# The base image is pinned by digest, so a rebuild starts from the image that was tested. The apt
# packages below are not pinned: Kali is a rolling release whose mirrors keep no old versions. To
# update, replace the digest with the one `docker buildx imagetools inspect kalilinux/kali-rolling`
# prints, rebuild without cache and run the self-tests again.
FROM kalilinux/kali-rolling@sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ghidra upx-ucl 7zip python3 python3-yara ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Same uid as the app container so the shared ipc/inbox volumes line up.
RUN useradd -u 10001 -m analyst \
 && mkdir -p /cache /inbox /ipc \
 && chown analyst:analyst /cache /inbox /ipc

COPY ghidra_scripts /app/ghidra_scripts
COPY perseus /app/perseus

ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    HOME=/work/home XDG_CONFIG_HOME=/work/home/.config XDG_CACHE_HOME=/work/home/.cache
USER analyst
WORKDIR /app
CMD ["python3", "-m", "perseus.worker"]
