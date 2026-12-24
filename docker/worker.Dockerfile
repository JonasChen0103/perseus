# Worker: the only container that ever touches sample bytes. Run with no network (see docker-compose.yml).
# The base image is pinned by digest, so a rebuild starts from the image that was tested. The apt
# packages below are not pinned: Kali is a rolling release whose mirrors keep no old versions. To
# update, replace the digest with the one `docker buildx imagetools inspect kalilinux/kali-rolling`
# prints, rebuild without cache and run the tests again.
FROM kalilinux/kali-rolling@sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ghidra upx-ucl 7zip python3 python3-yara ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# pytest, for the tests that run in this image. From apt like the packages above, in a layer of its
# own so that adding it did not replace the tested versions of the analysis tools. The launchers it
# puts in /usr/bin are removed: the tests are run with python3 -m pytest, and check_rule tries a YARA
# rule on the files of /usr/bin, which stay the ones it was tested with.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-pytest \
 && rm -rf /var/lib/apt/lists/* /usr/bin/pytest* /usr/bin/py.test* /usr/bin/pygmentize

# Same uid as the app container so the shared ipc/inbox volumes line up.
RUN useradd -u 10001 -m analyst \
 && mkdir -p /cache /inbox /ipc \
 && chown analyst:analyst /cache /inbox /ipc

COPY ghidra_scripts /app/ghidra_scripts
# The worker's side of the package and nothing else: no agent, no web server, no viewer.
COPY perseus/__init__.py /app/perseus/
COPY perseus/worker /app/perseus/worker
# The tests that run in this image: docker compose exec worker python3 -m pytest tests/worker
COPY pyproject.toml /app/
COPY tests/__init__.py tests/conftest.py /app/tests/
COPY tests/worker /app/tests/worker

# PYTEST_ADDOPTS: the root is read-only, so pytest keeps its temporary files in /work. Here the tests
# marked worker run too; those marked e2e are run from the app's image.
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    HOME=/work/home XDG_CONFIG_HOME=/work/home/.config XDG_CACHE_HOME=/work/home/.cache \
    PYTEST_ADDOPTS="--basetemp=/work/pytest -m 'not e2e'"
USER analyst
WORKDIR /app
CMD ["python3", "-m", "perseus.worker"]
