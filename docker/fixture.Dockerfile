# Builds the benign test fixtures (tests/fixture) and copies them into the inbox volume.
# docker build -f docker/fixture.Dockerfile -t perseus-fixture . && docker run --rm -v perseus_inbox:/out perseus-fixture
# The base image is pinned by digest, like those of the other two images. The compilers installed
# below are not pinned: they are the versions Debian trixie holds on the day this layer is built.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gcc libc6-dev musl-tools binutils python3 upx-ucl \
      gcc-arm-linux-gnueabi libc6-dev-armel-cross gcc-mips-linux-gnu libc6-dev-mips-cross \
 && rm -rf /var/lib/apt/lists/*
COPY tests/fixture /src
CMD ["sh", "/src/build.sh"]
