# Builds the benign test fixtures (tests/fixture) and copies them into the inbox volume.
# docker build -f docker/fixture.Dockerfile -t perseus-fixture . && docker run --rm -v perseus_inbox:/out perseus-fixture
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gcc libc6-dev musl-tools binutils python3 upx-ucl \
      gcc-arm-linux-gnueabi libc6-dev-armel-cross gcc-mips-linux-gnu libc6-dev-mips-cross \
 && rm -rf /var/lib/apt/lists/*
COPY tests/fixture /src
CMD ["sh", "/src/build.sh"]
