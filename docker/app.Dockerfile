# App: agent loop + web UI. Has network (to reach the model), never sees sample bytes in the clear.

# The viewer's typefaces (Chakra Petch and JetBrains Mono, SIL Open Font License) are fetched once at
# build time and served by the app itself, so the page makes no outside requests while it is open.
# Chinese text uses the system's own font.
# Both base images are pinned by digest, so a rebuild starts from the images that were tested.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS fonts
WORKDIR /f
COPY docker/fonts.sh .
# --ignore-scripts: the packages hold font files only, and nothing of theirs needs to run here.
RUN npm install --no-audit --no-fund --ignore-scripts --loglevel=error \
      @fontsource/chakra-petch@5.3.1 @fontsource/jetbrains-mono@5.3.1 \
 && sh fonts.sh

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

# The OpenAI SDK and everything it depends on, each at an exact version (docker/requirements.txt).
COPY docker/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps -r /tmp/requirements.txt

RUN useradd -u 10001 -m app \
 && mkdir -p /inbox /ipc /runs \
 && chown app:app /inbox /ipc /runs

COPY --from=fonts /out /app/fonts
COPY perseus /app/perseus
COPY skills /app/skills

ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER app
WORKDIR /app
EXPOSE 8765
CMD ["python3", "-m", "perseus.web"]
