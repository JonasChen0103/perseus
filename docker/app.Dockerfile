# App: agent loop + web UI. Has network (to reach the model), never sees sample bytes in the clear.

# The viewer's fonts are fetched once at build time and served by the app itself, so the page makes
# no outside requests while it is open. All are under the SIL Open Font License.
FROM node:22-alpine AS fonts
WORKDIR /f
COPY docker/fonts.sh .
RUN npm install --no-audit --no-fund --loglevel=error \
      @fontsource/playfair-display@5.3.1 @fontsource/cormorant-garamond@5.3.1 @fontsource/lora@5.3.1 \
      @fontsource/jetbrains-mono@5.3.1 @fontsource/lxgw-wenkai-tc@5.3.2 \
 && sh fonts.sh

FROM python:3.13-slim

RUN pip install --no-cache-dir "openai>=1.60"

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
