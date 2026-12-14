FROM node:24-alpine AS web-build
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM nginx:alpine AS web
COPY --from=web-build /web/dist/ /usr/share/nginx/html/

FROM python:3.13-alpine3.23 AS api
RUN apk add --no-cache nodejs npm openssh-client socat
RUN python -c "import sqlite3; assert sqlite3.sqlite_version_info >= (3, 51, 3), sqlite3.sqlite_version"
WORKDIR /app
COPY backend/ ./backend/
RUN python -m pip install --no-cache-dir './backend[cli,lab,api]' \
    && npm install -g @openai/codex \
    && native="$(find /usr/local/lib/node_modules/@openai/codex/node_modules \
       -type f -path '*/bin/codex' -print -quit)" \
    && test -n "$native" \
    && ln -s "$native" /usr/local/bin/codex-native
ENV PLUMB_WORKSPACE=/workspace \
    PLUMB_CODEX_TRANSPORT=app-server \
    PLUMB_CODEX_EXECUTABLE=/usr/local/bin/codex-native
# Docker Desktop's published-port gateway is not a loopback peer. Relay only inside
# the container; Compose publishes the relay on the host's loopback interface.
CMD ["sh", "-c", "socat TCP-LISTEN:8000,bind=0.0.0.0,reuseaddr,fork TCP:127.0.0.1:8001 & exec python -m uvicorn plumb.api.app:app --host 127.0.0.1 --port 8001"]
