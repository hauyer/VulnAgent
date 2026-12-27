# Stage 1: Build frontend assets into /app/dist
FROM node:22-alpine AS frontend-builder
WORKDIR /app
COPY package.json package-lock.json vite.config.ts tsconfig.json index.html ./
COPY public ./public
COPY frontend ./frontend
RUN npm ci && npm run build

# Stage 2: Python 3.11 runtime serving API + built UI
FROM python:3.11-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VULNAGENT_HOST=0.0.0.0 \
    VULNAGENT_PORT=8010

WORKDIR /app
COPY pyproject.toml README.md .env.example ./
COPY src ./src
COPY configs ./configs
COPY scripts ./scripts
COPY --from=frontend-builder /app/dist ./dist

RUN python -m pip install --no-cache-dir -e ".[test]"

EXPOSE 8010
CMD ["python", "-m", "vulnagent.main"]
