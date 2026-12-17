# Optional container build for PhoneKey Server (Docker is NOT required for local development).
# Stage 1: Build TypeScript & generate Prisma Client
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
COPY prisma ./prisma
RUN npm ci

COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npx prisma generate && npm run build

# Stage 2: Minimal non-root production runtime (SQLite volume-backed by default)
FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV DATABASE_URL="file:/app/data/phonekey.db"

RUN addgroup -S phonekey && adduser -S phonekey -G phonekey \
    && mkdir -p /app/data && chown -R phonekey:phonekey /app/data

COPY package.json package-lock.json* ./
COPY prisma ./prisma
RUN npm ci --omit=dev && npx prisma generate && npm cache clean --force

COPY --from=builder /app/dist ./dist

USER phonekey
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8443/health || exit 1

CMD ["sh", "-c", "npx prisma migrate deploy && node dist/server.js"]
