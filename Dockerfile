FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci || npm install
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
COPY public ./public
VOLUME /data
ENV DATA_FILE=/data/store.json
# Where GENERATE_SECRETS=true persists generated secrets. Put it under /data
# so it survives container recreation.
ENV CONFIG_FILE=/data/config.json
EXPOSE 8200
CMD ["node", "dist/server.js"]