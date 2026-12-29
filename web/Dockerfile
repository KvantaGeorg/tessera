# Dashboard image. Three stages, so the final one holds only the built server.
ARG NODE_IMAGE=node:22-alpine

# 1. Install packages exactly as the lock file says.
FROM ${NODE_IMAGE} AS packages
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci

# 2. Build. NEXT_PUBLIC_* values are fixed into the bundle at this point.
FROM ${NODE_IMAGE} AS build
WORKDIR /src
ARG NEXT_PUBLIC_API_URL=http://localhost:8000
ENV NEXT_PUBLIC_API_URL=${NEXT_PUBLIC_API_URL}
COPY --from=packages /src/node_modules ./node_modules
COPY . .
RUN npm run build

# 3. Run the standalone server.
FROM ${NODE_IMAGE}
WORKDIR /srv/web
ENV NODE_ENV=production \
    HOSTNAME=0.0.0.0 \
    PORT=3000
COPY --from=build /src/.next/standalone ./
COPY --from=build /src/.next/static ./.next/static
COPY --from=build /src/public ./public
EXPOSE 3000
CMD ["node", "server.js"]
