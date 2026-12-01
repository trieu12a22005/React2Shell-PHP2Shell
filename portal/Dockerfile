FROM node:20-alpine

WORKDIR /app

# Portal chi dung module built-in (http/fs/path) -> khong can npm install.
COPY package.json ./
COPY server.js ./
COPY public ./public

ENV PORT=8080
EXPOSE 8080

CMD ["node", "server.js"]
