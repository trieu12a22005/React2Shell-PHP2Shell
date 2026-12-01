# React2Shell lab: react-server-dom-webpack pinned 19.1.1 (VULNERABLE).
# npm cache add ban va 19.1.2 de /swap hoat dong ca khi khong co Internet.
FROM node:20-alpine

WORKDIR /app

COPY package.json ./
RUN npm install --no-audit --no-fund \
 && npm cache add react@19.1.2 react-dom@19.1.2 react-server-dom-webpack@19.1.2

COPY server.js ./
COPY public ./public

ENV PORT=4001
EXPOSE 4001

CMD ["npm", "start"]
