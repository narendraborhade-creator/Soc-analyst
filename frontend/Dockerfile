FROM node:20-alpine

WORKDIR /app
COPY package*.json ./
RUN npm install && npm install -g serve

COPY . .
RUN npm run build
RUN cp static.html dist/index.html
CMD ["serve", "-s", "dist", "-l", "5173"]
