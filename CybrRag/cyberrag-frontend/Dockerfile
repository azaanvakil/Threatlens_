# Build stage
FROM node:18-alpine as build
WORKDIR /app

# Install dependencies first for better layer caching
COPY package*.json ./
RUN npm install

# Copy source code and build
COPY . .
ARG REACT_APP_API_BASE_URL=http://localhost:8001/api/v1
ENV REACT_APP_API_BASE_URL=$REACT_APP_API_BASE_URL
RUN npm run build

# Production stage using Nginx
FROM nginx:alpine
COPY --from=build /app/build /usr/share/nginx/html

# Add custom nginx config for React Router
RUN echo 'server { \
    listen 80; \
    location / { \
        root /usr/share/nginx/html; \
        index index.html index.htm; \
        try_files $uri $uri/ /index.html; \
    } \
}' > /etc/nginx/conf.d/default.conf

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
