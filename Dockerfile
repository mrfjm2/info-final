FROM nginxinc/nginx-unprivileged:1.27-alpine

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY public/ /usr/share/nginx/html/

# Stamp asset URLs with a content hash so browsers and Cloudflare never serve a stale app.js
USER root
RUN cd /usr/share/nginx/html \
 && v=$(cat *.js *.css | md5sum | cut -c1-10) \
 && sed -i "s/__BUILD__/$v/g" index.html
USER 101

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
