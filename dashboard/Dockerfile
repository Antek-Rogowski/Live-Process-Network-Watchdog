# Dashboard Watchdog: statyczna aplikacja + nginx (bez roota, bez zewnętrznych zależności).
FROM nginxinc/nginx-unprivileged:1.27-alpine

LABEL org.opencontainers.image.title="watchdog-dashboard" \
      org.opencontainers.image.description="Dashboard raportów Live Process & Network Watchdog"

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html styles.css app.js /usr/share/nginx/html/

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
