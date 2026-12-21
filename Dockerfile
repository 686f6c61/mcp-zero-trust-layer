FROM python:3.12-alpine AS build
WORKDIR /site
COPY landing/build.py landing/release.json landing/content.json landing/template.html ./landing/
COPY landing/assets ./landing/assets
COPY landing/fixtures ./landing/fixtures
ARG SITE_URL=""
ARG ENABLE_ANALYTICS="true"
RUN if [ "$ENABLE_ANALYTICS" = "true" ]; then python landing/build.py --production --site-url "$SITE_URL" --analytics; else python landing/build.py --site-url "$SITE_URL"; fi

FROM nginxinc/nginx-unprivileged:alpine
COPY --from=build --chown=nginx:nginx /site/dist /usr/share/nginx/html
COPY --chown=nginx:nginx nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/en/ || exit 1
CMD ["nginx", "-g", "daemon off;"]
