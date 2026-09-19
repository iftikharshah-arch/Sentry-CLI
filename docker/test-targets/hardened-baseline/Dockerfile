# Hardened-baseline control target -- see this directory's README for
# the itemized "why each line is here" mapping against the specific
# checks security_header_scanner/tls_scanner/directory_scanner make.
#
# NOT built or run in the sandbox this was authored in (no `docker`
# binary, no network egress -- see docker-compose.test-targets.yml's
# own header comment). Reviewed against nginx:1.27-alpine's published
# behavior, not executed.

FROM nginx:1.27-alpine

RUN apk add --no-cache openssl

COPY nginx.conf /etc/nginx/nginx.conf
COPY html /usr/share/nginx/html
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 443

ENTRYPOINT ["/entrypoint.sh"]
