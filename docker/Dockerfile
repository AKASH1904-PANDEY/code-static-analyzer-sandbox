# Hardened ephemeral execution sandbox image (Node.js 24 Alpine)
FROM node:24-alpine

# Remove package managers not needed for sandbox execution to minimize attack surface
RUN rm -rf /usr/local/lib/node_modules/npm \
           /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm \
           /usr/local/bin/npx \
           /usr/local/bin/corepack \
           /opt/yarn* \
           /usr/local/bin/yarn \
           /usr/local/bin/yarnpkg

# Create unprivileged non-root execution user and group (UID/GID 10001)
RUN addgroup -S -g 10001 sandbox && \
    adduser -S -D -H -u 10001 -G sandbox -s /sbin/nologin sandbox

# Install immutable sandbox entrypoint owned by root
WORKDIR /opt/sandbox
COPY --chown=root:root runner.js /opt/sandbox/runner.js
RUN chmod 0555 /opt/sandbox && chmod 0444 /opt/sandbox/runner.js

ENV NODE_ENV=production

# Drop privileges before executing any untrusted payload
USER 10001:10001

# Disable Object.prototype.__proto__ and bound V8 heap below the 128m cgroup cap
ENTRYPOINT ["node", "--disable-proto=delete", "--max-old-space-size=96", "/opt/sandbox/runner.js"]
