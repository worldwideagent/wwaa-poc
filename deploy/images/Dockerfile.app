# Application-plane image (boundary rule 3: one application package + SDK, no protocol or liboqs).
# Built from the local app-base image with no network access.
FROM wwaa-poc/app-base:local

ARG APP_PKG
ARG APP_UID=20001

COPY sdk/wwaa_app_sdk /opt/wwaa/sdk/wwaa_app_sdk
COPY apps/${APP_PKG}/${APP_PKG} /opt/wwaa/app/${APP_PKG}

# Mount-point parents exist on the read-only rootfs; named volumes hide the leaves.
RUN mkdir -p /var/lib/app /run/wwaa-token \
 && chmod 755 /var/lib /run \
 && chmod -R a+rX /opt/wwaa

ENV PYTHONPATH=/opt/wwaa/app:/opt/wwaa/sdk \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    SQLITE_TMPDIR=/tmp
WORKDIR /opt/wwaa
USER ${APP_UID}:${APP_UID}
