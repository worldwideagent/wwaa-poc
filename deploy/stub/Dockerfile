# Stand-in image for services whose real image does not exist yet.
# Base is the pinned interpreter already in the local cache. This file only
# copies the stub; it installs nothing.
ARG PY_IMAGE
FROM ${PY_IMAGE}
COPY stub/stub.py /opt/wwaa-stub/stub.py
COPY stub/probe.py /opt/wwaa-probe/probe.py
# Parents of the volume mount points stay on the read-only root so a lookup
# of the mount can succeed on a later chown. The mount hides the directory.
RUN mkdir -p /var/lib/wwaa/keys /var/lib/wwaa/pub /var/lib/wwaa/data \
    /etc/wwaa/genesis /run/wwaa /run/wwaa-verify2 /run/wwaa-token /var/lib/app /pub /mnt \
 && chmod 755 /var/lib/wwaa /etc/wwaa /run /pub /mnt /var/lib
CMD ["python", "-S", "/opt/wwaa-stub/stub.py", "serve"]
