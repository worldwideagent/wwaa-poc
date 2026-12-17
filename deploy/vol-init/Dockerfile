# Volume-ownership one-shot. No project packages and no secrets.
ARG PY_IMAGE
FROM ${PY_IMAGE}
COPY vol-init/volinit.py /opt/wwaa-vol-init/volinit.py
# /mnt is the parent of the volume mount points. Docker hides each child
# with a volume; the parent has to exist on the read-only root.
RUN mkdir -p /mnt && chmod 755 /mnt
CMD ["python", "-S", "/opt/wwaa-vol-init/volinit.py"]
