# Edge image: the TCP relay and the in-container probe. No project packages.
ARG PY_IMAGE
FROM ${PY_IMAGE}
COPY edge/relay.py /opt/wwaa-edge/relay.py
COPY stub/probe.py /opt/wwaa-probe/probe.py
CMD ["python", "-S", "/opt/wwaa-edge/relay.py"]
