# Base images for wwaa-poc. Built only by `make base` (the one networked step).
# Targets: protocol-base (liboqs + crypto deps), protocol-svc (+ HTTP stack),
#          protocol-test (+ test tools), app-base (HTTP stack, NO liboqs), app-test (+ test tools).
# No image built from the app-* targets ever contains liboqs or any protocol package.
ARG PY_IMAGE
FROM ${PY_IMAGE} AS oqs-build
ARG LIBOQS_COMMIT
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake ninja-build git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# A git commit id is a content hash: fetching exactly this commit pins the source.
RUN git init -q /src && cd /src \
 && git remote add origin https://github.com/open-quantum-safe/liboqs.git \
 && git fetch -q --depth 1 origin "${LIBOQS_COMMIT}" \
 && git checkout -q --detach FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${LIBOQS_COMMIT}"
RUN cmake -GNinja -S /src -B /src/build -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/opt/oqs -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
      -DOQS_DIST_BUILD=ON -DOQS_USE_OPENSSL=OFF \
      -DOQS_MINIMAL_BUILD="SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_shake_128f;KEM_frodokem_640_shake" \
 && ninja -C /src/build install

FROM ${PY_IMAGE} AS protocol-base
ARG LIBOQS_VERSION
ENV OQS_INSTALL_PATH=/opt/oqs \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
COPY --from=oqs-build /opt/oqs /opt/oqs
RUN echo /opt/oqs/lib > /etc/ld.so.conf.d/oqs.conf && ldconfig
COPY locks/protocol-base.lock /tmp/req.lock
RUN pip install --require-hashes --no-deps -r /tmp/req.lock && rm /tmp/req.lock
COPY selftest_oqs.py /opt/wwaa/selftest_oqs.py
# Fail the build, not the demo, if the library, a mechanism or a length is wrong. No network here.
RUN --network=none LIBOQS_VERSION=${LIBOQS_VERSION} python /opt/wwaa/selftest_oqs.py

FROM protocol-base AS protocol-svc
COPY locks/protocol-svc.lock /tmp/req.lock
RUN pip install --require-hashes --no-deps -r /tmp/req.lock && rm /tmp/req.lock

FROM protocol-svc AS protocol-test
COPY locks/protocol-test.lock /tmp/req.lock
RUN pip install --require-hashes --no-deps -r /tmp/req.lock && rm /tmp/req.lock

FROM ${PY_IMAGE} AS app-base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
COPY locks/app-base.lock /tmp/req.lock
RUN pip install --require-hashes --no-deps -r /tmp/req.lock && rm /tmp/req.lock

FROM app-base AS app-test
COPY locks/app-test.lock /tmp/req.lock
RUN pip install --require-hashes --no-deps -r /tmp/req.lock && rm /tmp/req.lock
