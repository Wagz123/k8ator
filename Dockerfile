# Cross-compile the static scanner on the build host. The target runtime needs no Go toolchain.
ARG BUILDPLATFORM
ARG RUNTIME_IMAGE
ARG SQLITE_BUILDER
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS scanner
WORKDIR /build
COPY cmd/k8ator-scan/main.go .
ARG TARGETARCH
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH GOTOOLCHAIN=local GOPROXY=off go build -trimpath -buildvcs=false -o /build/k8ator-scan main.go

FROM ${SQLITE_BUILDER} AS sqlite
WORKDIR /sql
COPY deploy/build/sqlite-source.lock patches/sqlite3.c patches/sqlite-amalgamation-3550000.zip ./
# K8ator uses private indexes, without full-text search or the session extension.
RUN sha256sum -c sqlite-source.lock && \
    gcc -O2 -fPIC -shared -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
        -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_SECURE_DELETE \
        -Wl,-soname,libsqlite3.so.0,-z,relro,-z,now,-z,noexecstack \
        -o libsqlite3.so sqlite3.c -pthread -ldl -lm

FROM ${RUNTIME_IMAGE} AS rootfs
ARG TARGETARCH
COPY deploy/build/runtime-linux-${TARGETARCH}.lock /runtime.lock
COPY --from=sqlite /sql/libsqlite3.so /sql/libsqlite3.so
# Install into a clean root. APK authenticates the signed index with the
# pinned builder keys. Only files in the checked lock enter the repository.
RUN --mount=type=bind,source=patches,target=/offline,ro \
    set -eu; cd /offline; sha256sum -c /runtime.lock; \
    mkdir -p /repo /target/etc/apk /target/usr/local/share/k8ator; \
    cp -r /etc/apk/keys /target/etc/apk/; \
    ln -s /offline /repo/$(apk --print-arch); \
    apk --root /target --initdb --no-network --no-scripts --repositories-file /dev/null \
        -X /repo add $(sed -E 's/^.*  (.+)-([0-9][^-]*-r[0-9]+)\.apk$/\1=\2/' /runtime.lock); \
    test "$(grep -c '^P:' /target/lib/apk/db/installed)" = "$(wc -l < /runtime.lock)"; \
    test "$(readlink /target/usr/lib/libsqlite3.so.0)" = libsqlite3.so.3.55.0; \
    cp /sql/libsqlite3.so /target/usr/lib/libsqlite3.so.3.55.0; \
    cp /runtime.lock /target/usr/local/share/k8ator/; \
    rm -rf /target/usr/share/python-wheels /target/usr/lib/python3.13/ensurepip

FROM scratch
COPY --chmod=0644 LICENSE THIRD_PARTY_NOTICES.md /usr/local/share/licenses/k8ator/
COPY third_party/ /usr/local/share/licenses/k8ator/third_party/
COPY --from=rootfs /target /
ENV PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=scanner /build/k8ator-scan /usr/local/bin/k8ator-scan
COPY --from=scanner /usr/local/go/LICENSE /usr/local/share/licenses/k8ator-scan/Go-LICENSE
COPY deploy/build/sqlite-source.lock /usr/local/share/k8ator/
WORKDIR /app
COPY --chmod=0644 k8ator/*.py k8ator/*.js k8ator/
COPY --chmod=0644 docs/k8ator-ui.html docs/k8ator-ui.html
RUN ["python","-m","compileall","-q","--invalidation-mode","checked-hash","/usr/lib/python3.13","k8ator"]
USER 65532:65532
RUN --mount=type=bind,source=deploy/build/runtime-check.py,target=/check.py,ro ["python","-c","exec(open('/check.py').read())"]
ENTRYPOINT ["python", "-m", "k8ator"]
CMD ["serve", "--state", "/state/runs"]
