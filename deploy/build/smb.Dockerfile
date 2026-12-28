# Install from verified wheels in a separate stage so pip stays out of the runtime.
ARG BASE_IMAGE
FROM $BASE_IMAGE AS installer
USER 0
ARG TARGETARCH
COPY smb-linux-${TARGETARCH}.lock /requirements.lock
ENV PYTHONPATH=/offline/pip.whl:/installed
RUN --mount=type=bind,source=.,target=/offline,ro ["python","-m","pip","install","--no-compile","--target=/installed","--disable-pip-version-check","--no-cache-dir","--no-index","--require-hashes","--find-links=/offline/wheels","-r","/requirements.lock"]
RUN --mount=type=bind,source=.,target=/offline,ro ["python","-m","pip","check"]

FROM $BASE_IMAGE
ARG TARGETARCH
COPY --from=installer /requirements.lock /usr/local/share/k8ator/smb-linux-${TARGETARCH}.lock
COPY --from=installer /installed /usr/lib/python3.13/site-packages
USER 65532:65532
RUN ["python","-c","import smbprotocol, spnego, cryptography, cffi, k8ator.smb_pair; from importlib.util import find_spec; assert not find_spec('pip')"]
ENTRYPOINT ["python", "-m", "k8ator.smb_pair"]
CMD ["--help"]
