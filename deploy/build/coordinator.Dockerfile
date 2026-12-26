# The coordinator runs kubectl. Keep that client out of the data worker image.
ARG BASE_IMAGE
FROM $BASE_IMAGE
COPY --chmod=0555 kubectl /usr/local/bin/kubectl
USER 65532:65532
ENTRYPOINT ["python","-m","k8ator.smb_coordinator"]
CMD []
