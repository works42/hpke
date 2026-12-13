FROM alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
RUN apk add --no-cache clang llvm lld make perl python3 binutils
ARG ARCH
# Keep target headers and static libraries separate from the host compiler.
RUN apk --root /target --arch "$ARCH" --no-cache --initdb \
    --keys-dir "/usr/share/apk/keys/$ARCH" --repositories-file /etc/apk/repositories \
    --no-scripts add musl-dev gcc linux-headers
