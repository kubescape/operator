FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie AS builder

WORKDIR /work
ARG TARGETOS TARGETARCH
ENV GO111MODULE=on CGO_ENABLED=0

RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o /out/operator . && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w" -o /out/sandbox-trust-init ./cmd/sandbox-trust-init

FROM gcr.io/distroless/static-debian13:nonroot

COPY --from=builder /out/operator /usr/bin/operator
COPY --from=builder /out/sandbox-trust-init /usr/bin/sandbox-trust-init

ARG image_version
ENV RELEASE=$image_version

ENTRYPOINT ["operator"]
