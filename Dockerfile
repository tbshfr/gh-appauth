FROM --platform=$BUILDPLATFORM golang:1.27-trixie AS builder
WORKDIR /app

ARG VERSION="dev"
ARG TARGETOS
ARG TARGETARCH

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o gh-appauth-broker ./cmd/gh-appauth-broker/
RUN install -d -m 0700 /empty

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=builder /app/gh-appauth-broker /gh-appauth-broker
# Owned by nonroot so a fresh named volume mounted here is writable.
COPY --from=builder --chown=65532:65532 /empty /data

ENV GH_APPAUTH_BROKER_DATA_DIR=/data \
    GH_APPAUTH_BROKER_LISTEN=":8443"

EXPOSE 8443

ENTRYPOINT ["/gh-appauth-broker"]
CMD ["serve"]
