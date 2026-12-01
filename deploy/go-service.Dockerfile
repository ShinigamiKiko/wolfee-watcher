ARG GO_VERSION=1.25
ARG ALPINE_VERSION=3.19

FROM golang:${GO_VERSION}-alpine AS build
ARG SERVICE
ARG MAIN=.
ARG TARGETOS
ARG TARGETARCH
ENV GOWORK=off GOFLAGS=-mod=mod CGO_ENABLED=0
WORKDIR /src
COPY pkg/ pkg/
COPY ${SERVICE}/ ${SERVICE}/
WORKDIR /src/${SERVICE}
RUN GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w" -o /out/app ${MAIN}
RUN if [ "$SERVICE" = "tracee-bridge" ]; then GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w" -o /out/tracee-relay ./cmd/tracee-relay; fi

FROM alpine:${ALPINE_VERSION} AS certs
RUN apk add --no-cache ca-certificates

FROM scratch AS scratch
ARG RUN_AS=65534:65534
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/app /app
USER ${RUN_AS}
ENTRYPOINT ["/app"]

FROM alpine:${ALPINE_VERSION} AS alpine
ARG APK_PACKAGES=
ARG RUN_AS=65534:65534
RUN apk add --no-cache ca-certificates $(echo "${APK_PACKAGES}" | tr , " ")
COPY --from=build /out/ /
USER ${RUN_AS}
ENTRYPOINT ["/app"]
