FROM golang:1.22-alpine AS relay-build
WORKDIR /repo/tracee-bridge
COPY pkg/ /repo/pkg/
COPY tracee-bridge/go.work.docker /repo/go.work
COPY tracee-bridge/go.mod tracee-bridge/go.sum ./
COPY tracee-bridge/cmd/tracee-relay/ cmd/tracee-relay/
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod CGO_ENABLED=0 go build -p 2 -trimpath -ldflags="-s -w" -o /tracee-relay ./cmd/tracee-relay

FROM alpine:3.19 AS relay
COPY --from=relay-build /tracee-relay /tracee-relay

FROM golang:1.22-alpine AS builder
WORKDIR /repo
COPY tracee-bridge/ ./tracee-bridge/
COPY pkg/ ./pkg/
COPY tracee-bridge/go.work.docker ./go.work
WORKDIR /repo/tracee-bridge
ENV GOWORK=/repo/go.work
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod GOMAXPROCS=2 CGO_ENABLED=0 GOOS=linux go build -p 2 -ldflags="-s -w" -o /bridge ./cmd/bridge

FROM alpine:3.19
RUN apk add --no-cache ca-certificates
COPY --from=builder /bridge /bridge
COPY --from=relay-build /tracee-relay /tracee-relay
ENTRYPOINT ["/bridge"]
