FROM golang:1.22-alpine AS builder
WORKDIR /repo
COPY forensic-watcher/ ./forensic-watcher/
COPY pkg/ ./pkg/
COPY forensic-watcher/go.work.docker ./go.work
WORKDIR /repo/forensic-watcher
RUN rm -rf vendor/
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod GOMAXPROCS=2 CGO_ENABLED=0 GOOS=linux go build -p 2 -ldflags="-w -s" -o /forensic-watcher ./cmd/watcher

FROM alpine:3.19
RUN apk add --no-cache ca-certificates
COPY --from=builder /forensic-watcher /forensic-watcher
EXPOSE 9090
ENTRYPOINT ["/forensic-watcher"]
