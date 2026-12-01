FROM golang:1.22-alpine AS builder
WORKDIR /repo
COPY honey-operator/ ./honey-operator/
COPY pkg/ ./pkg/
COPY honey-operator/go.work.docker ./go.work
WORKDIR /repo/honey-operator
RUN rm -rf vendor/
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod GOMAXPROCS=2 CGO_ENABLED=0 GOOS=linux go build -p 2 -o /honey-operator ./cmd/operator

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
COPY --from=builder /honey-operator /usr/local/bin/honey-operator
ENTRYPOINT ["honey-operator"]
