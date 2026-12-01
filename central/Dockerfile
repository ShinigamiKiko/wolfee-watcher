FROM golang:1.25-alpine AS build
WORKDIR /repo
COPY central/ ./central/
COPY pkg/ ./pkg/
WORKDIR /repo/central
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod GOMAXPROCS=2 CGO_ENABLED=0 GOOS=linux go build -p 2 -ldflags="-s -w" -o /central-migrate ./cmd/migrate

FROM alpine:3.19
RUN apk add --no-cache ca-certificates
COPY --from=build /central-migrate /central-migrate
ENTRYPOINT ["/central-migrate"]
