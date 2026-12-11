FROM node:20-alpine AS ui
WORKDIR /app
COPY kvisior/package*.json ./
RUN npm ci --silent
COPY kvisior/ ./
RUN npm run build

FROM golang:1.25-alpine AS server
ARG VERSION=dev
WORKDIR /repo
COPY kvisior/ ./kvisior/
COPY pkg/ ./pkg/
COPY anomaly/ ./anomaly/
COPY --from=ui /app/dist/ ./kvisior/dist/
WORKDIR /repo/kvisior
RUN CGO_ENABLED=0 GOOS=linux GOWORK=off go build -mod=mod -ldflags="-s -w -X main.buildVersion=${VERSION}" -o /kvisior .

FROM alpine:3.19
RUN apk add --no-cache ca-certificates
COPY --from=server /kvisior /kvisior
EXPOSE 8080
USER 65534:65534
ENTRYPOINT ["/kvisior"]
