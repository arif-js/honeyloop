FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags "-s -w -X main.Version=${VERSION}" \
    -o /out/honeyloop ./cmd/honeyloop

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 10001 honeyloop && \
    mkdir -p /app/data && \
    chown -R honeyloop:honeyloop /app

WORKDIR /app
COPY --from=builder /out/honeyloop /usr/local/bin/honeyloop
COPY honeyloop.example.yaml /app/honeyloop.yaml

USER honeyloop
EXPOSE 8080 9090

ENTRYPOINT ["honeyloop"]
CMD ["up", "-c", "/app/honeyloop.yaml"]
