FROM golang:1.25-alpine AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/p2p-node chord_server_client_docker.go

FROM alpine:latest
WORKDIR /root/

COPY --from=builder /app/p2p-node .

RUN chmod +x ./p2p-node

ENTRYPOINT ["./p2p-node"]