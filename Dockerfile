FROM golang:1.25-alpine AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/p2p-node .

FROM alpine:latest
WORKDIR /root/

COPY --from=builder /app/p2p-node .
COPY demo/smartcard-root-ca /etc/chord-pki/smartcard-root-ca

RUN chmod +x ./p2p-node

EXPOSE 8046 9090

ENTRYPOINT ["./p2p-node"]
