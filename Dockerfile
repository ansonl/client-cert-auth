FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /out/client-cert-auth .

FROM alpine:3.24
RUN apk add --no-cache ca-certificates \
    && mkdir -p /app/server-certs \
    && chown 10001:10001 /app/server-certs \
    && chmod 0700 /app/server-certs
WORKDIR /app
COPY --from=build /out/client-cert-auth /usr/local/bin/client-cert-auth
COPY ca-roots/ ca-roots/
COPY ca-intermediates/ ca-intermediates/
ENV PORT=8443
EXPOSE 8443
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/client-cert-auth"]
