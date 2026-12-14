FROM golang:1.25-alpine3.22 AS build
RUN apk add --no-cache build-base sqlite-dev
WORKDIR /src
COPY . .
RUN go test ./...
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /keyhole .
FROM alpine:3.22
RUN apk add --no-cache sqlite-libs ca-certificates
COPY --from=build /keyhole /usr/local/bin/keyhole
EXPOSE 8765 8099
ENTRYPOINT ["/usr/local/bin/keyhole"]
