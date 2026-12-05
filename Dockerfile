# lockswap - Kaevex Edition. Copyright (c) 2026 Kaevex (https://github.com/kaevexsec)
FROM golang:1.24 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/lockswap ./cmd/lockswap

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/lockswap /usr/local/bin/lockswap
LABEL org.opencontainers.image.source="https://github.com/kaevexsec/lockswap" \
      org.opencontainers.image.vendor="Kaevex" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/lockswap"]
CMD ["help"]
