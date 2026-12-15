FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/tidewire ./cmd/tidewire

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tidewire /usr/local/bin/tidewire
USER nonroot:nonroot
EXPOSE 8760
ENTRYPOINT ["/usr/local/bin/tidewire"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8760", "-listen-any"]
