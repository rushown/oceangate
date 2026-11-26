# syntax=docker/dockerfile:1
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /oceangate ./cmd/oceangate

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /oceangate /oceangate
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s CMD ["/oceangate", "health"]
ENTRYPOINT ["/oceangate"]
# "serve" runs one app; use "platform" for the multi-project console.
CMD ["serve"]
