ARG GO_IMAGE=golang:1.27.4-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build

ARG TARGETOS
ARG TARGETARCH
WORKDIR /src

RUN apt-get update \
    && apt-get install --no-install-recommends -y clang llvm libbpf-dev \
    && rm -rf /var/lib/apt/lists/*
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN make generate && GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w' -o /out/monitor .

FROM scratch
COPY --from=build /out/monitor /monitor
USER 65532:65532
ENTRYPOINT ["/monitor"]
