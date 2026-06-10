#
# Copyright 2021 The Sigstore Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

FROM golang:1.26.4@sha256:11fd8f7f63db3b6fb198797042ba4c40a4a34dc83325d3328ca3bc4bb7726786 AS builder
ENV APP_ROOT=/opt/app-root
ENV GOPATH=$APP_ROOT
ENV GOPRIVATE=github.com/signed-sealed-delivered/*

# Build tags for optional features (e.g., pq_circl for post-quantum support)
ARG GO_BUILD_TAGS=""

WORKDIR $APP_ROOT/src/

# Copy sibling directories that are referenced in go.mod replace directives
# These must be copied BEFORE go mod download because go.mod references them
COPY protobuf-specs $APP_ROOT/protobuf-specs/
COPY sigstore-go $APP_ROOT/sigstore-go/
COPY sigstore $APP_ROOT/sigstore/
COPY rekor $APP_ROOT/rekor/

# Copy fulcio go.mod and go.sum
COPY fulcio/go.mod fulcio/go.sum $APP_ROOT/src/
RUN go mod download

# Add source code
COPY fulcio/ $APP_ROOT/src/

# Build with optional tags (empty string is valid for -tags flag)
RUN go build -tags "${GO_BUILD_TAGS}" -o server main.go
RUN CGO_ENABLED=1 go build -tags "${GO_BUILD_TAGS}" -gcflags "all=-N -l" -o server_debug main.go

# Multi-Stage production build
FROM golang:1.26.4@sha256:11fd8f7f63db3b6fb198797042ba4c40a4a34dc83325d3328ca3bc4bb7726786 AS deploy

# Retrieve the binary from the previous stage
COPY --from=builder /opt/app-root/src/server /usr/local/bin/fulcio-server
# Set the binary as the entrypoint of the container
ENTRYPOINT ["/usr/local/bin/fulcio-server", "serve"]

# debug compile options & debugger
FROM deploy AS debug
RUN go install github.com/go-delve/delve/cmd/dlv@v1.22.1

# overwrite server and include debugger
COPY --from=builder /opt/app-root/src/server_debug /usr/local/bin/fulcio-server
