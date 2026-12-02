# syntax=docker/dockerfile:1

FROM ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        ninja-build \
        libboost-dev \
        libboost-system-dev \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY include/ include/
COPY src/ src/
COPY gui/log_redirect.hpp gui/log_redirect.hpp

RUN cmake -S . -B /build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DP2P_BUILD_TESTS=OFF \
        -DP2P_BUILD_GUI=OFF \
        -DP2P_HARDENING=ON \
    && cmake --build /build --target BlindVault

FROM ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2 AS runtime

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3t64 \
        libboost-system1.83.0 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 blindvault

COPY --from=builder /build/BlindVault /usr/local/bin/BlindVault

USER blindvault
WORKDIR /home/blindvault

ENTRYPOINT ["/usr/local/bin/BlindVault"]
CMD ["--help"]
