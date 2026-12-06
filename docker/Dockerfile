# syntax=docker/dockerfile:1
# build stage
# rust/Cargo.toml needs Rust 1.100 or newer. glibc (Debian), not musl: some
# dependencies only build against glibc's libc types.
FROM rust:1.100-slim-trixie AS build

ARG MAKE_JOBS=3
ARG TARGETPLATFORM

# install build packages
RUN \
  echo "**** install build packages ****" && \
  apt-get update && \
  apt-get install -y --no-install-recommends bash python3 pkg-config build-essential perl \
    git just mold libssl-dev curl ca-certificates && \
  rm -rf /var/lib/apt/lists/*

ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

# build rustyget
# Some git dependencies may be private. Pass a GitHub token as a BuildKit secret:
#   GITHUB_TOKEN=... docker buildx build --secret id=github_token,env=GITHUB_TOKEN -f docker/Dockerfile .
# The token is only visible to this RUN step and is not stored in any layer.
COPY ./ /rustyget
RUN --mount=type=secret,id=github_token,required=false \
  echo "**** build rustyget ****" && \
  if [ -s /run/secrets/github_token ]; then \
    export GIT_CONFIG_COUNT=1 \
      GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/github_token)@github.com/.insteadOf" \
      GIT_CONFIG_VALUE_0="https://github.com/"; \
  fi && \
  mkdir -p /app/rustyget && \
  cd /rustyget && \
  just release "${MAKE_JOBS}" && \
  install -v -m755 /rustyget/build/release/rustyget /app/rustyget/rustyget && \
  ln -sf /app/rustyget/rustyget /app/rustyget/nzbget && \
  cp -r /rustyget/webui /app/rustyget/webui && \
  cp /rustyget/rustyget.conf /app/rustyget/webui/rustyget.conf.template && \
  cp /rustyget/rustyget.conf /app/rustyget/webui/nzbget.conf.template && \
  mkdir -p /app/rustyget/share/rustyget && \
  cp /rustyget/rustyget.conf /app/rustyget/share/rustyget/rustyget.conf && \
  cp /rustyget/pubkey.pem /app/rustyget/pubkey.pem && \
  sh /rustyget/scripts/fetch-geoip.sh /app/rustyget/geoip && \
  curl -o /app/rustyget/cacert.pem -L "https://curl.se/ca/cacert.pem" && \
  rm -rf /rustyget/build /usr/local/cargo/registry /usr/local/cargo/git

# change default config values
RUN \
  sed -i \
    -e "s|^MainDir=.*|MainDir=/downloads|g" \
    -e "s|^WebDir=.*|WebDir=$\{AppDir\}/webui|g" \
    -e "s|^ConfigTemplate=.*|ConfigTemplate=$\{AppDir\}/webui/rustyget.conf.template|g" \
    -e "s|^CertStore=.*|CertStore=$\{AppDir\}/cacert.pem|g" \
    -e "s|^CertCheck=.*|CertCheck=yes|g" \
    -e "s|^DestDir=.*|DestDir=$\{MainDir\}/completed|g" \
    -e "s|^InterDir=.*|InterDir=$\{MainDir\}/intermediate|g" \
    -e "s|^LogFile=.*|LogFile=$\{MainDir\}/rustyget.log|g" \
    -e "s|^AuthorizedIP=.*|AuthorizedIP=127.0.0.1|g" \
    -e "s|^ControlIP=.*|ControlIP=0.0.0.0|g" \
  /app/rustyget/share/rustyget/rustyget.conf && \
  cp /app/rustyget/share/rustyget/rustyget.conf /app/rustyget/webui/rustyget.conf.template && \
  cp /app/rustyget/share/rustyget/rustyget.conf /app/rustyget/webui/nzbget.conf.template

# runtime stage
FROM debian:trixie-slim
ARG RUSTYGET_RELEASE=develop

# labels
LABEL org.opencontainers.image.description="RustyGet"
LABEL org.opencontainers.image.source="https://github.com/Appz4Fun/RustyGet"

ENV TERM=linux
COPY --from=build /app/rustyget/ /app/rustyget/
RUN \
  echo "**** install packages ****" && \
  apt-get update && \
  apt-get install -y --no-install-recommends gosu libssl3t64 ca-certificates tzdata && \
  rm -rf /var/lib/apt/lists/* && \
  ln -s /usr/sbin/gosu /usr/local/bin/su-exec && \
  ln -sf /app/rustyget /app/nzbget && \
  echo "**** cleanup ****" && \
  rm -rf /root/.cache /root/.cargo /tmp/*
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && \
  echo "**** create non-root user ****" && \
  useradd -g users -u 1000 -d /config -M -s /bin/sh user && \
  mkdir -p /config && \
  mkdir -p /downloads && \
  chown -R user:users /app /config /downloads
EXPOSE 6789
ENTRYPOINT [ "/entrypoint.sh" ]
