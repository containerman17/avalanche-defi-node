FROM rust:1.100.1-bookworm AS build
WORKDIR /build
COPY Cargo.lock Cargo.toml LICENSE.md ./
COPY crates crates
COPY src src
RUN CARGO_PROFILE_RELEASE_DEBUG=0 cargo build --release --locked --bin defi-node

FROM ubuntu:24.04
COPY --from=build /build/target/release/defi-node /usr/local/bin/defi-node
COPY LICENSE.md /usr/share/doc/defi-node/LICENSE.md
# First restore renames a staging directory into place under the mounted parent.
RUN install -d -o 65532 -g 65532 -m 0700 /state
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/defi-node"]
CMD ["--db", "/state/db", "--allow-mainnet"]
