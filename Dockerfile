FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS build
RUN apk add --no-cache build-base linux-headers libsodium-dev libsodium-static cmake pkgconf curl
WORKDIR /src
RUN curl -fsSL https://ftp.gnu.org/gnu/libmicrohttpd/libmicrohttpd-1.0.2.tar.gz -o mhd.tar.gz && \
    curl -fsSL https://distfiles.alpinelinux.org/distfiles/v3.23/libqrencode-4.1.1.tar.gz -o qr.tar.gz && \
    curl -fsSL https://distfiles.alpinelinux.org/distfiles/v3.23/wireguard-tools-1.0.20250521.tar.xz -o wg.tar.xz && \
    curl -fsSL https://mirrors.edge.kernel.org/pub/linux/utils/net/iproute2/iproute2-6.18.0.tar.xz -o ip.tar.xz
COPY sources.sha256 .
RUN sha256sum -c sources.sha256 && for f in *.tar.*; do tar xf "$f"; done
RUN cd libmicrohttpd-1.0.2 && ./configure --disable-shared --enable-static --disable-https --disable-examples --disable-doc && make -j4 -C src && make -C src install
RUN cmake -S libqrencode-4.1.1 -B qr -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DWITH_TOOLS=OFF -DWITH_TESTS=OFF -DBUILD_SHARED_LIBS=OFF && cmake --build qr -j4 && cmake --install qr
RUN mkdir -p /out/usr/bin /out/data && cd wireguard-tools-*/src && make -j4 LDFLAGS=-static wg && cp wg /out/usr/bin/
RUN cd iproute2-* && ./configure && make -j4 SUBDIRS="lib ip" LDFLAGS=-static && cp ip/ip /out/usr/bin/
COPY native.c netlink.c netlink.h dashboard.h bw.h libbloodwire.a ./
RUN wgdir=/src/wireguard-tools-1.0.20250521/contrib/embeddable-wg-library && \
    cc -Os -static -DBW_NETLINK -I"$wgdir" -o /out/bloodwire native.c netlink.c "$wgdir/wireguard.c" libbloodwire.a -lmicrohttpd -lqrencode -lsodium -lm -lpthread && \
    for f in /out/bloodwire /out/usr/bin/*; do strip "$f"; ! readelf -l "$f" | grep INTERP || exit 1; done
FROM scratch
COPY --from=build /out/ /
ENTRYPOINT ["/bloodwire"]
CMD ["serve", "/data/state"]
