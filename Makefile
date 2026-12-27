.PHONY: all test clean
all: bloodwire
bloodwire: native.c dashboard.h libbloodwire.a
	/usr/bin/cc -O2 -Wall -fstack-protector-strong -Wl,-z,relro,-z,now -o $@ native.c libbloodwire.a -lmicrohttpd -lqrencode -lsodium -lm -lpthread -ldl
libbloodwire.a: $(wildcard *.blood)
	blood build --frozen bloodwire --emit staticlib --emit-header bw.h -o $@
dashboard.h: ui/index.html
	( cat $<; printf '\0' ) | xxd -i -n ui_index_html > $@
test: all
	blood test --frozen
	python3 tests/legacy.py
	python3 tests/v15.py
	bash tests/tunnel.sh
	bash tests/dual.sh
	bash tests/admin.sh
	bash tests/firewall.sh
clean:
	rm -f dashboard.h bloodwire libbloodwire.a bw.h

IMAGE ?= bloodwire:local
ARCH ?= amd64
TARGET_amd64 = x86_64-unknown-linux-musl
TARGET_arm64 = aarch64-unknown-linux-musl
STAGE = build/image-$(ARCH)
.PHONY: image static test-image test-static
image: dashboard.h
	@test -n "$(TARGET_$(ARCH))" || { echo 'Set ARCH=amd64 or ARCH=arm64'; exit 1; }
	mkdir -p $(STAGE)
	blood build --frozen bloodwire --target $(TARGET_$(ARCH)) --emit staticlib --emit-header $(STAGE)/bw.h -o $(STAGE)/libbloodwire.a
	cp Dockerfile sources.sha256 native.c route.c route.h netlink.c netlink.h dashboard.h .dockerignore $(STAGE)/
	docker build --platform linux/$(ARCH) -t $(IMAGE) $(STAGE)

static: image
	@set -eu; id=$$(docker create --platform linux/$(ARCH) --network none $(IMAGE)); \
	trap 'docker rm -v "$$id" >/dev/null' EXIT; \
	docker cp "$$id:/bloodwire" build/bloodwire-$(ARCH); \
	cd build; sha256sum bloodwire-$(ARCH) > bloodwire-$(ARCH).sha256

test-image: image
	IMAGE=$(IMAGE) bash tests/image.sh

test-static: static
	BINARY=build/bloodwire-$(ARCH) BACKENDS=netlink bash tests/backends.sh

# The upstream adapter is downloaded only for the optional native Netlink build.
build/wg/.ready: sources.sha256
	mkdir -p build/wg
	curl -fLsS https://distfiles.alpinelinux.org/distfiles/v3.23/wireguard-tools-1.0.20250521.tar.xz -o build/wg.tar.xz
	cd build && grep '  wg.tar.xz$$' ../sources.sha256 | sha256sum -c -
	tar -xf build/wg.tar.xz -C build/wg --strip-components=3 --wildcards '*/embeddable-wg-library/wireguard.[ch]'
	touch $@

build/bloodwire: native.c route.c route.h netlink.c netlink.h dashboard.h libbloodwire.a build/wg/.ready
	/usr/bin/cc -O2 -Wall -fstack-protector-strong -Wl,-z,relro,-z,now -DBW_NETLINK -Ibuild/wg -o $@ native.c route.c netlink.c build/wg/wireguard.c libbloodwire.a $(shell pkg-config --cflags --libs libnl-route-3.0) -lmicrohttpd -lqrencode -lsodium -lm -lpthread -ldl

.PHONY: netlink test-netlink
netlink: build/bloodwire
test-netlink: netlink
	bash tests/backends.sh
