.PHONY: all test clean
all: bloodwire
bloodwire: native.c dashboard.h libbloodwire.a
	/usr/bin/cc -O2 -Wall -fstack-protector-strong -Wl,-z,relro,-z,now -o $@ native.c libbloodwire.a -lmicrohttpd -lqrencode -lsodium -lm -lpthread -ldl
libbloodwire.a: $(wildcard *.blood)
	blood build bloodwire --emit staticlib --emit-header bw.h -o $@
dashboard.h: ui/index.html
	( cat $<; printf '\0' ) | xxd -i -n ui_index_html > $@
test: all
	blood test
	python3 tests/legacy.py
	python3 tests/v15.py
	bash tests/tunnel.sh
	bash tests/dual.sh
	bash tests/admin.sh
	bash tests/firewall.sh
clean:
	rm -f dashboard.h bloodwire libbloodwire.a bw.h

IMAGE ?= bloodwire:local
.PHONY: image
image: dashboard.h
	mkdir -p build
	blood build bloodwire --target x86_64-unknown-linux-musl --emit staticlib --emit-header build/bw.h -o build/libbloodwire.a
	cp Dockerfile sources.sha256 native.c netlink.c netlink.h dashboard.h .dockerignore build/
	docker build --platform linux/amd64 -t $(IMAGE) build

.PHONY: test-image
test-image: image
	IMAGE=$(IMAGE) bash tests/image.sh

# The upstream adapter is downloaded only for the optional native Netlink build.
build/wg/.ready: sources.sha256
	mkdir -p build/wg
	curl -fLsS https://distfiles.alpinelinux.org/distfiles/v3.23/wireguard-tools-1.0.20250521.tar.xz -o build/wg.tar.xz
	cd build && grep '  wg.tar.xz$$' ../sources.sha256 | sha256sum -c -
	tar -xf build/wg.tar.xz -C build/wg --strip-components=3 --wildcards '*/embeddable-wg-library/wireguard.[ch]'
	touch $@

build/bloodwire: native.c netlink.c netlink.h dashboard.h libbloodwire.a build/wg/.ready
	/usr/bin/cc -O2 -Wall -fstack-protector-strong -Wl,-z,relro,-z,now -DBW_NETLINK -Ibuild/wg -o $@ native.c netlink.c build/wg/wireguard.c libbloodwire.a -lmicrohttpd -lqrencode -lsodium -lm -lpthread -ldl

.PHONY: netlink test-netlink
netlink: build/bloodwire
test-netlink: netlink
	bash tests/backends.sh
