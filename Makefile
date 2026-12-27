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
	cp Dockerfile sources.sha256 native.c dashboard.h .dockerignore build/
	docker build --platform linux/amd64 -t $(IMAGE) build

.PHONY: test-image
test-image: image
	IMAGE=$(IMAGE) bash tests/image.sh
