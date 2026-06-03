.PHONY: build clean install run

build:
	CGO_ENABLED=1 CGO_LDFLAGS="-L/opt/homebrew/lib" CGO_CFLAGS="-I/opt/homebrew/include" go build -o hikari_deobfuscator .

clean:
	rm -f hikari_deobfuscator

install: build
	mv hikari_deobfuscator /usr/local/bin/hikari_deobfuscator

run: build
	./hikari_deobfuscator sample.bin
