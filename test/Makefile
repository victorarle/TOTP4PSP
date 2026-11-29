# Host build of totp.c for tests: make -C test && python3 test/run.py
HMAC = ../hmac-sha1/src
# The headers are prerequisites too: a change in one of them must build the program again
host: host.c ../totp.c ../sha2.c ../base32/base32.c $(HMAC)/sha/sha1.c ../totp.h ../sha2.h
	cc -g -O0 -Wall -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	   -I.. -I$(HMAC) -o $@ $(filter %.c,$^) -lm
