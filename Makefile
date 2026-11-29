TARGET = totp_4_psp
# One list: test/preview.sh builds with a FONT_OBJS of its own
CORE_OBJS = main.o totp.o sha2.o ./hmac-sha1/src/sha/sha1.o ./base32/base32.o ./common/callback.o
FONT_OBJS = ./intrafont031g/libccc.o ./intrafont031g/intraFont.o \
		./intrafont031g/libraries/graphics.o ./intrafont031g/libraries/framebuffer.o
OBJS = $(CORE_OBJS) $(FONT_OBJS)

INCDIR = hmac-sha1/src
CFLAGS = -O0 -g -Wall
CXXFLAGS = $(CFLAGS) -fno-exceptions -fno-rtti
ASFLAGS = $(CFLAGS)
# SHA-1 alone is optimised (the HMAC around it is totp.c's own): unlocking an encrypted key file runs it tens of thousands of times,
# and the faster it is, the more iterations fit in the same wait. The self-test at start checks it.
./hmac-sha1/src/sha/sha1.o: CFLAGS += -O2 -fno-strict-aliasing

LIBDIR =
LIBS = -lpspgum -lpspgu -lpng -lz -lm -lpsputility -lpsppower
LDFLAGS = 

EXTRA_TARGETS = EBOOT.PBP
PSP_EBOOT_TITLE = TOTP 4 PSP v0.5.0
PSP_EBOOT_ICON = ICON0.PNG

PSPSDK=$(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak