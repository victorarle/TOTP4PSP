#include <pspkernel.h>
#include <pspdebug.h>
#include <pspdisplay.h>
#include <psputils.h>
#include <pspctrl.h>
#include <pspgu.h>
#include <psputility.h>
#include <psppower.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include "base32/base32.h"
#include "totp.h"
#include "common/callback.h"
#include "digits.h"

#include "intrafont031g/libraries/graphics.h"
#include "intrafont031g/intraFont.h"

#define VERS 1 // version
#define REVS 0 // revision
#define VERSION "0.5.1" // shown in the footer; keep in sync with PSP_EBOOT_TITLE in the Makefile

PSP_MODULE_INFO("TOTP", PSP_MODULE_USER, VERS, REVS);
PSP_MAIN_THREAD_ATTR(PSP_THREAD_ATTR_USER);
// Memory the heap leaves alone: the system's on-screen keyboard loads its modules into it
PSP_HEAP_THRESHOLD_SIZE_KB(4096);

#define printf pspDebugScreenPrintf

enum ALGTYPE
{
    SHA1,
    SHA256,
    SHA512
};


char otpfile[] = "ms0:/PSP/COMMON/OTPAUTH_KEYS";
// The same keys encrypted with a password (tools/otpauth_enc.py). If it exists it is the only
// file read, and the password is asked for with the system's on-screen keyboard.
char encfile[] = "ms0:/PSP/COMMON/OTPAUTH_KEYS.ENC";

enum LOCK
{
    LOCK_NONE,      // no encrypted file: the plain one is read, as ever
    LOCK_INVALID,   // the encrypted file is not one
    LOCK_ASK,       // the keyboard is to be opened
    LOCK_TYPING,    // the keyboard is on screen
    LOCK_DERIVE,    // a password was typed: "Unlocking..." is shown, then the key is derived
    LOCK_LOCKED,    // cancelled, or the password was wrong
    LOCK_OPEN       // the keys came from the encrypted file
};

// ---- Screen layout (480x272) ----
// Font scales are for the PSP's own flash0 fonts; the place to tune how the text looks on the device.
// The codes do not use them: they come from digits.h, drawn 1:1.
#define NAME_SCALE     1.0f   // name of the selected key (ltn0)
#define NB_SCALE       0.9f   // names of the neighbour keys (ltn0)
#define SMALL_SCALE    0.9f   // header and footer (ltn8)

#define MARGIN   24           // left and right text margin
#define LIST_Y   36           // top of the list: SLOTS keys, the selected one in the glass band
#define BAND_H   80           // height of the band
#define ROW_H    30           // height of every other row
#define SLOTS    5            // keys on screen
#define LIST_H   (BAND_H + (SLOTS - 1) * ROW_H)

// Changing the selection slides the band and the rows instead of jumping: each frame closes
// this fraction of the distance left (60 frames a second; 0.25 settles in about a quarter second)
#define ANIM_RATE 0.25f
#define FOOT_Y   250          // footer bar

// Countdown ring, at the right end of the band
#define RING_X        422
#define RING_IN       22
#define RING_OUT      28
#define LAST_SECONDS  5       // the ring turns amber when this few seconds are left (a third of the period, if that is less)
#define RING_STEPS    64      // straight pieces in the full circle
#define RING_TIP      0.08f   // the end of the arc fades out over this many radians (2 px)
#define AMBER_FADE    0.4f    // seconds the ring takes to turn amber

// The analog stick counts as Up or Down past this distance from its centre (0-127): a worn
// stick drifts, so not much less
#define STICK_DEADZONE 64

// Holding Up or Down repeats the step: after REPEAT_DELAY frames, then every REPEAT_EVERY frames (60 frames a second)
#define REPEAT_DELAY  24
#define REPEAT_EVERY  7

// With an encrypted key file, the keys are locked again when the clock moves by more than this
// many seconds between two frames: the PSP was asleep in between
#define RELOCK_GAP 3

// A PSP whose clock was reset shows a date years in the past, and every code is wrong with it.
// No date before this program existed can be right: the footer flags it.
#define CLOCK_PLAUSIBLE 1735689600   // 2025-01-01 00:00 UTC

// Colours are 0xAABBGGRR
#define RGBA(r, g, b, a) ((unsigned int)(a) << 24 | (unsigned int)(b) << 16 | (unsigned int)(g) << 8 | (unsigned int)(r))
#define WHITE_A(a)  RGBA(255, 255, 255, a)
#define BLACK_A(a)  RGBA(0, 0, 0, a)
#define AMBER       RGBA(255, 210, 122, 255)
// Text shadow, off. The fonts carry shadow glyphs (BLACK_A(115) would be a soft drop shadow), but
// with PPSSPP's fonts they come out as black bars across the screen, and they are untried on a PSP.
#define SHADOW      0U

typedef struct
{
    unsigned int color;
    float x, y, z;
} Vertex;

#define VERTEX_FORMAT (GU_COLOR_8888 | GU_VERTEX_32BITF | GU_TRANSFORM_2D)

// Rectangle with a vertical gradient from `top` to `bottom`, alpha blended
static void
fillRect(float x, float y, float w, float h, unsigned int top, unsigned int bottom)
{
    Vertex *v = (Vertex *)sceGuGetMemory(4 * sizeof(Vertex));
    v[0] = (Vertex){top, x, y, 0};
    v[1] = (Vertex){top, x + w, y, 0};
    v[2] = (Vertex){bottom, x, y + h, 0};
    v[3] = (Vertex){bottom, x + w, y + h, 0};
    sceGuDrawArray(GU_TRIANGLE_STRIP, VERTEX_FORMAT, 4, 0, v);
}

// Part of a ring, clockwise from 12 o'clock, covering `frac` of the circle.
// The colour runs from `inner` at radius r_in to `outer` at r_out; r_in 0 gives a disc.
// The last `tip` radians fade out: the end of the arc moves a fraction of a pixel per frame, and
// a hard end would be seen jumping from pixel to pixel. The vertices sit at fixed angles (only
// the last ones follow the end), so the edge of the ring does not shimmer as the arc shrinks.
static void
fillRing(float cx, float cy, float r_in, float r_out, float frac, float tip, unsigned int inner, unsigned int outer)
{
    const float step = 2 * GU_PI / RING_STEPS;
    float end = 2 * GU_PI * frac;
    float solid = end > tip ? end - tip : 0;
    int n = (int)ceilf(solid / step);
    int count = n + 1 + (tip > 0 ? 1 : 0);
    int i;
    Vertex *v = (Vertex *)sceGuGetMemory(2 * count * sizeof(Vertex));
    for (i = 0; i < count; i++)
    {
        int fade = i > n;
        float a = fade ? end : fminf(i * step, solid);
        float s = sinf(a), c = -cosf(a);
        v[2 * i] = (Vertex){fade ? outer & 0x00FFFFFF : outer, cx + r_out * s, cy + r_out * c, 0};
        v[2 * i + 1] = (Vertex){fade ? inner & 0x00FFFFFF : inner, cx + r_in * s, cy + r_in * c, 0};
    }
    sceGuDrawArray(GU_TRIANGLE_STRIP, VERTEX_FORMAT, 2 * count, 0, v);
}

// The countdown ring: a dark track with `frac` of it lit, shrinking towards 12 o'clock.
// The GU does not smooth edges, so each ring gets a 1 px rim that fades out.
static void
drawRing(float cy, float frac, unsigned int color)
{
    const unsigned int colors[2] = {BLACK_A(77), color};
    const float fracs[2] = {1.0f, frac};
    const float tips[2] = {0, RING_TIP};
    int i;
    for (i = 0; i < 2; i++)
    {
        unsigned int clear = colors[i] & 0x00FFFFFF;
        fillRing(RING_X, cy, RING_IN - 1, RING_IN, fracs[i], tips[i], clear, colors[i]);
        fillRing(RING_X, cy, RING_IN, RING_OUT, fracs[i], tips[i], colors[i], colors[i]);
        fillRing(RING_X, cy, RING_OUT, RING_OUT + 1, fracs[i], tips[i], colors[i], clear);
    }
}

// Colour `t` of the way from `a` to `b`, channel by channel
static unsigned int
mixColor(unsigned int a, unsigned int b, float t)
{
    unsigned int out = 0;
    int shift;
    for (shift = 0; shift < 32; shift += 8)
    {
        int ca = (a >> shift) & 0xff, cb = (b >> shift) & 0xff;
        out |= (unsigned int)(ca + (cb - ca) * t + 0.5f) << shift;
    }
    return out;
}

// Digits drawn from a texture in digits.h, pixel for pixel: intraFont only has the PSP's small
// bitmap fonts, and scaled up for the large code they turn blurry
typedef struct
{
    const unsigned char *texture;
    int texW, texH, stride, cellW, cellH, baseline, height;
} DigitSet;

static const DigitSet largeDigits = {digits_large, DIGITS_LARGE_TEX_W, DIGITS_LARGE_TEX_H, DIGITS_LARGE_STRIDE,
                                     DIGITS_LARGE_CELL_W, DIGITS_LARGE_CELL_H, DIGITS_LARGE_BASELINE, DIGITS_LARGE_HEIGHT};
static const DigitSet smallDigits = {digits_small, DIGITS_SMALL_TEX_W, DIGITS_SMALL_TEX_H, DIGITS_SMALL_STRIDE,
                                     DIGITS_SMALL_CELL_W, DIGITS_SMALL_CELL_H, DIGITS_SMALL_BASELINE, DIGITS_SMALL_HEIGHT};

// 4-bit coverage to white with that much alpha; the vertex colour tints it
static unsigned int __attribute__((aligned(16))) digitClut[16];

// Width of `text` in pixels: every character of DIGITS_CHARS takes a cell, a space half a cell
static int
digitsWidth(const DigitSet *set, const char *text)
{
    int w = 0;
    for (; *text; text++)
        w += (*text == ' ') ? set->cellW / 2 : set->cellW;
    return w;
}

// Draws `text` with the top left corner of its first cell at (x, y)
static void
drawDigits(const DigitSet *set, int x, int y, const char *text, unsigned int color)
{
    typedef struct
    {
        float u, v;
        unsigned int color;
        float x, y, z;
    } TexVertex;

    TexVertex *v = (TexVertex *)sceGuGetMemory(2 * strlen(text) * sizeof(TexVertex));
    int n = 0;
    for (; *text; text++)
    {
        const char *found = strchr(DIGITS_CHARS, *text);
        if (*text != ' ' && found != NULL)
        {
            float u = (found - DIGITS_CHARS) * set->cellW;
            v[n++] = (TexVertex){u, 0, color, x, y, 0};
            v[n++] = (TexVertex){u + set->cellW, set->cellH, color, x + set->cellW, y + set->cellH, 0};
        }
        x += (*text == ' ') ? set->cellW / 2 : set->cellW;
    }

    sceGuEnable(GU_TEXTURE_2D);
    sceGuDisable(GU_DEPTH_TEST);
    sceGuClutMode(GU_PSM_8888, 0, 0xff, 0);
    sceGuClutLoad(2, digitClut);
    sceGuTexMode(GU_PSM_T4, 0, 0, 0);
    sceGuTexImage(0, set->texW, set->texH, set->stride, set->texture);
    sceGuTexFunc(GU_TFX_MODULATE, GU_TCC_RGBA);
    sceGuTexFilter(GU_NEAREST, GU_NEAREST);
    sceGuTexWrap(GU_CLAMP, GU_CLAMP);
    sceGuDrawArray(GU_SPRITES, GU_TEXTURE_32BITF | GU_COLOR_8888 | GU_VERTEX_32BITF | GU_TRANSFORM_2D, n, 0, v);
}

// Everything behind the text: backdrop, glass band at `bandY`, footer bar
static void
drawBackdrop(float bandY)
{
    const unsigned int top = RGBA(0x05, 0x28, 0x3a, 255);
    const unsigned int mid = RGBA(0x0c, 0x62, 0x73, 255);
    const unsigned int low = RGBA(0x4f, 0xbc, 0xab, 255);

    // intraFont turns these back on whenever it prints
    sceGuDisable(GU_TEXTURE_2D);
    sceGuDisable(GU_DEPTH_TEST);
    sceGuDisable(GU_CULL_FACE);

    fillRect(0, 0, 480, 170, top, mid);
    fillRect(0, 170, 480, 102, mid, low);
    // Soft glow rising from the lower left
    fillRing(90, 260, 0, 210, 1.0f, 0, RGBA(150, 255, 220, 56), RGBA(150, 255, 220, 0));

    // Glass band: brighter upper half, a light edge above and a faint one below
    fillRect(0, bandY, 480, BAND_H / 2, WHITE_A(92), WHITE_A(43));
    fillRect(0, bandY + BAND_H / 2, 480, BAND_H / 2, WHITE_A(26), WHITE_A(26));
    fillRect(0, bandY, 480, 1, WHITE_A(115), WHITE_A(115));
    fillRect(0, bandY + BAND_H - 1, 480, 1, WHITE_A(46), WHITE_A(46));

    fillRect(0, FOOT_Y, 480, 272 - FOOT_Y, BLACK_A(77), BLACK_A(77));
    fillRect(0, FOOT_Y, 480, 1, WHITE_A(56), WHITE_A(56));
}

// ---- Password entry: the system's on-screen keyboard (psputility_osk.h) ----
// The dialog does not take over the screen: each frame, after this program's own drawing is
// finished and synced, sceUtilityOskUpdate() draws the keyboard on top (see the main loop).
#define PASSWORD_MAX 64
// Clock for the key derivation, in MHz (the bus runs at half of it): 333 is the most a PSP has
#define DERIVE_MHZ 333
// Letters, digits and symbols only: the password is ASCII. (The PSPSDK sample passes 0, everything.)
#define OSK_INPUT (PSP_UTILITY_OSK_INPUTTYPE_LATIN_DIGIT | PSP_UTILITY_OSK_INPUTTYPE_LATIN_SYMBOL \
                 | PSP_UTILITY_OSK_INPUTTYPE_LATIN_LOWERCASE | PSP_UTILITY_OSK_INPUTTYPE_LATIN_UPPERCASE)

static unsigned short oskOut[PASSWORD_MAX + 1];   // one 16-bit unit per character
static SceUtilityOskData oskData;
static SceUtilityOskParams oskParams;

// Opens the keyboard; < 0 on error. Filled in as in the PSPSDK sample (samples/utility/osk).
static int
oskStart(void)
{
    static unsigned short desc[32], empty[1];
    const char *text = "TOTP4PSP password";
    int i;
    for (i = 0; text[i] != '\0'; i++) desc[i] = text[i];
    memset(oskOut, 0, sizeof(oskOut));
    memset(&oskData, 0, sizeof(oskData));
    oskData.language = PSP_UTILITY_OSK_LANGUAGE_DEFAULT;
    oskData.lines = 1;
    oskData.unk_24 = 1;
    oskData.inputtype = OSK_INPUT;
    oskData.desc = desc;
    oskData.intext = empty;
    oskData.outtextlength = PASSWORD_MAX + 1;
    oskData.outtextlimit = PASSWORD_MAX;
    oskData.outtext = oskOut;
    memset(&oskParams, 0, sizeof(oskParams));
    oskParams.base.size = sizeof(oskParams);
    sceUtilityGetSystemParamInt(PSP_SYSTEMPARAM_ID_INT_LANGUAGE, &oskParams.base.language);
    sceUtilityGetSystemParamInt(PSP_SYSTEMPARAM_ID_INT_BUTTON_SWAP, &oskParams.base.buttonSwap);
    oskParams.base.graphicsThread = 17;
    oskParams.base.accessThread = 19;
    oskParams.base.fontThread = 18;
    oskParams.base.soundThread = 16;
    oskParams.datacount = 1;
    oskParams.data = &oskData;
    return sceUtilityOskInitStart(&oskParams);
}

// What was typed, as ASCII in `out` (PASSWORD_MAX + 1 bytes), once the keyboard has closed.
// 1: a password; 0: cancelled or nothing typed; -1: it has a character that no password has.
static int
oskText(char *out)
{
    int i, result = 1;
    if (oskData.result == PSP_UTILITY_OSK_RESULT_CANCELLED || oskOut[0] == 0)
        result = 0;
    for (i = 0; result == 1 && i < PASSWORD_MAX && oskOut[i] != 0; i++)
    {
        if (oskOut[i] < 32 || oskOut[i] > 126) result = -1;
        out[i] = (char)oskOut[i];
    }
    out[result == 1 ? i : 0] = '\0';
    if (result != 1)
        totp_wipe(out, PASSWORD_MAX + 1);   // what was copied before the character that no password has
    totp_wipe(oskOut, sizeof(oskOut));
    return result;
}

// The drawing state this program relies on, as initGraphics() sets it: the keyboard draws
// with the same graphics engine and may leave it changed
static void
restoreGuState(void)
{
    sceGuOffset(2048 - (SCREEN_WIDTH / 2), 2048 - (SCREEN_HEIGHT / 2));
    sceGuViewport(2048, 2048, SCREEN_WIDTH, SCREEN_HEIGHT);
    sceGuDepthRange(0xc350, 0x2710);
    sceGuScissor(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
    sceGuEnable(GU_SCISSOR_TEST);
    sceGuAlphaFunc(GU_GREATER, 0, 0xff);
    sceGuEnable(GU_ALPHA_TEST);
    sceGuDepthFunc(GU_GEQUAL);
    sceGuFrontFace(GU_CW);
    sceGuShadeModel(GU_SMOOTH);
    sceGuEnable(GU_CLIP_PLANES);
    sceGuAmbientColor(0xffffffff);
    sceGuEnable(GU_BLEND);
    sceGuBlendFunc(GU_ADD, GU_SRC_ALPHA, GU_ONE_MINUS_SRC_ALPHA, 0, 0);
}

// Set when the PSP goes to sleep or wakes up: the keys of an encrypted file are locked again.
// (The jump of the clock, RELOCK_GAP, tells the same; neither was seen working before a PSP ran this.)
static volatile int powerEvent = 0;

static int
powerCallback(int unknown, int flags, void *common)
{
    if (flags & (PSP_POWER_CB_SUSPENDING | PSP_POWER_CB_RESUME_COMPLETE)) powerEvent = 1;
    return 0;
}

static int
powerThread(SceSize args, void *argp)
{
    int id = sceKernelCreateCallback("Power Callback", powerCallback, NULL);
    if (id >= 0) scePowerRegisterCallback(0, id);
    sceKernelSleepThreadCB();
    return 0;
}

#ifdef UI_PREVIEW
// Build with CC="psp-gcc -DUI_PREVIEW" to look at the screen in an emulator (see the README):
// the fonts are read from ms0:/font and may be missing (shapes only, no text), a fixed
// sequence of button presses is played, and the screen is saved to
// ms0:/totp4psp-preview-N.png once a second.
#define FONT_DIR "ms0:/font"
static void
previewInput(int frame, SceCtrlData *pad)
{
    pad->Buttons = 0;
    pad->Ly = 128;
    if (frame == 60) pad->Buttons = PSP_CTRL_DOWN;                    // one press
    if (frame >= 120 && frame < 240) pad->Buttons = PSP_CTRL_DOWN;    // held: runs to the last key
    if (frame >= 300 && frame < 330) pad->Ly = 0;                     // stick up a little: a few keys back
    if (frame == 90) pad->Buttons = PSP_CTRL_CROSS;                   // locked screen: try again
    if (frame == 400) pad->Buttons = PSP_CTRL_TRIANGLE;               // lock again
    if (frame == 450) pad->Buttons = PSP_CTRL_CROSS;                  // and unlock
}
// No keyboard here (the played button presses would not reach it): with an encrypted key
// file, a wrong password is "typed" first and this one, the one test/preview.sh uses, after it
#define PREVIEW_PASSWORD "correct horse battery"
#else
#define FONT_DIR "flash0:/font"
#endif

// The time step the ring and the codes go by for a key: its own, or the usual one for a key
// that is not supported (its period may be 0) and shows no code anyway
static int
periodOf(const struct OTPKey *key)
{
    return totp_supported(key) ? key->period : TOTP_PERIOD;
}

// A code as it is shown, in two groups: "123 456", "1234 567", "1234 5678"; a key that is not
// supported comes as "------" and shows "--- ---"
#define SHOWN_SIZE (TOTP_CODE_SIZE + 1)
static void
groupCode(const char *raw, char out[SHOWN_SIZE])
{
    int first = (strlen(raw) + 1) / 2;
    snprintf(out, SHOWN_SIZE, "%.*s %s", first, raw, raw + first);
}

// Height of row `i` while the band is at row `sel`. During the slide `sel` falls between two
// rows, and the band's extra height is shared between them.
static float
rowHeight(int i, float sel)
{
    float w = 1 - fabsf(i - sel);
    return ROW_H + (BAND_H - ROW_H) * (w > 0 ? w : 0);
}

// Distance from the top of row 0 down to position `x`, a row number that may fall between rows
static float
rowTop(float x, float sel)
{
    int i, whole = (int)floorf(x);
    float y = 0;
    for (i = 0; i < whole; i++) y += rowHeight(i, sel);
    return y + (x - whole) * rowHeight(whole, sel);
}

int
main(int argc, char **argv)
{
    pspDebugScreenInit(); 
    setupExitCallback();
    int powerThreadID = sceKernelCreateThread("Power Callback Thread", powerThread, 0x11, 0xFA0, PSP_THREAD_ATTR_USER, 0);
    if (powerThreadID >= 0) sceKernelStartThread(powerThreadID, 0, 0);
    intraFontInit();

    SceCtrlData buttonInput;
    sceCtrlSetSamplingCycle(0);
	sceCtrlSetSamplingMode(PSP_CTRL_MODE_ANALOG);
    
    // Load the fonts in use: sans-serif large regular (0), small regular (8)
    intraFont* ltn[16] = {0};
    char file[40];
    int i;
    for (i = 0; i <= 8; i += 8) {
        sprintf(file,FONT_DIR "/ltn%d.pgf",i);
        ltn[i] = intraFontLoad(file,INTRAFONT_CACHE_ALL);
    }

#ifndef UI_PREVIEW
    if(!ltn[0] || !ltn[8]) sceKernelExitGame();
#endif
    // Account names are UTF-8 once their %XX escapes are decoded ("Caf%C3%A9")
    intraFontSetEncoding(ltn[0], INTRAFONT_STRING_UTF8);

    // Demo mode: L and R held down while the program starts. It lists made-up keys on the public
    // RFC 6238 seed, one of each kind (python3 test/demo.py gives the same codes), and reads no key
    // file at all: for seeing a kind of key on a PSP without a real one.
    int demo = 0;
#if defined(UI_DEMO)
    demo = 1;
#elif !defined(UI_PREVIEW)
    for (i = 0; i < 4; i++) sceCtrlReadBufferPositive(&buttonInput, 1);   // the first samples can be empty
    demo = (buttonInput.Buttons & (PSP_CTRL_LTRIGGER | PSP_CTRL_RTRIGGER)) == (PSP_CTRL_LTRIGGER | PSP_CTRL_RTRIGGER);
#endif

    printf("Reading OTPauth keys...");
    // An encrypted key file, if there is one, is the only one read: the plain one is ignored then
    size_t encLen = 0;
    uint8_t *encData = demo ? NULL : enc_load(encfile, &encLen);
    int lock = encData == NULL ? LOCK_NONE : enc_check(encData, encLen) == ENC_OK ? LOCK_ASK : LOCK_INVALID;
    struct OTPKey *head = demo ? totp_demo() : lock == LOCK_NONE ? readOTPFile(otpfile) : NULL;
    // The plain key file still on the card next to the encrypted one: the footer says so, because
    // until it is gone the encrypted one protects nothing
    int plainPresent = 0;
    if (lock != LOCK_NONE)
    {
        FILE *plain = fopen(otpfile, "r");
        plainPresent = plain != NULL;
        if (plain != NULL) fclose(plain);
    }
    time_t lastNow = 0;                // the clock at the last frame; 0: not to be compared
    char password[PASSWORD_MAX + 1] = "";
    char lockError[48] = "";           // why it is still locked, if the last try failed
    char lockCost[48] = "";            // what that try cost: "12000 iterations, 1.90 s at 333 MHz"
    int unlockingShown = 0;            // a frame saying "Unlocking..." is on screen
    int confirmHeld = 0;               // X or O was down in the last frame
    int guChanged = 0;                 // the keyboard was on screen: set the drawing state again
    // A build that gets the RFC 6238 vectors wrong would show wrong codes that look right: show none
    int selftestOK = totp_selftest();
    // The time zone and daylight saving settings the PSP takes off its local time to get UTC
    char zone[24] = "";
    int zoneMinutes, dst;
    if (sceUtilityGetSystemParamInt(PSP_SYSTEMPARAM_ID_INT_TIMEZONE, &zoneMinutes) >= 0
        && sceUtilityGetSystemParamInt(PSP_SYSTEMPARAM_ID_INT_DAYLIGHTSAVINGS, &dst) >= 0)
        totp_zone(zoneMinutes, dst, zone, sizeof(zone));

    int selected = 0;                  // index of the key in the band
    float shownSelected = 0;           // the band as drawn: slides towards `selected`
    float shownFirst = 0;              // the top row as drawn: slides towards the first key on screen
    int heldDir = 0;                   // -1 Up, 1 Down, 0 neither
    int heldFrames = 0;                // frames heldDir has lasted
    float nameX = MARGIN;              // intraFont keeps the scroll state of a long name in here
    // The keys by number, and their codes ("123 456"), each computed again when its time step changes.
    // Filled in the loop: with an encrypted key file the keys only come once it is unlocked.
    struct OTPKey **keys = NULL;
    char (*codes)[SHOWN_SIZE] = NULL;
    time_t ringNow = 0;                // the second the ring last saw
    SceInt64 secondStart = -1;         // system time, in microseconds, when it began
    float shownLeft = -1;              // part of the period left as the ring draws it: slides towards the real value
    float shownAmber = 0;              // 0 white, 1 amber
    int battery = -1, batteryLow = 0;  // charge in percent, read once a second; -1: none or unknown
    time_t batteryAt = -1;
    char nextCode[SHOWN_SIZE] = "";    // the selected key's next code, in the last seconds of the current one
    char label[2 * TOTP_NAME_MAX + 4]; // the selected key's label: here and not in the loop, to be wiped on locking
    struct OTPKey *key;
    time_t codesAt = 0;                // the second the codes were last looked at
    int codesValid = 0;
    for (i = 0; i < 16; i++) digitClut[i] = WHITE_A(i * 17);
    sceKernelDcacheWritebackAll();     // the GE reads the textures and the palette from memory
    initGraphics();

    while (isRunning())
    {
        // Must be called before any of the intraFont functions
        guStart();
        // While the keyboard is up it draws after every frame of ours, and once more as it closes
        if (guChanged || lock == LOCK_TYPING)
        {
            restoreGuState();
            guChanged = 0;
        }
        if (keys == NULL)
        {
            keys = calloc(num_otp_keys + 1, sizeof(*keys));
            codes = calloc(num_otp_keys + 1, sizeof(*codes));
            if (keys == NULL || codes == NULL) sceKernelExitGame();
            for (i = 0, key = head; key != NULL; key = key->next) keys[i++] = key;
            codesValid = 0;
        }

        time_t now = 0;
        sceKernelLibcTime(&now);

        // Up/Down or the analog stick move the selection: one key per push, more while held
        sceCtrlPeekBufferPositive(&buttonInput, 1);
#ifdef UI_PREVIEW
        static int frame = 0;
        previewInput(frame++, &buttonInput);
#endif
        // Locked: X or O opens the keyboard again (whichever of them confirms on this PSP)
        int confirm = (buttonInput.Buttons & (PSP_CTRL_CROSS | PSP_CTRL_CIRCLE)) != 0;
        if (lock == LOCK_LOCKED && confirm && !confirmHeld) lock = LOCK_ASK;
        confirmHeld = confirm;
        // Unlocked: Triangle locks again, and so does the PSP having been asleep. The keys are
        // wiped; the encrypted file is still in memory, so the card is not read again.
        int slept = powerEvent || (lastNow != 0 && (now < lastNow || now - lastNow > RELOCK_GAP));
        powerEvent = 0;
        lastNow = now;
        if (lock == LOCK_OPEN && (slept || (buttonInput.Buttons & PSP_CTRL_TRIANGLE)))
        {
            if (codes != NULL)
                totp_wipe(codes, (num_otp_keys + 1) * sizeof(*codes));   // before totp_free() resets the count
            totp_wipe(label, sizeof(label));
            totp_wipe(nextCode, sizeof(nextCode));
            totp_free(head);
            head = NULL;
            free(keys);
            free(codes);
            keys = NULL;               // listed again, empty, at the next frame
            codes = NULL;
            totp_wipe_stack();
            selected = 0;
            shownSelected = shownFirst = 0;
            nameX = MARGIN;
            lock = LOCK_LOCKED;
        }
        if (lock == LOCK_ASK)
        {
            lockError[0] = lockCost[0] = '\0';
#ifdef UI_PREVIEW
            static int tries = 0;
            strcpy(password, tries++ == 0 ? "not the password" : PREVIEW_PASSWORD);
            lock = LOCK_DERIVE;
#else
            int started = oskStart();
            lock = LOCK_TYPING;
            if (started < 0)
            {
                snprintf(lockError, sizeof(lockError), "Keyboard failed: 0x%08X", (unsigned int)started);
                lock = LOCK_LOCKED;
            }
#endif
        }

        int down = (buttonInput.Buttons & PSP_CTRL_DOWN) || buttonInput.Ly > 128 + STICK_DEADZONE;
        int up = (buttonInput.Buttons & PSP_CTRL_UP) || buttonInput.Ly < 128 - STICK_DEADZONE;
        int dir = down - up;
        heldFrames = (dir == heldDir) ? heldFrames + 1 : 0;
        heldDir = dir;
        int step = 0;
        if (heldFrames == 0 || (heldFrames >= REPEAT_DELAY && (heldFrames - REPEAT_DELAY) % REPEAT_EVERY == 0))
            step = dir;
        if (step != 0 && selected + step >= 0 && selected + step < num_otp_keys)
        {
            selected += step;
            nameX = MARGIN;
        }

        // The ring and the seconds are those of the key in the band, and its period is its own. Worked
        // out here, after the selection moved: a frame with the old key's period would give the new
        // key a next code of the wrong time step.
        int period = head != NULL ? periodOf(keys[selected]) : TOTP_PERIOD;
        int secondsLeft = period - now % period;
        // The last seconds, for the amber: LAST_SECONDS, but at most a third of a short period
        int lastSeconds = period / 3 < LAST_SECONDS ? period / 3 : LAST_SECONDS;

        // The ring moves every frame, not once a second. The fraction of the second is timed
        // with the system's microsecond counter from the frame in which `now` last changed
        // (unknown until the first change: 0), so it is never ahead of `now`.
        SceInt64 tick = sceKernelGetSystemTimeWide();
        if (now != ringNow)
        {
            if (ringNow != 0) secondStart = tick;
            ringNow = now;
        }
        float fraction = secondStart < 0 ? 0 : (tick - secondStart) / 1000000.f;
        if (fraction > 1) fraction = 1;
        float left = secondsLeft - fraction;
        // What is drawn slides towards that, like the list: when a new code starts, or the
        // selection moves to a key with another period, the ring goes there instead of jumping,
        // and it turns amber, and back, gradually
        float amber = (lastSeconds - left) / AMBER_FADE;
        amber = amber < 0 ? 0 : amber > 1 ? 1 : amber;
        if (shownLeft < 0) shownLeft = left / period, shownAmber = amber;
        shownLeft += (left / period - shownLeft) * ANIM_RATE;
        shownAmber += (amber - shownAmber) * ANIM_RATE;
        unsigned int ringColor = mixColor(WHITE_A(255), AMBER, shownAmber);

        // The list shows SLOTS keys from `first` on. The selected key stays in the middle row
        // unless that would leave rows empty at the start or the end of the list: there the
        // band moves up or down instead.
        int first = selected - SLOTS / 2;
        if (first > num_otp_keys - SLOTS) first = num_otp_keys - SLOTS;
        if (first < 0) first = 0;

        // Slide what is drawn towards that
        shownSelected += (selected - shownSelected) * ANIM_RATE;
        shownFirst += (first - shownFirst) * ANIM_RATE;
        if (fabsf(selected - shownSelected) < 0.01f) shownSelected = selected;
        if (fabsf(first - shownFirst) < 0.01f) shownFirst = first;
        // Screen position of the top of row 0
        float listTop = LIST_Y - rowTop(shownFirst, shownSelected);
        float bandY = head != NULL ? listTop + rowTop(shownSelected, shownSelected) : LIST_Y + (SLOTS / 2) * ROW_H;
        float ringY = bandY + BAND_H / 2;

        drawBackdrop(bandY);
        if (head != NULL) drawRing(ringY, shownLeft, ringColor);

        // Header: title and position in the list
        intraFontSetStyle(ltn[8], SMALL_SCALE, WHITE_A(217), SHADOW, 0.f, 0);
        intraFontPrint(ltn[8], MARGIN, 19, "TOTP 4 PSP");
        intraFontSetStyle(ltn[8], SMALL_SCALE, WHITE_A(217), SHADOW, 0.f, INTRAFONT_ALIGN_CENTER);
        intraFontPrint(ltn[8], 240, 19, zone);
        if (!selftestOK)
        {
            intraFontSetStyle(ltn[8], SMALL_SCALE, AMBER, SHADOW, 0.f, INTRAFONT_ALIGN_RIGHT);
            intraFontPrint(ltn[8], 480 - MARGIN, 19, "SELF-TEST FAILED");
        }
        else
        {
            // Battery charge at the right end, amber when low; the position in the list left of it
            float right = 480 - MARGIN;
            if (now != batteryAt)
            {
                battery = scePowerIsBatteryExist() > 0 ? scePowerGetBatteryLifePercent() : -1;
                batteryLow = scePowerIsLowBattery() > 0;
                batteryAt = now;
            }
            if (battery >= 0)
            {
                char charge[16];
                snprintf(charge, sizeof(charge), "%d%%", battery);
                intraFontSetStyle(ltn[8], SMALL_SCALE, batteryLow ? AMBER : WHITE_A(217), SHADOW, 0.f,
                                  INTRAFONT_ALIGN_RIGHT);
                intraFontPrint(ltn[8], right, 19, charge);
                right -= intraFontMeasureText(ltn[8], charge) + 14;
            }
            if (head != NULL)
            {
                intraFontSetStyle(ltn[8], SMALL_SCALE, WHITE_A(217), SHADOW, 0.f, INTRAFONT_ALIGN_RIGHT);
                intraFontPrintf(ltn[8], right, 19, "%d / %d", selected + 1, num_otp_keys);
            }
        }

        // Once a second, the code of every key whose own time step has changed since the last look
        if (!codesValid || now != codesAt)
        {
            for (i = 0; i < num_otp_keys; i++)
            {
                int p = periodOf(keys[i]);
                if (codesValid && now / p == codesAt / p) continue;
                char raw[TOTP_CODE_SIZE] = "------";
                if (selftestOK) totp_at(keys[i], now, raw);
                groupCode(raw, codes[i]);
            }
            codesAt = now;
            codesValid = 1;
        }

        // Next code of the selected key once the ring turns amber (not worth caching: 5 s of one key)
        nextCode[0] = '\0';
        if (selftestOK && head != NULL && secondsLeft <= lastSeconds && totp_supported(keys[selected]))
        {
            char raw[TOTP_CODE_SIZE];
            totp_at(keys[selected], now + period, raw);
            // With 8 digits there is no room left of the ring for two groups: one, then
            if (strlen(raw) < TOTP_MAX_DIGITS) groupCode(raw, nextCode);
            else strcpy(nextCode, raw);
        }

        // Each row blends between the band style (name, large code) and the row style (smaller
        // name, small code at the right) by how much of the band it has. Rows sliding in or out
        // fade with the part of them outside the list.
        int top = (int)floorf(shownFirst);
        for (i = top - 1; i <= top + SLOTS + 1; i++)
        {
            if (i < 0 || i >= num_otp_keys) continue;
            float y = listTop + rowTop(i, shownSelected);
            float h = rowHeight(i, shownSelected);
            float inside = (fminf(y + h, LIST_Y + LIST_H) - fmaxf(y, LIST_Y)) / h;
            if (inside <= 0) continue;
            if (inside > 1) inside = 1;

            float band = (h - ROW_H) / (BAND_H - ROW_H);   // 1 in the band, 0 in a row
            float d = fabsf(i - shownSelected);             // rows next to the band are brighter
            float alpha = (d < 1 ? 255 - 63 * d : d < 2 ? 192 - 64 * (d - 1) : 128) * inside * inside;
            float dim = totp_supported(keys[i]) ? 1.0f : 0.55f;   // "--- ---" is dimmed
            const char *code = codes[i];
            int codeWidth = digitsWidth(&smallDigits, code);

            if (band < 1)
                drawDigits(&smallDigits, 480 - MARGIN - codeWidth, y + 21 - smallDigits.baseline, code,
                           WHITE_A((int)(alpha * dim * (1 - band) * (1 - band))));   // gone before it reaches the ring
            if (band > 0)
            {
                // Cut at the bottom of the row, so the large code opens and closes with it
                int clipTop = (int)fmaxf(y, 0), clipBottom = (int)fminf(y + h, 272);   // sceGuScissor takes a size
                sceGuScissor(0, clipTop, 480, clipBottom - clipTop);
                drawDigits(&largeDigits, MARGIN - 2, y + 33, code, WHITE_A((int)(alpha * dim * band)));
                // The next code, small and amber, on the large code's baseline, left of the ring
                if (i == selected && nextCode[0] != '\0')
                {
                    unsigned int a = (unsigned int)(alpha * band);
                    float baseline = y + 33 + largeDigits.baseline;
                    float right = RING_X - RING_OUT - 12;
                    float left = right - digitsWidth(&smallDigits, nextCode);
                    drawDigits(&smallDigits, left, baseline - smallDigits.baseline, nextCode,
                               (AMBER & 0x00FFFFFF) | a << 24);
                    intraFontSetStyle(ltn[8], SMALL_SCALE, (AMBER & 0x00FFFFFF) | a << 24, SHADOW, 0.f,
                                      INTRAFONT_ALIGN_RIGHT);
                    // The word only where it clears the large code: not with 8 digits
                    if (left - 6 - intraFontMeasureText(ltn[8], "next") >= MARGIN - 2 + digitsWidth(&largeDigits, code) + 6)
                        intraFontPrint(ltn[8], left - 6, baseline, "next");
                }
                sceGuScissor(0, 0, 480, 272);
            }

            // The selected name scrolls if it is too long; any other name is cut at its column
            float width = band >= 0.5f ? RING_X - RING_OUT - 12 - MARGIN : 480 - 2 * MARGIN - codeWidth - 16;
            intraFontSetStyle(ltn[0], NB_SCALE + (NAME_SCALE - NB_SCALE) * band, WHITE_A((int)alpha), SHADOW, 0.f,
                              INTRAFONT_SCROLL_LEFT);
            if (i == selected)
            {
                // With the issuer in front; names are at most TOTP_NAME_MAX bytes, so this is never cut
                totp_label(keys[i], label, sizeof(label));
                nameX = intraFontPrintColumn(ltn[0], nameX, y + 21 + 2 * band, width, label);
            }
            else
                intraFontPrintColumn(ltn[0], MARGIN, y + 21 + 2 * band, width, keys[i]->name);
        }

        // Seconds left, inside the ring
        if (head != NULL)
        {
            char secs[4];
            snprintf(secs, sizeof(secs), "%d", secondsLeft);
            drawDigits(&smallDigits, RING_X - digitsWidth(&smallDigits, secs) / 2,
                       ringY - smallDigits.baseline + smallDigits.height / 2, secs, ringColor);
        }

        // Tell the user why the list is empty instead of a blank screen
        if (head == NULL && lock != LOCK_TYPING)
        {
            intraFontSetStyle(ltn[0], NB_SCALE, WHITE_A(255), SHADOW, 0.f, 0);
            if (lock == LOCK_INVALID)
            {
                intraFontPrint(ltn[0], MARGIN, bandY + 34, "Not a valid encrypted key file:");
                intraFontPrint(ltn[0], MARGIN, bandY + 58, encfile);
            }
            else if (lock == LOCK_DERIVE)
            {
                intraFontPrint(ltn[0], MARGIN, bandY + 46, "Unlocking...");
                unlockingShown = 1;
            }
            else if (lock == LOCK_LOCKED)
            {
                // The password is not known to be wrong: a damaged file fails the same check
                intraFontPrint(ltn[0], MARGIN, bandY + 34, "Locked");
                intraFontSetStyle(ltn[0], NB_SCALE, AMBER, SHADOW, 0.f, 0);
                intraFontPrint(ltn[0], MARGIN, bandY + 58, lockError);
                intraFontSetStyle(ltn[8], SMALL_SCALE, WHITE_A(217), SHADOW, 0.f, 0);
                intraFontPrint(ltn[8], MARGIN, bandY + BAND_H + 22, lockCost);
                intraFontSetStyle(ltn[0], NB_SCALE, WHITE_A(255), SHADOW, 0.f, 0);
                intraFontPrint(ltn[0], MARGIN, bandY + BAND_H + 50,
                               lockError[0] != '\0' ? "Press X or O to try again" : "Press X or O to enter the password");
            }
            else if (lock != LOCK_ASK)
            {
                intraFontPrint(ltn[0], MARGIN, bandY + 34, "No keys found in");
                intraFontPrint(ltn[0], MARGIN, bandY + 58, lock == LOCK_OPEN ? encfile : otpfile);
            }
        }

        // Footer: the UTC time in use, to compare with a trusted clock; skipped lines; the version
        char clock[48];
        char skipmsg[80] = "";
        totp_clock(now, clock, sizeof(clock));
        // "ENC": the keys on screen came from the encrypted file
        // "DEMO": the keys on screen are the made-up ones
        const char *version = demo ? "DEMO  v" VERSION : lock == LOCK_OPEN ? "ENC  v" VERSION : "v" VERSION;
        int clockWrong = now < CLOCK_PLAUSIBLE;
        if (clockWrong) strcat(clock, "  clock not set?");
        if (num_skipped_lines > 0)
            sprintf(skipmsg, "%d line(s) skipped", num_skipped_lines);
        if (plainPresent)
            strcat(skipmsg, skipmsg[0] != '\0' ? ", plain file present" : "plain key file present");
        // Shrink the font if the three parts would not fit side by side
        float footScale = SMALL_SCALE;
        const float gap = 14;
        intraFontSetStyle(ltn[8], footScale, WHITE_A(255), SHADOW, 0.f, 0);
        float footWidth = intraFontMeasureText(ltn[8], clock) + gap + intraFontMeasureText(ltn[8], skipmsg)
                        + gap + intraFontMeasureText(ltn[8], version);
        float maxWidth = 480 - 2 * MARGIN;
        if (footWidth > maxWidth) footScale *= maxWidth / footWidth;
        intraFontSetStyle(ltn[8], footScale, clockWrong ? AMBER : WHITE_A(255), SHADOW, 0.f, 0);
        float x = intraFontPrint(ltn[8], MARGIN, FOOT_Y + 16, clock);
        intraFontSetStyle(ltn[8], footScale, AMBER, SHADOW, 0.f, 0);
        intraFontPrint(ltn[8], x + gap, FOOT_Y + 16, skipmsg);
        intraFontSetStyle(ltn[8], footScale, demo ? AMBER : WHITE_A(255), SHADOW, 0.f, INTRAFONT_ALIGN_RIGHT);
        intraFontPrint(ltn[8], 480 - MARGIN, FOOT_Y + 16, version);

        // End drawing
        sceGuFinish();
        sceGuSync(0,0);

#ifndef UI_PREVIEW
        // The keyboard draws itself over the finished frame, and tells when it has closed
        if (lock == LOCK_TYPING)
        {
            int status = sceUtilityOskGetStatus();
            if (status == PSP_UTILITY_DIALOG_VISIBLE)
                sceUtilityOskUpdate(1);
            else if (status == PSP_UTILITY_DIALOG_QUIT)
                sceUtilityOskShutdownStart();
            else if (status == PSP_UTILITY_DIALOG_NONE)
            {
                int typed = oskText(password);
                lock = typed == 1 ? LOCK_DERIVE : LOCK_LOCKED;
                if (typed < 0) strcpy(lockError, "Wrong password or damaged file");
                guChanged = 1;
            }
        }
#endif

        // // Swap buffers
        sceDisplayWaitVblankStart();
        flipScreen();

        // With "Unlocking..." on screen: derive the key, which takes a second or two and cannot
        // be interrupted, check the file with it and, if that is right, read the keys out of it
        if (lock == LOCK_DERIVE && unlockingShown)
        {
#ifdef UI_PREVIEW
            saveImage("ms0:/totp4psp-unlocking.png", getVramDisplayBuffer(), SCREEN_WIDTH, SCREEN_HEIGHT, PSP_LINE_SIZE, 0);
#endif
            // A copy is opened: the file itself stays as read, to be opened again after a lock
            uint8_t *text = malloc(encLen);
            if (text == NULL) sceKernelExitGame();
            memcpy(text, encData, encLen);
            // The derivation runs at the PSP's top clock, the rest of the program at the clock
            // it was started with: the faster it runs, the more iterations fit in the same wait
            SceKernelTimeval t0 = {0}, t1 = {0};
            sceKernelLibcGettimeofday(&t0, NULL);
            int cpu = scePowerGetCpuClockFrequencyInt(), bus = scePowerGetBusClockFrequencyInt();
            scePowerSetClockFrequency(DERIVE_MHZ, DERIVE_MHZ, DERIVE_MHZ / 2);
            int mhz = scePowerGetCpuClockFrequencyInt();
            int opened = enc_open(text, encLen, password, strlen(password));
            if (cpu > 0 && bus > 0) scePowerSetClockFrequency(cpu, cpu, bus);
            sceKernelLibcGettimeofday(&t1, NULL);
            totp_wipe(password, sizeof(password));
            unlockingShown = 0;
            lastNow = 0;                   // the clock moved on meanwhile: that is no sleep
            if (opened == ENC_OK)
            {
                head = readOTPText((char *)text + ENC_HEADER, encLen - ENC_HEADER - ENC_TAG);
                free(keys);
                free(codes);
                keys = NULL;               // listed again at the next frame
                lock = LOCK_OPEN;
            }
            else
            {
                // The time taken is what the iteration count is chosen by (see the README)
                strcpy(lockError, "Wrong password or damaged file");
                snprintf(lockCost, sizeof(lockCost), "%lu iterations, %.2f s at %d MHz",
                         (unsigned long)enc_iterations(encData),
                         (t1.tv_sec + t1.tv_usec / 1000000.0) - (t0.tv_sec + t0.tv_usec / 1000000.0),   // unsigned fields
                         mhz);
                lock = LOCK_LOCKED;
            }
            totp_wipe(text, encLen);
            free(text);
            totp_wipe_stack();             // the key derivation leaves the password's SHA-1 blocks on it
        }
#ifdef UI_PREVIEW
        if (frame % 60 == 59 && frame < 600)
        {
            sprintf(file, "ms0:/totp4psp-preview-%d.png", frame / 60);
            saveImage(file, getVramDisplayBuffer(), SCREEN_WIDTH, SCREEN_HEIGHT, PSP_LINE_SIZE, 0);
        }
        // A few frames of the slide after the single press (band moves) and during the hold (rows scroll)
        if ((frame > 60 && frame <= 68) || (frame > 144 && frame <= 152))
        {
            sprintf(file, "ms0:/totp4psp-slide-%03d.png", frame);
            saveImage(file, getVramDisplayBuffer(), SCREEN_WIDTH, SCREEN_HEIGHT, PSP_LINE_SIZE, 0);
        }
#endif
    }

    // Leaving by HOME: nothing of the keys is left for the next program to find
    totp_free(head);
    totp_wipe_stack();
    sceKernelExitGame();

    return 0;
}
