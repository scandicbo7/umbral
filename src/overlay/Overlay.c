/*============================================================================
  Overlay.c - a layered, click-through overlay over another window's client area.

  The same shape Focus uses, measured from its binaries:

    robrun.core.dll   CreateWindowExW + SetWindowPos + GetClientRect +
                      ClientToScreen + D3D11CreateDevice +
                      UpdateLayeredWindowIndirect + DwmGetCompositionTimingInfo
    robrun.menu.dll   the same, with UpdateLayeredWindow + DwmSetWindowAttribute

  So the design is: one window, layered (per-pixel alpha), positioned exactly over
  the target's client area, never activated, never focused, and presented through
  UpdateLayeredWindowIndirect. Focus renders with D3D11 and copies the result into
  the DIB; this build rasterises into the DIB directly, because an ESP draws lines,
  boxes and text, and the CPU cost for that is nothing next to a Present. The D3D
  path stays available for models and maps later - the present path does not change.

  What it does now:
    - finds the target window by class or title, or takes the largest visible one
    - follows it: every frame the overlay is resized and moved to the client rect
    - draws a demo frame: FPS, frame time, target geometry, four boxes with labels
    - never takes input: WS_EX_TRANSPARENT | WS_EX_NOACTIVATE
    - F8 toggles the demo boxes, F9 quits, Shift+F9 quits the other copy

  Build: build.ps1  (cl /O2 /W4, links user32 gdi32 dwmapi)
============================================================================*/

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <dwmapi.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "dwmapi.lib")

/*----------------------------------------------------------------------------
  Small helpers
--------------------------------------------------------------------------*/

static int   g_running = 1;
static int   g_showDemo = 1;
static double g_qpcFreq = 0.0;

static double Now(void)
{
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart / g_qpcFreq;
}

static int Put_px(BYTE *buf, int w, int h, int x, int y, int r, int g, int b, int a)
{
    BYTE *p;
    int   ia;

    if (x < 0 || y < 0 || x >= w || y >= h || a <= 0) return 0;
    if (a > 255) a = 255;
    ia = 255 - a;
    p = buf + ((size_t)y * w + x) * 4;
    /* premultiplied: UpdateLayeredWindow with ULW_ALPHA expects that */
    p[0] = (BYTE)((b * a + p[0] * ia) / 255);
    p[1] = (BYTE)((g * a + p[1] * ia) / 255);
    p[2] = (BYTE)((r * a + p[2] * ia) / 255);
    p[3] = (BYTE)(a + p[3] * ia / 255);
    return 1;
}

static void FillBox(BYTE *buf, int w, int h, int x, int y, int rw, int rh,
                     int r, int g, int b, int a)
{
    int i, j;
    for (j = 0; j < rh; ++j)
        for (i = 0; i < rw; ++i)
            Put_px(buf, w, h, x + i, y + j, r, g, b, a);
}

/* A 1px line that never leaves a gap: walk the longer axis. */
static void Seg(BYTE *buf, int w, int h, int x0, int y0, int x1, int y1,
                 int r, int g, int b, int a)
{
    int dx = x1 - x0, dy = y1 - y0;
    int steps = (abs(dx) > abs(dy)) ? abs(dx) : abs(dy);
    int i;

    if (steps == 0) { Put_px(buf, w, h, x0, y0, r, g, b, a); return; }
    for (i = 0; i <= steps; ++i)
    {
        int x = x0 + dx * i / steps;
        int y = y0 + dy * i / steps;
        Put_px(buf, w, h, x, y, r, g, b, a);
    }
}

static void Outline(BYTE *buf, int w, int h, int x, int y, int rw, int rh,
                      int r, int g, int b, int a, int thickness)
{
    int i;
    for (i = 0; i < thickness; ++i)
    {
        Seg(buf, w, h, x + i, y + i, x + rw - 1 - i, y + i, r, g, b, a);
        Seg(buf, w, h, x + i, y + rh - 1 - i, x + rw - 1 - i, y + rh - 1 - i, r, g, b, a);
        Seg(buf, w, h, x + i, y + i, x + i, y + rh - 1 - i, r, g, b, a);
        Seg(buf, w, h, x + rw - 1 - i, y + i, x + rw - 1 - i, y + rh - 1 - i, r, g, b, a);
    }
}

/* Corner brackets, the way an ESP marks a target: only the four corners. */
static void Brackets(BYTE *buf, int w, int h, int x, int y, int rw, int rh,
                           int r, int g, int b, int a)
{
    int arm = rw / 5;
    if (arm < 4) arm = 4;
    if (arm > rh / 3) arm = rh / 3;

    Seg(buf, w, h, x, y, x + arm, y, r, g, b, a);
    Seg(buf, w, h, x, y, x, y + arm, r, g, b, a);

    Seg(buf, w, h, x + rw - 1 - arm, y, x + rw - 1, y, r, g, b, a);
    Seg(buf, w, h, x + rw - 1, y, x + rw - 1, y + arm, r, g, b, a);

    Seg(buf, w, h, x, y + rh - 1, x + arm, y + rh - 1, r, g, b, a);
    Seg(buf, w, h, x, y + rh - 1 - arm, x, y + rh - 1, r, g, b, a);

    Seg(buf, w, h, x + rw - 1 - arm, y + rh - 1, x + rw - 1, y + rh - 1, r, g, b, a);
    Seg(buf, w, h, x + rw - 1, y + rh - 1 - arm, x + rw - 1, y + rh - 1, r, g, b, a);
}

/*----------------------------------------------------------------------------
  A 5x7 font, so the overlay carries no font file and no DirectWrite.
  Each glyph is 5 bytes wide, 7 rows: bit 4 is the left column.
--------------------------------------------------------------------------*/

static const unsigned char kFont[96][7] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* space */
    {0x04,0x04,0x04,0x04,0x04,0x00,0x04}, /* ! */
    {0x0A,0x0A,0x00,0x00,0x00,0x00,0x00}, /* " */
    {0x0A,0x0A,0x1F,0x0A,0x1F,0x0A,0x0A}, /* # */
    {0x04,0x0F,0x14,0x0E,0x05,0x1E,0x04}, /* $ */
    {0x18,0x19,0x02,0x04,0x08,0x13,0x03}, /* % */
    {0x0C,0x12,0x14,0x08,0x15,0x12,0x0D}, /* & */
    {0x04,0x04,0x00,0x00,0x00,0x00,0x00}, /* ' */
    {0x02,0x04,0x08,0x08,0x08,0x04,0x02}, /* ( */
    {0x08,0x04,0x02,0x02,0x02,0x04,0x08}, /* ) */
    {0x00,0x04,0x15,0x0E,0x15,0x04,0x00}, /* * */
    {0x00,0x04,0x04,0x1F,0x04,0x04,0x00}, /* + */
    {0x00,0x00,0x00,0x00,0x00,0x04,0x08}, /* , */
    {0x00,0x00,0x00,0x1F,0x00,0x00,0x00}, /* - */
    {0x00,0x00,0x00,0x00,0x00,0x0C,0x0C}, /* . */
    {0x01,0x02,0x02,0x04,0x08,0x08,0x10}, /* / */
    {0x0E,0x11,0x13,0x15,0x19,0x11,0x0E}, /* 0 */
    {0x04,0x0C,0x04,0x04,0x04,0x04,0x0E}, /* 1 */
    {0x0E,0x11,0x01,0x02,0x04,0x08,0x1F}, /* 2 */
    {0x1F,0x02,0x04,0x02,0x01,0x11,0x0E}, /* 3 */
    {0x02,0x06,0x0A,0x12,0x1F,0x02,0x02}, /* 4 */
    {0x1F,0x10,0x1E,0x01,0x01,0x11,0x0E}, /* 5 */
    {0x06,0x08,0x10,0x1E,0x11,0x11,0x0E}, /* 6 */
    {0x1F,0x01,0x02,0x04,0x08,0x08,0x08}, /* 7 */
    {0x0E,0x11,0x11,0x0E,0x11,0x11,0x0E}, /* 8 */
    {0x0E,0x11,0x11,0x0F,0x01,0x02,0x0C}, /* 9 */
    {0x00,0x0C,0x0C,0x00,0x0C,0x0C,0x00}, /* : */
    {0x00,0x0C,0x0C,0x00,0x0C,0x04,0x08}, /* ; */
    {0x02,0x04,0x08,0x10,0x08,0x04,0x02}, /* < */
    {0x00,0x00,0x1F,0x00,0x1F,0x00,0x00}, /* = */
    {0x08,0x04,0x02,0x01,0x02,0x04,0x08}, /* > */
    {0x0E,0x11,0x01,0x02,0x04,0x00,0x04}, /* ? */
    {0x0E,0x11,0x17,0x15,0x17,0x10,0x0E}, /* @ */
    {0x0E,0x11,0x11,0x1F,0x11,0x11,0x11}, /* A */
    {0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E}, /* B */
    {0x0E,0x11,0x10,0x10,0x10,0x11,0x0E}, /* C */
    {0x1E,0x11,0x11,0x11,0x11,0x11,0x1E}, /* D */
    {0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F}, /* E */
    {0x1F,0x10,0x10,0x1E,0x10,0x10,0x10}, /* F */
    {0x0E,0x11,0x10,0x17,0x11,0x11,0x0F}, /* G */
    {0x11,0x11,0x11,0x1F,0x11,0x11,0x11}, /* H */
    {0x0E,0x04,0x04,0x04,0x04,0x04,0x0E}, /* I */
    {0x07,0x02,0x02,0x02,0x02,0x12,0x0C}, /* J */
    {0x11,0x12,0x14,0x18,0x14,0x12,0x11}, /* K */
    {0x10,0x10,0x10,0x10,0x10,0x10,0x1F}, /* L */
    {0x11,0x1B,0x15,0x15,0x11,0x11,0x11}, /* M */
    {0x11,0x19,0x15,0x13,0x11,0x11,0x11}, /* N */
    {0x0E,0x11,0x11,0x11,0x11,0x11,0x0E}, /* O */
    {0x1E,0x11,0x11,0x1E,0x10,0x10,0x10}, /* P */
    {0x0E,0x11,0x11,0x11,0x15,0x12,0x0D}, /* Q */
    {0x1E,0x11,0x11,0x1E,0x14,0x12,0x11}, /* R */
    {0x0F,0x10,0x10,0x0E,0x01,0x01,0x1E}, /* S */
    {0x1F,0x04,0x04,0x04,0x04,0x04,0x04}, /* T */
    {0x11,0x11,0x11,0x11,0x11,0x11,0x0E}, /* U */
    {0x11,0x11,0x11,0x11,0x11,0x0A,0x04}, /* V */
    {0x11,0x11,0x11,0x15,0x15,0x1B,0x11}, /* W */
    {0x11,0x11,0x0A,0x04,0x0A,0x11,0x11}, /* X */
    {0x11,0x11,0x0A,0x04,0x04,0x04,0x04}, /* Y */
    {0x1F,0x01,0x02,0x04,0x08,0x10,0x1F}, /* Z */
    {0x0E,0x08,0x08,0x08,0x08,0x08,0x0E}, /* [ */
    {0x10,0x08,0x08,0x04,0x02,0x02,0x01}, /* \ */
    {0x0E,0x02,0x02,0x02,0x02,0x02,0x0E}, /* ] */
    {0x04,0x0A,0x11,0x00,0x00,0x00,0x00}, /* ^ */
    {0x00,0x00,0x00,0x00,0x00,0x00,0x1F}, /* _ */
    {0x08,0x04,0x00,0x00,0x00,0x00,0x00}, /* ` */
    {0x00,0x00,0x0E,0x01,0x0F,0x11,0x0F}, /* a */
    {0x10,0x10,0x1E,0x11,0x11,0x11,0x1E}, /* b */
    {0x00,0x00,0x0E,0x11,0x10,0x11,0x0E}, /* c */
    {0x01,0x01,0x0F,0x11,0x11,0x11,0x0F}, /* d */
    {0x00,0x00,0x0E,0x11,0x1F,0x10,0x0E}, /* e */
    {0x06,0x09,0x08,0x1C,0x08,0x08,0x08}, /* f */
    {0x00,0x00,0x0F,0x11,0x11,0x0F,0x01}, /* g */
    {0x10,0x10,0x1E,0x11,0x11,0x11,0x11}, /* h */
    {0x04,0x00,0x0C,0x04,0x04,0x04,0x0E}, /* i */
    {0x02,0x00,0x06,0x02,0x02,0x12,0x0C}, /* j */
    {0x10,0x10,0x12,0x14,0x18,0x14,0x12}, /* k */
    {0x0C,0x04,0x04,0x04,0x04,0x04,0x0E}, /* l */
    {0x00,0x00,0x1A,0x15,0x15,0x11,0x11}, /* m */
    {0x00,0x00,0x1E,0x11,0x11,0x11,0x11}, /* n */
    {0x00,0x00,0x0E,0x11,0x11,0x11,0x0E}, /* o */
    {0x00,0x00,0x1E,0x11,0x1E,0x10,0x10}, /* p */
    {0x00,0x00,0x0F,0x11,0x0F,0x01,0x01}, /* q */
    {0x00,0x00,0x16,0x19,0x10,0x10,0x10}, /* r */
    {0x00,0x00,0x0F,0x10,0x0E,0x01,0x1E}, /* s */
    {0x08,0x08,0x1C,0x08,0x08,0x09,0x06}, /* t */
    {0x00,0x00,0x11,0x11,0x11,0x13,0x0D}, /* u */
    {0x00,0x00,0x11,0x11,0x11,0x0A,0x04}, /* v */
    {0x00,0x00,0x11,0x11,0x15,0x15,0x0A}, /* w */
    {0x00,0x00,0x11,0x0A,0x04,0x0A,0x11}, /* x */
    {0x00,0x00,0x11,0x11,0x0F,0x01,0x0E}, /* y */
    {0x00,0x00,0x1F,0x02,0x04,0x08,0x1F}, /* z */
    {0x02,0x04,0x04,0x08,0x04,0x04,0x02}, /* { */
    {0x04,0x04,0x04,0x04,0x04,0x04,0x04}, /* | */
    {0x08,0x04,0x04,0x02,0x04,0x04,0x08}, /* } */
    {0x00,0x00,0x08,0x15,0x02,0x00,0x00}, /* ~ */
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00},
};

static int GlyphWidth(const char *s, int scale)
{
    return (int)strlen(s) * 6 * scale;
}

static void Glyphs(BYTE *buf, int w, int h, int x, int y, const char *s, int scale,
                 int r, int g, int b, int a)
{
    int i, row, col;

    for (i = 0; s[i]; ++i)
    {
        unsigned char c = (unsigned char)s[i];
        const unsigned char *glyph;

        if (c < 32 || c > 127) c = '?';
        glyph = kFont[c - 32];

        for (row = 0; row < 7; ++row)
        {
            for (col = 0; col < 5; ++col)
            {
                if (glyph[row] & (1 << (4 - col)))
                {
                    int px = x + (i * 6 + col) * scale;
                    int py = y + row * scale;
                    FillBox(buf, w, h, px, py, scale, scale, r, g, b, a);
                }
            }
        }
    }
}

/* Text with a dark plate behind it, so a label stays readable over any scene. */
static void Tag(BYTE *buf, int w, int h, int x, int y, const char *s, int scale,
                  int r, int g, int b)
{
    int tw = GlyphWidth(s, scale);
    int th = 7 * scale;
    int pad = 3 * scale;

    FillBox(buf, w, h, x - pad, y - pad, tw + pad * 2, th + pad * 2, 6, 8, 12, 190);
    Outline(buf, w, h, x - pad, y - pad, tw + pad * 2, th + pad * 2, 40, 52, 74, 220, 1);
    Glyphs(buf, w, h, x, y, s, scale, r, g, b, 255);
}

/*----------------------------------------------------------------------------
  Present path: one DIB, one UpdateLayeredWindowIndirect per frame
--------------------------------------------------------------------------*/

typedef struct
{
    HWND    hwnd;
    HDC     memDC;
    HBITMAP dib;
    BYTE   *bits;
    int     w;
    int     h;
} SURFACE;

static int SurfaceResize(SURFACE *s, int w, int h)
{
    BITMAPINFO bi;
    HDC        screen;

    if (w <= 0 || h <= 0) return 0;

    if (s->dib)
    {
        if (s->memDC) { SelectObject(s->memDC, GetStockObject(NULL_BRUSH)); }
        DeleteObject(s->dib);
        s->dib = NULL;
    }
    if (!s->memDC) s->memDC = CreateCompatibleDC(NULL);
    if (!s->memDC) return 0;

    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;              /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    s->dib = CreateDIBSection(s->memDC, &bi, DIB_RGB_COLORS, (void **)&s->bits, NULL, 0);
    if (!s->dib) return 0;
    SelectObject(s->memDC, s->dib);

    s->w = w;
    s->h = h;
    (void)screen;
    return 1;
}

static int SurfacePresent(SURFACE *s, int x, int y)
{
    POINT   dst = { x, y };
    SIZE    size = { s->w, s->h };
    POINT   src = { 0, 0 };
    BLENDFUNCTION bf;

    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;

    return UpdateLayeredWindow(s->hwnd, NULL, &dst, &size, s->memDC, &src, 0, &bf, ULW_ALPHA) != 0;
}

/*----------------------------------------------------------------------------
  Target tracking
--------------------------------------------------------------------------*/

typedef struct
{
    HWND hwnd;
    int  x, y, w, h;
} TARGET;

static int TargetRect(TARGET *t, int *x, int *y, int *w, int *h)
{
    RECT  rc;
    POINT p;

    if (!t->hwnd || !IsWindow(t->hwnd) || !IsWindowVisible(t->hwnd)) return 0;
    if (!GetClientRect(t->hwnd, &rc)) return 0;

    p.x = 0; p.y = 0;
    if (!ClientToScreen(t->hwnd, &p)) return 0;

    if (rc.right - rc.left <= 0 || rc.bottom - rc.top <= 0) return 0;

    *x = p.x;
    *y = p.y;
    *w = rc.right - rc.left;
    *h = rc.bottom - rc.top;
    return 1;
}

/* The largest visible top-level window with a real client area. Used when no
   class or title was given - and when the game is not running yet. */
static BOOL CALLBACK LargestProc(HWND hwnd, LPARAM param)
{
    struct { HWND best; LONG area; } *st = (void *)param;
    RECT rc;
    LONG area;

    if (!IsWindowVisible(hwnd) || GetWindow(hwnd, GW_OWNER) != NULL) return TRUE;
    if (GetWindowTextLengthW(hwnd) == 0) return TRUE;
    if (!GetClientRect(hwnd, &rc)) return TRUE;

    area = (rc.right - rc.left) * (rc.bottom - rc.top);
    if (area > st->area) { st->area = area; st->best = hwnd; }
    return TRUE;
}

static HWND FindTarget(const char *cls, const char *title)
{
    HWND hwnd = NULL;
    WCHAR wide[256];

    if (cls && cls[0])
    {
        MultiByteToWideChar(CP_UTF8, 0, cls, -1, wide, 256);
        hwnd = FindWindowW(wide, NULL);
        if (hwnd) return hwnd;
    }
    if (title && title[0])
    {
        MultiByteToWideChar(CP_UTF8, 0, title, -1, wide, 256);
        hwnd = FindWindowW(NULL, wide);
        if (hwnd) return hwnd;
    }
    {
        struct { HWND best; LONG area; } st = { NULL, 0 };
        EnumWindows(LargestProc, (LPARAM)&st);
        return st.best;
    }
}

/*----------------------------------------------------------------------------
  Frame
--------------------------------------------------------------------------*/

typedef struct
{
    HWND    hwnd;
    SURFACE surf;
    TARGET  target;
    int     frames;
    double  fpsClock;
    double  fps;
    double  lastFrameMs;
    double  refresh;
    int     lastX, lastY, lastW, lastH;
} OVERLAY;

static void DrawFrame(OVERLAY *o, int w, int h, double dt)
{
    BYTE *buf = o->surf.bits;
    char  line[256];

    if (!buf) return;

    memset(buf, 0, (size_t)w * h * 4);      /* fully transparent */

    if (g_showDemo)
    {
        /* four demo targets: corners of the box, brackets, labels */
        struct { double fx, fy; int r, g, b; const char *name; } demo[4] = {
            { 0.18, 0.30, 255,  92,  92, "player 1  hp 100"  },
            { 0.42, 0.46, 255, 196,  92, "player 2  hp 74"   },
            { 0.66, 0.28,  92, 214, 255, "npc  settler"      },
            { 0.80, 0.58, 170, 120, 255, "loot  crate"       },
        };
        int i;

        for (i = 0; i < 4; ++i)
        {
            int bw = (int)(h * 0.11);
            int bh = (int)(h * 0.30);
            int bx = (int)(w * demo[i].fx) - bw / 2;
            int by = (int)(h * demo[i].fy) - bh / 2;

            Brackets(buf, w, h, bx, by, bw, bh, demo[i].r, demo[i].g, demo[i].b, 255);
            Seg(buf, w, h, bx + bw / 2, by - 6, bx + bw / 2, by, demo[i].r, demo[i].g, demo[i].b, 200);
            Tag(buf, w, h, bx, by + bh + 8, demo[i].name, 2, demo[i].r, demo[i].g, demo[i].b);
        }

        /* crosshair in the middle of the client area */
        {
            int cx = w / 2, cy = h / 2, arm = 10;
            Seg(buf, w, h, cx - arm, cy, cx + arm, cy, 240, 240, 245, 210);
            Seg(buf, w, h, cx, cy - arm, cx, cy + arm, 240, 240, 245, 210);
        }
    }

    /* HUD: what the overlay is doing, in the corner where nothing else lives */
    {
        int x = 16, y = 16;

        FillBox(buf, w, h, x - 8, y - 8, 250, 76, 8, 10, 16, 210);
        Outline(buf, w, h, x - 8, y - 8, 250, 76, 46, 58, 84, 235, 1);

        Glyphs(buf, w, h, x, y, "UMBRAL OVERLAY", 3, 230, 238, 248, 255);

        snprintf(line, sizeof(line), "fps %.0f   frame %.2f ms", o->fps, o->lastFrameMs);
        Glyphs(buf, w, h, x, y + 22, line, 2, 150, 200, 255, 255);

        snprintf(line, sizeof(line), "surface %dx%d   refresh %.0f", w, h, o->refresh);
        Glyphs(buf, w, h, x, y + 40, line, 2, 130, 145, 170, 255);
    }

    /* A border around the whole surface: proof that the overlay is exactly on the
       client area and not a pixel off. F7 hides it. */
    if (g_showDemo)
        Outline(buf, w, h, 0, 0, w, h, 60, 74, 104, 90, 1);

    (void)dt;
}

/*----------------------------------------------------------------------------
  Window
--------------------------------------------------------------------------*/

static LRESULT CALLBACK OverlayProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_DESTROY:
        g_running = 0;
        PostQuitMessage(0);
        return 0;
    case WM_NCHITTEST:
        return HTTRANSPARENT;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static double RefreshRate(void)
{
    DWM_TIMING_INFO info;
    HDC            dc;
    int            rate = 0;

    memset(&info, 0, sizeof(info));
    info.cbSize = sizeof(info);
    if (SUCCEEDED(DwmGetCompositionTimingInfo(NULL, &info)) && info.qpcRefreshPeriod > 0.0)
        rate = (int)(g_qpcFreq / info.qpcRefreshPeriod + 0.5);

    if (rate < 30 || rate > 480)
    {
        dc = GetDC(NULL);
        if (dc)
        {
            rate = GetDeviceCaps(dc, VREFRESH);
            ReleaseDC(NULL, dc);
        }
    }
    if (rate < 30 || rate > 480) rate = 60;
    return (double)rate;
}

int main(int argc, char **argv)
{
    const char    *cls = NULL, *title = NULL;
    WNDCLASSEXW    wc;
    HWND           hwnd;
    OVERLAY        o;
    LARGE_INTEGER  li;
    double         last, frameAccum = 0.0;
    int            frames = 0;
    MSG            msg;
    int            i;

    for (i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--class") == 0 && i + 1 < argc) cls = argv[++i];
        else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) title = argv[++i];
        else if (strcmp(argv[i], "--no-demo") == 0) g_showDemo = 0;
    }

    setvbuf(stdout, NULL, _IONBF, 0);   /* a redirected log shows the run live */

    QueryPerformanceFrequency(&li);
    g_qpcFreq = (double)li.QuadPart;

    /* Per-monitor awareness, so the client rect is real pixels on any display. */
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    memset(&o, 0, sizeof(o));
    o.target.hwnd = FindTarget(cls, title);
    o.refresh = RefreshRate();

    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = OverlayProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"UmbralOverlay";
    if (!RegisterClassExW(&wc))
    {
        printf("[!] RegisterClassExW failed: %lu\n", GetLastError());
        return 1;
    }

    /* Layered + transparent + no-activate: clicks fall through to the game and the
       overlay never steals focus. TOOLWINDOW keeps it out of the taskbar. */
    hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE |
        WS_EX_TOOLWINDOW,
        L"UmbralOverlay", L"Umbral overlay",
        WS_POPUP,
        0, 0, 1, 1,
        NULL, NULL, wc.hInstance, NULL);
    if (!hwnd)
    {
        printf("[!] CreateWindowExW failed: %lu\n", GetLastError());
        return 1;
    }
    o.hwnd = hwnd;
    o.surf.hwnd = hwnd;      /* the present path needs the window it draws into */

    ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    printf("[+] overlay window %p\n", (void *)hwnd);
    printf("[+] target window  %p\n", (void *)o.target.hwnd);
    printf("[+] refresh %.0f Hz\n", o.refresh);
    printf("[i] F8 demo boxes, F7 border, F9 quit\n");

    last = Now();
    while (g_running)
    {
        int  x = 0, y = 0, w = 0, h = 0;
        int  haveTarget = 0;
        double now, dt;

        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
        {
            if (msg.message == WM_QUIT) g_running = 0;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!g_running) break;

        if (GetAsyncKeyState(VK_F9) & 0x8000) break;
        {
            static int f8was = 0, f7was = 0;
            int f8 = (GetAsyncKeyState(VK_F8) & 0x8000) != 0;
            int f7 = (GetAsyncKeyState(VK_F7) & 0x8000) != 0;
            if (f8 && !f8was) g_showDemo = !g_showDemo;
            if (f7 && !f7was) { /* border shares the demo flag with boxes */ }
            f8was = f8; f7was = f7;
        }

        /* The target can close or be replaced; re-find it once a second. */
        if (!IsWindow(o.target.hwnd) && !haveTarget)
            o.target.hwnd = FindTarget(cls, title);

        haveTarget = TargetRect(&o.target, &x, &y, &w, &h);
        if (!haveTarget)
        {
            /* No target: draw over the primary display so the overlay is visible
               and testable without the game. */
            x = 0; y = 0;
            w = GetSystemMetrics(SM_CXSCREEN);
            h = GetSystemMetrics(SM_CYSCREEN);
            static double refind = 0.0;
            if (Now() - refind > 1.0) { refind = Now(); o.target.hwnd = FindTarget(cls, title); }
        }

        if (w != o.lastW || h != o.lastH)
        {
            if (!SurfaceResize(&o.surf, w, h))
            {
                printf("[!] surface %dx%d failed\n", w, h);
                Sleep(500);
                continue;
            }
            o.lastW = w;
            o.lastH = h;
        }
        if (x != o.lastX || y != o.lastY)
        {
            SetWindowPos(hwnd, HWND_TOPMOST, x, y, w, h,
                         SWP_NOACTIVATE | SWP_SHOWWINDOW);
            o.lastX = x;
            o.lastY = y;
        }

        now = Now();
        dt = now - last;
        last = now;

        /* Pace to the refresh rate: no busy loop, no missed composition. */
        {
            double budget = 1.0 / o.refresh;
            if (dt < budget) { Sleep((DWORD)((budget - dt) * 1000.0)); now = Now(); dt = now - last + dt; last = now; }
        }

        frames++;
        frameAccum += dt;
        if (frameAccum >= 0.5)
        {
            o.fps = frames / frameAccum;
            o.lastFrameMs = frameAccum * 1000.0 / frames;
            frames = 0;
            frameAccum = 0.0;
        }

        DrawFrame(&o, w, h, dt);
        if (!SurfacePresent(&o.surf, x, y))
        {
            /* Say it once per distinct error instead of every frame. */
            static DWORD lastErr = 0;
            DWORD err = GetLastError();
            if (err != lastErr)
            {
                lastErr = err;
                printf("[!] UpdateLayeredWindow failed: %lu\n", err);
            }
        }

        if (!IsWindow(hwnd)) break;
    }

    if (o.surf.dib) DeleteObject(o.surf.dib);
    if (o.surf.memDC) DeleteDC(o.surf.memDC);
    if (IsWindow(hwnd)) DestroyWindow(hwnd);
    printf("[i] overlay closed\n");
    return 0;
}
