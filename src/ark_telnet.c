/*
 * ark_telnet.c - the world at telnet, hosted over hdgl:// by the rfOS
 * golden-dome fabric + ZCHG Hole. Synesthesia: the same sealed say frame
 * rfOS speaks on every link carries a telnet visitor's line to the world
 * and the world's answer back.
 *
 * A telnet visitor types a line. It becomes the words
 *     Q hdgl://world <visitor> <line>
 * sealed exactly as rfOS's `say` seals them (strands/say.asm):
 *     0 'SAY1'  4 number  8 sender  12 length  13 words (sealed)  13+len tag
 *     key  = session(secret, nonce "SAY1")        (ZCHG Hole's hdgl_atoms)
 *     seal = words + phimix(key, ":yas"|number|sender) bytewise mod 256
 *     tag  = phimix(key, bytes 0..12+len), 16 bytes
 * and sent on the links this host has:
 *     cable   Ethernet type 0x88B5, kind 0x5A, length (2 bytes LE), frame:
 *             the Overlord cable rfOS already opens a say frame from
 *     hdgl:// the same frame to another ark host (UDP datagram, the frame
 *             as it is), which puts it on its cable and sends the answers
 *             back
 * The world answers "A <i>/<m> hdgl://world <visitor> ..." newline part i,
 * on the link the line came by; each part goes to that visitor.
 *
 * Plainly: every link here is digital means. The default secret is the rf
 * link's public one ("zchg-rf-link"): anyone running rfOS can read these
 * frames. --secret sets another (both ends the same; on rfOS `say key`).
 * With the public one, telnet listens on this machine only (127.0.0.1);
 * outsiders are let in only with a secret of your own.
 *
 * Visitors are kept apart and kept in bounds (0.2):
 *   - each visitor's lines carry their own visitor number; rfOS keeps each
 *     one's exec+ lines and cells apart, and answers go to that visitor only
 *   - a visitor who leaves sends "exec-", so a program half sent is dropped
 *   - a line longer than a say frame holds is refused whole, never cut
 *   - at most --rate lines a second each (a burst of 10); one exec or run
 *     every --runs seconds each, and one a second across all visitors
 *   - quiet for --idle seconds (default 900): the visitor is let go
 *   - at most --per-addr visitors from one address (default 4), 64 in all
 *
 * Every hour, and when a visitor arrives, the links to the project:
 *     https://github.com/stealthmachines/HDGL-Substrate-RF
 *     https://zchg.org/t/stealthmachines-hdgl-substrate-rf-a-whole-computer-from-power-on-to-the-radio/1314/1
 *
 *   ark_telnet [--port N] [--cable IFACE] [--hdgl HOST:PORT]... [--listen-hdgl PORT]
 *              [--secret S] [--idle SECS] [--rate N] [--runs SECS] [--per-addr N]
 *   ark_telnet seal <visitor-hex> <line...>   print one sealed frame (hex)
 *   ark_telnet answer <visitor-hex> <text...> print a world's answer frame (hex)
 *   ark_telnet open <hex>                     open one frame, print its words
 */
#define _GNU_SOURCE
#include "hdgl_atoms.h"
#include "hdgl_phimix.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/if_packet.h>
#include <net/ethernet.h>
#endif

#define SAY_MAX     227
#define FRAME_MAX   (13 + SAY_MAX + 16)
#define ETH_ARK     0x88B5
#define KIND_SAY    0x5A
#define MAX_VIS     64
#define MAX_PEERS   16
#define LINE_MAX_   (SAY_MAX - 24)       /* 203: "Q hdgl://world %08x " takes 24 */
#define BURST       10

static const char AD[] =
    "\r\n  The ark: a whole computer from power-on to the radio.\r\n"
    "  https://github.com/stealthmachines/HDGL-Substrate-RF\r\n"
    "  https://zchg.org/t/stealthmachines-hdgl-substrate-rf-a-whole-computer-from-power-on-to-the-radio/1314/1\r\n\r\n";

static uint8_t  say_key[32];
static uint32_t say_from, say_seq;

/* ── the seal, as rfOS's say.asm ─────────────────────────────────────────── */
static void say_setkey(const char *secret) {
    hdgl_atom_session_t s;
    hdgl_atom_session_init(&s, secret, strlen(secret), 0x31594153ull);   /* "SAY1" */
    memcpy(say_key, s.key, 32);
}
static void say_stream(const uint8_t *hdr, uint8_t ks[SAY_MAX]) {
    uint8_t msg[12];
    memcpy(msg, ":yas", 4);                 /* as say.asm stores it (dword ':yas') */
    memcpy(msg + 4, hdr + 4, 4);
    memcpy(msg + 8, hdr + 8, 4);
    hdgl_phimix(say_key, 32, msg, 12, ks, SAY_MAX);
}
/* words → frame; returns its length */
static int say_build(const char *words, uint8_t *f) {
    size_t n = strlen(words);
    if (n > SAY_MAX) n = SAY_MAX;
    uint8_t ks[SAY_MAX];
    memset(f, 0, FRAME_MAX);
    memcpy(f, "SAY1", 4);
    say_seq++;
    memcpy(f + 4, &say_seq, 4);
    memcpy(f + 8, &say_from, 4);
    f[12] = (uint8_t)n;
    say_stream(f, ks);
    for (size_t i = 0; i < n; i++) f[13 + i] = (uint8_t)(words[i] + ks[i]);
    hdgl_phimix(say_key, 32, f, 13 + n, f + 13 + n, 16);
    return (int)(13 + n + 16);
}
/* frame → words (0-terminated) in out; 1 opened, 0 not a say frame / bad tag */
static int say_open(const uint8_t *f, int len, char *out, uint32_t *from) {
    if (len < 13 + 16 || memcmp(f, "SAY1", 4)) return 0;
    int n = f[12];
    if (n > SAY_MAX || 13 + n + 16 > len) return 0;
    uint8_t t[16], ks[SAY_MAX];
    hdgl_phimix(say_key, 32, f, (size_t)(13 + n), t, 16);
    uint8_t d = 0;
    for (int i = 0; i < 16; i++) d |= (uint8_t)(t[i] ^ f[13 + n + i]);
    if (d) return 0;
    say_stream(f, ks);
    for (int i = 0; i < n; i++) out[i] = (char)(f[13 + i] - ks[i]);
    out[n] = 0;
    if (from) memcpy(from, f + 8, 4);
    return 1;
}

/* ── visitors ────────────────────────────────────────────────────────────── */
typedef struct {
    int      fd;
    uint32_t id;
    char     line[LINE_MAX_ + 1];
    int      n, iac, over;
    struct in6_addr addr;                   /* where they came from (v4 mapped) */
    double   tokens, last_run, told;        /* lines in hand, last exec, last warning */
    time_t   seen;                          /* their last byte */
} visitor_t;
static visitor_t vis[MAX_VIS];
static int    idle_secs = 900, per_addr = 4;
static double rate = 2.0, run_gap = 3.0, last_run_all = -1e9;

static double now_s(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + t.tv_nsec / 1e9;
}

static void vsend(visitor_t *v, const char *s) {
    if (v->fd >= 0 && write(v->fd, s, strlen(s)) < 0) { /* closed: poll sees it */ }
}
static void vsend_text(visitor_t *v, const char *s) {   /* \n → \r\n for telnet */
    char buf[1024]; size_t o = 0;
    for (; *s; s++) {
        if (o > sizeof buf - 3) { buf[o] = 0; vsend(v, buf); o = 0; }
        if (*s == '\n') buf[o++] = '\r';
        buf[o++] = *s;
    }
    buf[o] = 0; vsend(v, buf);
}

/* ── links ───────────────────────────────────────────────────────────────── */
static int cable_fd = -1, cable_ifx = 0;
static uint8_t cable_mac[6];                 /* a session MAC, never the machine's */
static int hdgl_fd = -1;
static struct sockaddr_in peers[MAX_PEERS];
static time_t peer_seen[MAX_PEERS];
static int npeers = 0, peers_fixed = 0;

static void cable_send(const uint8_t *f, int len) {
#ifdef __linux__
    if (cable_fd < 0) return;
    uint8_t e[1514]; memset(e, 0, 60);
    memset(e, 0xFF, 6);
    memcpy(e + 6, cable_mac, 6);
    e[12] = ETH_ARK >> 8; e[13] = ETH_ARK & 0xFF;
    e[14] = KIND_SAY;
    e[15] = (uint8_t)len; e[16] = (uint8_t)(len >> 8);
    memcpy(e + 17, f, (size_t)len);
    int n = 17 + len; if (n < 60) n = 60;
    struct sockaddr_ll a = {0};
    a.sll_family = AF_PACKET; a.sll_ifindex = cable_ifx; a.sll_halen = 6;
    memset(a.sll_addr, 0xFF, 6);
    sendto(cable_fd, e, (size_t)n, 0, (struct sockaddr *)&a, sizeof a);
#else
    (void)f; (void)len;
#endif
}
static void hdgl_send_to(const struct sockaddr_in *p, const uint8_t *f, int len) {
    if (hdgl_fd >= 0) sendto(hdgl_fd, f, (size_t)len, 0, (const struct sockaddr *)p, sizeof *p);
}
static void hdgl_send_all(const uint8_t *f, int len) {
    time_t now = time(NULL);
    for (int i = 0; i < npeers; i++)
        if (i < peers_fixed || now - peer_seen[i] < 3600) hdgl_send_to(&peers[i], f, len);
}
static void peer_note(const struct sockaddr_in *a) {
    for (int i = 0; i < npeers; i++)
        if (peers[i].sin_addr.s_addr == a->sin_addr.s_addr && peers[i].sin_port == a->sin_port) {
            peer_seen[i] = time(NULL); return;
        }
    if (npeers < MAX_PEERS) { peers[npeers] = *a; peer_seen[npeers++] = time(NULL); }
}

/* a line from a visitor → the world, on every link here */
static void to_world(visitor_t *v, const char *line) {
    char words[SAY_MAX + 1];
    snprintf(words, sizeof words, "Q hdgl://world %08x %s", v->id, line);
    uint8_t f[FRAME_MAX];
    int len = say_build(words, f);
    cable_send(f, len);
    hdgl_send_all(f, len);
}

/* an opened frame from the world (or from a peer) */
static void from_world(const char *w) {
    if (w[0] != 'A' || w[1] != ' ') return;
    const char *u = strstr(w, "hdgl://world ");
    const char *nl = strchr(w, '\n');
    if (!u || !nl || u > nl) return;
    uint32_t id = (uint32_t)strtoul(u + 13, NULL, 16);
    for (int i = 0; i < MAX_VIS; i++)
        if (vis[i].fd >= 0 && vis[i].id == id) { vsend_text(&vis[i], nl + 1); }
}

static void frame_in(const uint8_t *f, int len, int via_hdgl, const struct sockaddr_in *src) {
    char w[SAY_MAX + 1]; uint32_t from;
    if (!say_open(f, len, w, &from) || from == say_from) return;
    if (w[0] == 'Q') {                      /* a peer's visitor: onto our cable */
        if (via_hdgl && src) peer_note(src);
        if (via_hdgl) cable_send(f, len);
        return;
    }
    from_world(w);
    if (!via_hdgl) hdgl_send_all(f, len);   /* the world's answer to the peers */
}

/* ── telnet ──────────────────────────────────────────────────────────────── */
static void prompt(visitor_t *v) { vsend(v, "> "); }

/* a visitor leaves (quit, gone, or quiet too long): rfOS drops what they
   had half sent */
static void vis_leave(visitor_t *v, const char *why) {
    if (v->fd < 0) return;
    if (why) vsend(v, why);
    to_world(v, "exec-");
    close(v->fd); v->fd = -1;
}

/* may this line go to the world now? (a rate each; exec and run spaced) */
static int vis_may(visitor_t *v, const char *line) {
    double t = now_s();
    if (v->tokens < 1) {
        if (t - v->told > 1) { vsend(v, "\r\n[ark] slow down: that line was not sent\r\n"); v->told = t; }
        return 0;
    }
    int runs = !strncmp(line, "exec ", 5) || !strcmp(line, "exec") || !strcmp(line, "run");
    if (runs && (t - v->last_run < run_gap || t - last_run_all < 1.0)) {
        vsend(v, "\r\n[ark] the world is running a program just now: send that line again in a few seconds\r\n");
        return 0;
    }
    v->tokens -= 1;
    if (runs) { v->last_run = t; last_run_all = t; }
    return 1;
}
static void vis_refill(void) {
    static double last = 0;
    double t = now_s();
    if (last == 0) last = t;
    for (int i = 0; i < MAX_VIS; i++)
        if (vis[i].fd >= 0) {
            vis[i].tokens += (t - last) * rate;
            if (vis[i].tokens > BURST) vis[i].tokens = BURST;
        }
    last = t;
}

static void vis_byte(visitor_t *v, uint8_t c) {
    if (v->iac) {                           /* IAC: skip the option dialogue */
        if (v->iac == 1 && (c == 251 || c == 252 || c == 253 || c == 254)) { v->iac = 2; return; }
        if (v->iac == 1 && c == 250) { v->iac = 3; return; }
        if (v->iac == 3) { if (c == 240) v->iac = 0; return; }
        v->iac = 0; return;
    }
    if (c == 255) { v->iac = 1; return; }
    if (c == '\r' || c == '\n') {
        if (v->over) {
            vsend(v, "\r\n[ark] that line was longer than a say frame holds (203 characters), so none of it was sent\r\n");
            v->n = 0; v->over = 0;
        } else if (v->n) {
            v->line[v->n] = 0;
            if (!strcmp(v->line, "quit") || !strcmp(v->line, "exit")) {
                vis_leave(v, "\r\nThe ark keeps your place. Goodbye.\r\n");
                return;
            }
            if (vis_may(v, v->line)) to_world(v, v->line);
            v->n = 0;
        }
        prompt(v);
        return;
    }
    if (c == 8 || c == 127) { if (v->n) v->n--; return; }
    if (c >= 32 && c < 127) {
        if (v->n < LINE_MAX_) v->line[v->n++] = (char)c; else v->over = 1;
    }
}

static uint32_t rnd32(void) {
    uint32_t r = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) { if (read(fd, &r, 4) != 4) r = 0; close(fd); }
    if (!r) r = (uint32_t)time(NULL) * 0x9E3779B1u;
    return r;
}

static void vis_new(int fd, const struct in6_addr *from) {
    int same = 0;
    for (int i = 0; i < MAX_VIS; i++)
        if (vis[i].fd >= 0 && !memcmp(&vis[i].addr, from, sizeof *from)) same++;
    if (same >= per_addr) {
        const char *m = "The ark has as many visitors from your address as it takes; come back soon.\r\n";
        if (write(fd, m, strlen(m)) < 0) { }
        close(fd);
        return;
    }
    for (int i = 0; i < MAX_VIS; i++)
        if (vis[i].fd < 0) {
            visitor_t *v = &vis[i];
            memset(v, 0, sizeof *v);
            v->addr = *from; v->tokens = BURST; v->seen = time(NULL); v->last_run = -1e9;
            v->fd = fd; v->id = rnd32() | 0x80000000u;
            vsend(v, "\r\nWelcome aboard the ark. Up, Down, N, S, E, W; say <words>; quit.\r\n");
            vsend(v, AD);
            to_world(v, "look");
            prompt(v);
            return;
        }
    const char *full = "The ark is full just now; come back soon.\r\n";
    if (write(fd, full, strlen(full)) < 0) { }
    close(fd);
}

/* ── hex helpers for the test commands ──────────────────────────────────── */
static int unhex(const char *s, uint8_t *o, int max) {
    int n = 0;
    while (s[0] && s[1] && n < max) {
        unsigned b; if (sscanf(s, "%2x", &b) != 1) break;
        o[n++] = (uint8_t)b; s += 2;
    }
    return n;
}

int main(int argc, char **argv) {
    const char *secret = "zchg-rf-link", *cable = NULL;
    int port = 2323, hport = 0;
    signal(SIGPIPE, SIG_IGN);
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--secret") && i + 1 < argc) secret = argv[++i];
    }
    say_setkey(secret);
    say_from = rnd32();

    if (argc >= 3 && !strcmp(argv[1], "seal")) {
        char line[SAY_MAX + 1] = "";
        for (int i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "--secret")) { i++; continue; }
            if (line[0]) strncat(line, " ", sizeof line - strlen(line) - 1);
            strncat(line, argv[i], sizeof line - strlen(line) - 1);
        }
        char words[SAY_MAX + 1];
        snprintf(words, sizeof words, "Q hdgl://world %s %s", argv[2], line);
        uint8_t f[FRAME_MAX]; int len = say_build(words, f);
        for (int i = 0; i < len; i++) printf("%02x", f[i]);
        printf("\n");
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "answer")) {   /* a world's answer, for tests */
        char text[SAY_MAX + 1] = "";
        for (int i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "--secret")) { i++; continue; }
            if (text[0]) strncat(text, " ", sizeof text - strlen(text) - 1);
            strncat(text, argv[i], sizeof text - strlen(text) - 1);
        }
        char words[SAY_MAX + 1];
        snprintf(words, sizeof words, "A 1/1 hdgl://world %s\n%s\n", argv[2], text);
        uint8_t f[FRAME_MAX]; int len = say_build(words, f);
        for (int i = 0; i < len; i++) printf("%02x", f[i]);
        printf("\n");
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "open")) {
        uint8_t f[2048]; int len = unhex(argv[2], f, sizeof f);
        char w[SAY_MAX + 1]; uint32_t from;
        if (!say_open(f, len, w, &from)) { printf("does not open\n"); return 1; }
        printf("from %08x: %s\n", from, w);
        return 0;
    }

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--cable") && i + 1 < argc) cable = argv[++i];
        else if (!strcmp(argv[i], "--listen-hdgl") && i + 1 < argc) hport = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--idle") && i + 1 < argc) idle_secs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--rate") && i + 1 < argc) rate = atof(argv[++i]);
        else if (!strcmp(argv[i], "--runs") && i + 1 < argc) run_gap = atof(argv[++i]);
        else if (!strcmp(argv[i], "--per-addr") && i + 1 < argc) per_addr = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--hdgl") && i + 1 < argc) {
            char h[128]; snprintf(h, sizeof h, "%s", argv[++i]);
            char *c = strrchr(h, ':');
            if (!c || npeers >= MAX_PEERS) continue;
            *c = 0;
            struct sockaddr_in a = {0};
            a.sin_family = AF_INET; a.sin_port = htons((uint16_t)atoi(c + 1));
            if (inet_pton(AF_INET, h, &a.sin_addr) == 1) { peers[npeers] = a; peer_seen[npeers++] = time(NULL); peers_fixed = npeers; }
        } else if (!strcmp(argv[i], "--secret")) i++;
    }

    for (int i = 0; i < MAX_VIS; i++) vis[i].fd = -1;

#ifdef __linux__
    if (cable) {
        cable_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_ARK));
        cable_ifx = (int)if_nametoindex(cable);
        if (cable_fd < 0 || !cable_ifx) { perror("cable"); return 1; }
        struct sockaddr_ll a = {0};
        a.sll_family = AF_PACKET; a.sll_protocol = htons(ETH_ARK); a.sll_ifindex = cable_ifx;
        bind(cable_fd, (struct sockaddr *)&a, sizeof a);
        uint32_t r = rnd32(), r2 = rnd32();
        cable_mac[0] = 0x02; memcpy(cable_mac + 1, &r, 4); cable_mac[5] = (uint8_t)r2;
    }
#endif
    if (npeers || hport) {
        hdgl_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (hport) {
            struct sockaddr_in a = {0};
            a.sin_family = AF_INET; a.sin_port = htons((uint16_t)hport); a.sin_addr.s_addr = INADDR_ANY;
            if (bind(hdgl_fd, (struct sockaddr *)&a, sizeof a)) { perror("hdgl"); return 1; }
        }
    }
    int ls = socket(AF_INET6, SOCK_STREAM, 0);
    int fam6 = ls >= 0;
    if (!fam6) ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1, zero = 0;
    int pub = !strcmp(secret, "zchg-rf-link");   /* the public secret: this machine only */
    if (pub && fam6) { close(ls); ls = socket(AF_INET, SOCK_STREAM, 0); fam6 = 0; }
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (fam6) {
        setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
        struct sockaddr_in6 a = {0};
        a.sin6_family = AF_INET6; a.sin6_port = htons((uint16_t)port); a.sin6_addr = in6addr_any;
        if (bind(ls, (struct sockaddr *)&a, sizeof a)) { perror("telnet port"); return 1; }
    } else {
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
        a.sin_addr.s_addr = pub ? htonl(INADDR_LOOPBACK) : INADDR_ANY;
        if (bind(ls, (struct sockaddr *)&a, sizeof a)) { perror("telnet port"); return 1; }
    }
    listen(ls, 16);
    fprintf(stderr, "ark_telnet: telnet on %d%s, cable %s, %d hdgl:// peer(s)%s, secret %s\n",
            port, pub ? " (this machine only: --secret lets others in)" : "",
            cable ? cable : "none", npeers, hport ? " (listening)" : "",
            pub ? "the rf link's public one" : "set");

    time_t next_ad = time(NULL) + 3600;
    for (;;) {
        struct pollfd p[MAX_VIS + 3]; int np = 0;
        p[np++] = (struct pollfd){ ls, POLLIN, 0 };
        int ic = -1, ih = -1;
        if (cable_fd >= 0) { ic = np; p[np++] = (struct pollfd){ cable_fd, POLLIN, 0 }; }
        if (hdgl_fd >= 0) { ih = np; p[np++] = (struct pollfd){ hdgl_fd, POLLIN, 0 }; }
        int base = np;
        for (int i = 0; i < MAX_VIS; i++) p[np++] = (struct pollfd){ vis[i].fd, POLLIN, 0 };
        int t = (int)(next_ad - time(NULL)); if (t < 0) t = 0;
        if (t > 1) t = 1;                   /* a second at most: idle visitors */
        poll(p, (nfds_t)np, t * 1000);
        vis_refill();
        for (int i = 0; i < MAX_VIS; i++)
            if (vis[i].fd >= 0 && time(NULL) - vis[i].seen >= idle_secs)
                vis_leave(&vis[i], "\r\n[ark] quiet a long while: the ark lets you go. Come back soon.\r\n");
        if (time(NULL) >= next_ad) {
            for (int i = 0; i < MAX_VIS; i++) if (vis[i].fd >= 0) { vsend(&vis[i], AD); prompt(&vis[i]); }
            next_ad = time(NULL) + 3600;
        }
        if (p[0].revents & POLLIN) {
            struct sockaddr_storage ss; socklen_t sl = sizeof ss;
            int fd = accept(ls, (struct sockaddr *)&ss, &sl);
            if (fd >= 0) {
                struct in6_addr a; memset(&a, 0, sizeof a);
                if (ss.ss_family == AF_INET6) a = ((struct sockaddr_in6 *)&ss)->sin6_addr;
                else { a.s6_addr[10] = a.s6_addr[11] = 0xFF;
                       memcpy(&a.s6_addr[12], &((struct sockaddr_in *)&ss)->sin_addr, 4); }
                vis_new(fd, &a);
            }
        }
        if (ic >= 0 && (p[ic].revents & POLLIN)) {
            uint8_t e[2048]; ssize_t n = recv(cable_fd, e, sizeof e, 0);
            if (n > 17 && e[12] == (ETH_ARK >> 8) && e[13] == (ETH_ARK & 0xFF) && e[14] == KIND_SAY) {
                int len = e[15] | (e[16] << 8);
                if (17 + len <= n) frame_in(e + 17, len, 0, NULL);
            }
        }
        if (ih >= 0 && (p[ih].revents & POLLIN)) {
            uint8_t f[2048]; struct sockaddr_in src; socklen_t sl = sizeof src;
            ssize_t n = recvfrom(hdgl_fd, f, sizeof f, 0, (struct sockaddr *)&src, &sl);
            if (n > 0) frame_in(f, (int)n, 1, &src);
        }
        for (int i = 0; i < MAX_VIS; i++) {
            short r = p[base + i].revents;
            if (vis[i].fd < 0 || !r) continue;
            uint8_t b[512]; ssize_t n = read(vis[i].fd, b, sizeof b);
            if (n <= 0) { vis_leave(&vis[i], NULL); continue; }
            vis[i].seen = time(NULL);
            for (ssize_t k = 0; k < n && vis[i].fd >= 0; k++) vis_byte(&vis[i], b[k]);
        }
    }
}
