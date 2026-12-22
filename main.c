/*
 * Auditor — NANOHUMANO LABS network self-audit for the M5Stack Tab5 (ESP32_P4_Launcher, 1280x720).
 *
 * For the user's OWN local network. On launch it runs by itself, like an outsider who just joined and
 * does not know the network ("caja negra"):
 *   1. sweeps the local /24 with a TCP connect to a handful of ports (which hosts are up);
 *   2. for each live host, scans the common ports and reads banners (HTTP Server / title /
 *      WWW-Authenticate, RTSP realm);
 *   3. flags weaknesses (Telnet, FTP, SMB, MQTT, web admin without login or in the clear, UPnP,
 *      cameras, open panels) and tries a couple of well-known default passwords on plain web panels;
 *   4. lists every host sorted worst-first, with what to fix.
 *
 * Safety: this only looks and makes ordinary connections. It never floods a host (no denial of
 * service) and it never tries passwords on the cameras (Dahua/Imou lock the account after a few bad
 * tries), so an automatic run cannot lock the user out of their own cameras. Known device names come
 * from /sd/config/centinela.txt (aparato=<ip>|<name>), shared with Centinela.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "nh.h"

PAPP_MANIFEST(.id = "nanohumano.auditor", .name = "Auditor", .version = PAPP_APP_VERSION, .main_stack = 16384);

#define W UI_W
#define H UI_H
#define WORKERS 8

enum { ID_RESCAN = 1, ID_PREV, ID_NEXT, ID_HOST = 20 };

/* risk: 0 just so you know · 1 worth a look · 2 protect it · 3 close / fix it now */
typedef struct { uint16_t port; const char *name; uint8_t risk; const char *why; } port_t;
static const port_t PORTS[] = {
    { 80,    "Web",        1, "Panel web sin cifrar (http): la contrasena viaja en claro." },
    { 443,   "Web segura", 0, "Panel web cifrado (https)." },
    { 37777, "Camara",     1, "Puerto de camara Dahua/Imou. Comprueba que la clave no sea la de la etiqueta." },
    { 554,   "RTSP video", 1, "Video de camara. Tiene que pedir usuario y contrasena." },
    { 8009,  "Cast",       0, "Chromecast / Google Cast / Echo." },
    { 445,   "Windows",    2, "Carpetas compartidas de Windows (SMB)." },
    { 22,    "SSH",        1, "Acceso remoto cifrado. Bien si la contrasena es buena." },
    { 23,    "Telnet",     3, "Acceso remoto SIN cifrar. Desactivalo." },
    { 21,    "FTP",        2, "Archivos por FTP, sin cifrar." },
    { 53,    "DNS",        0, "Resuelve nombres (normal en el router)." },
    { 1883,  "MQTT",       2, "Domotica MQTT sin cifrar: cualquiera de la red puede mandar ordenes." },
    { 6668,  "Tuya",       0, "Aparato Tuya / Smart Life (local, cifrado)." },
    { 8001,  "Samsung",    0, "Tele Samsung (control local)." },
    { 8008,  "Cast 8008",  0, "Chromecast / Google Cast." },
    { 8080,  "Web 8080",   1, "Otro panel web sin cifrar." },
    { 8443,  "Web 8443",   0, "Otro panel web cifrado." },
    { 8888,  "Web 8888",   1, "Panel o proxy web sin cifrar." },
    { 1080,  "Proxy",      2, "Proxy SOCKS: si no lo pusiste tu, revisa ese aparato." },
    { 9100,  "Impresora",  1, "Impresora: acepta trabajos de cualquiera de la red." },
    { 631,   "IPP",        1, "Impresion por red (IPP): panel de la impresora." },
    { 515,   "LPD",        1, "Impresion por red (LPD) antigua." },
    { 5000,  "5000",       1, "Panel o servicio en el 5000 (NAS, UPnP...)." },
    { 139,   "NetBIOS",    1, "Comparticion antigua de Windows." },
    { 7547,  "TR-069",     2, "Gestion remota del router por el operador." },
};
#define NPORT ((int)(sizeof(PORTS) / sizeof(PORTS[0])))
static const uint16_t PROBE[] = { 80, 443, 8009, 37777 };   /* tried on every address to find it alive */
#define NPROBE ((int)(sizeof(PROBE) / sizeof(PROBE[0])))

typedef struct {
    uint8_t alive, me, known, risk, done;
    uint32_t open;                    /* bitmask over PORTS */
    uint8_t upnp;
    char name[32];
    char detail[900];                 /* the findings, one per line */
} host_t;

static host_t *s_h;                   /* [256] */
static char s_known[256][28];
static uint8_t s_net3[3], s_me;
static papp_mutex_t *s_mx;
static volatile bool s_quit;
static volatile int s_phase;          /* 0 sweep, 1 audit, 2 done */
static volatile int s_next, s_done, s_alive, s_warn, s_bad;
static int s_page, s_sel = -1;
static int s_rowhost[20];
static int s_upnp_total;

/* case-insensitive substring (no strcasestr in this libc) */
static const char *ci_strstr(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    for (; *hay; hay++) if (!strncasecmp(hay, needle, nl)) return hay;
    return NULL;
}

/* ── config: known names, shared with Centinela ──────────────────────── */
static void load_known(void)
{
    const papp_if_fs_t *fs = papp_fs();
    papp_file_t *f = fs ? fs->open("/sd/config/centinela.txt", "r") : NULL;
    if (!f) return;
    char *buf = malloc(8192);
    if (!buf) { fs->close(f); return; }
    size_t n = fs->read(f, buf, 8191);
    fs->close(f);
    buf[n] = 0;
    for (char *line = strtok(buf, "\r\n"); line; line = strtok(NULL, "\r\n")) {
        char *p = strstr(line, "aparato=");
        if (!p) continue;
        p += 8;
        char *bar = strchr(p, '|');
        if (!bar) continue;
        *bar = 0;
        const char *dot = strrchr(p, '.');
        int last = atoi(dot ? dot + 1 : p);
        if (last < 1 || last > 254) continue;
        nh_ascii(s_known[last], sizeof(s_known[last]), bar + 1);
    }
    free(buf);
}

/* ── low-level probes ─────────────────────────────────────────────────── */
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64enc(const char *in, char *out, int n)
{
    int i, j = 0;
    for (i = 0; i < n; i += 3) {
        int v = (unsigned char)in[i] << 16;
        v |= (i + 1 < n ? (unsigned char)in[i + 1] << 8 : 0);
        v |= (i + 2 < n ? (unsigned char)in[i + 2] : 0);
        out[j++] = B64[(v >> 18) & 63];
        out[j++] = B64[(v >> 12) & 63];
        out[j++] = i + 1 < n ? B64[(v >> 6) & 63] : '=';
        out[j++] = i + 2 < n ? B64[v & 63] : '=';
    }
    out[j] = 0;
}

/* 1 open · 0 refused (host is up) · -1 nothing */
static int try_port(const papp_if_net_t *net, int last, uint16_t port, uint32_t to)
{
    papp_addr_t a = { .family = PAPP_AF_INET, .port = port };
    memcpy(a.ip, s_net3, 3);
    a.ip[3] = (uint8_t)last;
    for (int tries = 0; tries < 20 && !s_quit; tries++) {
        int err = 0;
        papp_sock_t *so = net->socket(PAPP_SOCK_TCP, &err);
        if (!so) { papp_delay_ms(40); continue; }
        int r = net->connect(so, &a, to);
        net->close(so);
        if (r == PAPP_E_OK) return 1;
        if (r == PAPP_E_REFUSED || r == PAPP_E_RESET) return 0;
        if (r == PAPP_E_LIMIT || r == PAPP_E_NOMEM) { papp_delay_ms(40); continue; }
        return -1;
    }
    return -1;
}

/* Raw HTTP GET on a plain port: fills server/title/realm, returns status (or <0). auth: "" none,
 * else the Authorization header value to send (default-password test). */
static int http_probe(const papp_if_net_t *net, int last, uint16_t port, const char *authhdr,
                      char *server, int slen, char *title, int tlen, char *realm, int rlen)
{
    if (server) server[0] = 0;
    if (title) title[0] = 0;
    if (realm) realm[0] = 0;
    papp_addr_t a = { .family = PAPP_AF_INET, .port = port };
    memcpy(a.ip, s_net3, 3);
    a.ip[3] = (uint8_t)last;
    int err = 0;
    papp_sock_t *so = net->socket(PAPP_SOCK_TCP, &err);
    if (!so) return -1;
    if (net->connect(so, &a, 1500) != PAPP_E_OK) { net->close(so); return -1; }
    char req[256];
    int n = snprintf(req, sizeof(req), "GET / HTTP/1.0\r\nHost: 192.168.%u.%u\r\nUser-Agent: nh-auditor\r\n%s%s\r\n",
                     s_net3[2], (unsigned)last, authhdr && authhdr[0] ? "Authorization: " : "",
                     authhdr && authhdr[0] ? authhdr : "");
    if (authhdr && authhdr[0]) {    /* close the Authorization line */
        n = snprintf(req, sizeof(req), "GET / HTTP/1.0\r\nHost: h\r\nUser-Agent: nh-auditor\r\nAuthorization: %s\r\n\r\n", authhdr);
    } else {
        n = snprintf(req, sizeof(req), "GET / HTTP/1.0\r\nHost: h\r\nUser-Agent: nh-auditor\r\n\r\n");
    }
    net->send(so, req, n, 1500);
    char buf[1600];
    int got = 0, r;
    while (got < (int)sizeof(buf) - 1 && (r = net->recv(so, buf + got, sizeof(buf) - 1 - got, 1500)) > 0)
        got += r;
    net->close(so);
    buf[got] = 0;
    if (got < 12 || strncmp(buf, "HTTP/", 5)) return -1;
    int status = atoi(buf + 9);
    /* headers are case-insensitive; make a lowercased copy of the header block for searching */
    for (char *p = buf; *p; p++) {
        if (server && !strncasecmp(p, "\nServer:", 8)) {
            const char *v = p + 8; while (*v == ' ') v++;
            int k = 0; while (v[k] && v[k] != '\r' && v[k] != '\n' && k < slen - 1) { server[k] = v[k]; k++; } server[k] = 0;
        }
        if (realm && !strncasecmp(p, "\nWWW-Authenticate:", 18)) {
            const char *rp = ci_strstr(p, "realm=");
            if (rp) { rp += 6; if (*rp == '"') rp++; int k = 0; while (rp[k] && rp[k] != '"' && rp[k] != '\r' && k < rlen - 1) { realm[k] = rp[k]; k++; } realm[k] = 0; }
            else { snprintf(realm, rlen, "si"); }
        }
    }
    if (title) {
        const char *t = ci_strstr(buf, "<title>");
        if (t) { t += 7; int k = 0; while (t[k] && t[k] != '<' && t[k] != '\r' && t[k] != '\n' && k < tlen - 1) { title[k] = t[k]; k++; } title[k] = 0; }
    }
    return status;
}

/* RTSP DESCRIBE: 401 (good, asks for a password) · 200 (BAD, open video) · -1 no answer. realm filled. */
static int rtsp_probe(const papp_if_net_t *net, int last, char *realm, int rlen)
{
    if (realm) realm[0] = 0;
    papp_addr_t a = { .family = PAPP_AF_INET, .port = 554 };
    memcpy(a.ip, s_net3, 3);
    a.ip[3] = (uint8_t)last;
    int err = 0;
    papp_sock_t *so = net->socket(PAPP_SOCK_TCP, &err);
    if (!so) return -1;
    if (net->connect(so, &a, 1500) != PAPP_E_OK) { net->close(so); return -1; }
    char req[160];
    int n = snprintf(req, sizeof(req), "DESCRIBE rtsp://192.168.%u.%u/ RTSP/1.0\r\nCSeq: 1\r\n\r\n", s_net3[2], (unsigned)last);
    net->send(so, req, n, 1500);
    char buf[700];
    int got = 0, r;
    while (got < (int)sizeof(buf) - 1 && (r = net->recv(so, buf + got, sizeof(buf) - 1 - got, 1500)) > 0) got += r;
    net->close(so);
    buf[got] = 0;
    if (strncmp(buf, "RTSP/", 5)) return -1;
    int status = atoi(buf + 9);
    if (realm) { const char *rp = ci_strstr(buf, "realm="); if (rp) { rp += 6; if (*rp == '"') rp++; int k = 0; while (rp[k] && rp[k] != '"' && k < rlen - 1) { realm[k] = rp[k]; k++; } realm[k] = 0; } }
    return status;
}

/* ── the sweep (phase 0): who is up ───────────────────────────────────── */
static int sweep_worker(void *arg)
{
    (void)arg;
    const papp_if_net_t *net = papp_net();
    for (;;) {
        papp_mutex_lock(s_mx);
        int i = ++s_next;
        papp_mutex_unlock(s_mx);
        if (i > 254 || s_quit) break;
        bool alive = false;
        uint32_t open = 0;
        for (int k = 0; k < NPROBE; k++) {
            int r = try_port(net, i, PROBE[k], 450);
            if (r >= 0) alive = true;
        }
        if (alive && !s_quit)
            for (int k = 0; k < NPORT && !s_quit; k++)
                if (try_port(net, i, PORTS[k].port, 500) == 1) open |= 1u << k;
        papp_mutex_lock(s_mx);
        if (!s_h[i].me) { s_h[i].alive = alive; s_h[i].open = open; if (alive) s_alive++; }
        s_done++;
        papp_mutex_unlock(s_mx);
    }
    return 0;
}

/* ── UPnP (SSDP): which hosts answer M-SEARCH ─────────────────────────── */
static void ssdp_scan(void)
{
    const papp_if_net_t *net = papp_net();
    int err = 0;
    papp_sock_t *so = net->socket(PAPP_SOCK_UDP, &err);
    if (!so) return;
    net->set_opt(so, PAPP_SO_BROADCAST, 1);
    papp_addr_t grp = { .family = PAPP_AF_INET, .port = 1900, .ip = { 239, 255, 255, 250 } };
    const char *m = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    for (int i = 0; i < 3; i++) net->sendto(so, m, strlen(m), &grp);
    int64_t until = papp_time_us() + 4000000;
    char buf[800];
    papp_addr_t from;
    while (papp_time_us() < until && !s_quit) {
        int r = net->recvfrom(so, buf, sizeof(buf) - 1, &from, 600);
        if (r <= 0) continue;
        if (from.ip[0] == s_net3[0] && from.ip[1] == s_net3[1] && from.ip[2] == s_net3[2]) {
            int last = from.ip[3];
            papp_mutex_lock(s_mx);
            if (!s_h[last].upnp) { s_h[last].upnp = 1; s_upnp_total++; }
            s_h[last].alive = 1;
            papp_mutex_unlock(s_mx);
        }
    }
    net->close(so);
}

/* ── the audit (phase 1): banners, weaknesses, default-password test ──── */
static void addline(host_t *h, uint8_t risk, const char *fmt, ...)
{
    char line[160];
    va_list ap; va_start(ap, fmt); vsnprintf(line, sizeof(line), fmt, ap); va_end(ap);
    const char *tag = risk >= 3 ? "[!] " : risk == 2 ? "[*] " : risk == 1 ? "[-] " : "[ ] ";
    int len = strlen(h->detail);
    snprintf(h->detail + len, sizeof(h->detail) - len, "%s%s\n", tag, line);
    if (risk > h->risk) h->risk = risk;
}

/* a dim "how to fix" line under the finding above it */
static void addfix(host_t *h, const char *fix)
{
    if (!fix) return;
    int len = strlen(h->detail);
    snprintf(h->detail + len, sizeof(h->detail) - len, "    Arreglo: %s\n", fix);
}

/* a short "how to fix it" line for a port, or NULL */
static const char *fix_for(uint16_t port)
{
    switch (port) {
        case 80: case 8080: case 8888: case 5000:
            return "Entra a ese panel solo desde la red local y, si el equipo lo permite, usa https.";
        case 23: return "Entra en su configuracion y apaga Telnet. Si necesitas acceso remoto, usa SSH.";
        case 21: return "Apaga el FTP o cambialo por SFTP, y ponle una buena contrasena.";
        case 445: case 139: return "Comparte solo lo justo y con contrasena; apaga SMBv1 en Windows.";
        case 1883: return "Pon usuario, contrasena y TLS en el broker MQTT; no lo dejes abierto.";
        case 22: return "Cambia la clave de fabrica por una larga; mejor aun, entra por llave SSH.";
        case 9100: case 631: case 515: return "Limita quien puede imprimir y pon clave al panel web de la impresora.";
        case 1080: return "Si tu no pusiste ese proxy, ese aparato puede estar comprometido: investiga.";
        case 7547: return "Lo gestiona el operador. Si no lo usas, pide que lo cierren.";
        case 554: case 37777: return "Clave propia (no la de la etiqueta) y, si puedes, una red/VLAN aparte para las camaras.";
    }
    return NULL;
}

static bool has(host_t *h, uint16_t port)
{
    for (int k = 0; k < NPORT; k++) if (PORTS[k].port == port) return (h->open & (1u << k)) != 0;
    return false;
}

/* GET a path (with an optional Authorization header) into body; returns the HTTP status or <0. */
static int http_get_body(const papp_if_net_t *net, int last, uint16_t port, const char *authhdr,
                         const char *path, char *body, int blen)
{
    body[0] = 0;
    papp_addr_t a = { .family = PAPP_AF_INET, .port = port };
    memcpy(a.ip, s_net3, 3);
    a.ip[3] = (uint8_t)last;
    int err = 0;
    papp_sock_t *so = net->socket(PAPP_SOCK_TCP, &err);
    if (!so) return -1;
    if (net->connect(so, &a, 2000) != PAPP_E_OK) { net->close(so); return -1; }
    char req[320];
    int n = (authhdr && authhdr[0])
        ? snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: h\r\nUser-Agent: nh-auditor\r\nAuthorization: %s\r\nConnection: close\r\n\r\n", path, authhdr)
        : snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: h\r\nUser-Agent: nh-auditor\r\nConnection: close\r\n\r\n", path);
    net->send(so, req, n, 2000);
    int got = 0, r;
    while (got < blen - 1 && (r = net->recv(so, body + got, blen - 1 - got, 2000)) > 0) got += r;
    net->close(so);
    body[got] = 0;
    if (strncmp(body, "HTTP/", 5)) return -1;
    return atoi(body + 9);
}

/* Pull the Wi-Fi key out of a router/AP we have just logged into (default password). Best effort:
 * many devices hide the key, so this works only where the equipment shows it to its admin. The
 * value must look like a WPA key (8..63 chars) and not be a placeholder of asterisks/dots. */
static bool looks_like_key(const char *v, int len)
{
    if (len < 8 || len > 63) return false;
    int stars = 0, dots = 0;
    for (int k = 0; k < len; k++) {
        if (v[k] == '*') stars++;
        if (v[k] == '.' || (unsigned char)v[k] == 0xB7) dots++;
        if (v[k] < 0x20 || v[k] == '<' || v[k] == '>' || v[k] == '"') return false;
    }
    return stars < len / 2 && dots < len / 2;      /* not a row of **** or .... */
}

static bool is_ssid(const char *v, int len) { return len >= 1 && len <= 32 && v[0] > 0x20; }

/* In one page, find the quoted value next to any of the field names. keylike: must look like a WPA
 * key; else just a short string (for the SSID). Copies the value in its original case. */
static bool grab_near(const char *page, const char *const *names, int nn, bool keylike, char *out, int outlen)
{
    for (int ni = 0; ni < nn; ni++) {
        const char *k = page;
        while ((k = ci_strstr(k, names[ni])) != NULL) {
            const char *q = k + strlen(names[ni]);
            const char *vp = ci_strstr(q, "value");            /* prefer value="..." when near */
            const char *scan = (vp && vp < q + 120) ? vp : q;
            for (const char *s = scan; *s && s < scan + 120; s++) {
                if (*s == '"' || *s == '\'') {
                    char quote = *s; const char *e = s + 1; int len = 0;
                    while (e[len] && e[len] != quote && len < 80) len++;
                    bool ok = keylike ? looks_like_key(e, len) : is_ssid(e, len);
                    if (ok) { if (len < outlen) { memcpy(out, e, len); out[len] = 0; } return true; }
                    s = e + len;
                }
            }
            k = q;
        }
    }
    return false;
}

static const char *WIFI_KEYS[] = {
    "wpapsk", "wpa_psk", "wl_wpa_psk", "pskvalue", "passphrase", "wpakey", "wlan_key",
    "keypassphrase", "wifipassword", "wifikey", "pre_shared_key", "wpa2psk", "psk_key",
    "network_key", "securitykey", "preshared", "pskpasswd", "wl_key",
};
static const char *SSID_NAMES[] = { "ssid", "essid", "wlanssid", "networkname", "wifi_name", "wl_ssid" };

/* Fetch each page (with the given auth), search for the Wi-Fi key and the SSID. bit 1 = key, bit 2 = ssid. */
static int scan_wifi_cfg(const papp_if_net_t *net, int last, uint16_t port, const char *authhdr,
                         const char *const *paths, int npaths, char *page, int pagelen,
                         char *key, int keylen, char *ssid, int ssidlen)
{
    int got = 0;
    key[0] = ssid[0] = 0;
    for (int pi = 0; pi < npaths && !s_quit && got != 3; pi++) {
        int st = http_get_body(net, last, port, authhdr, paths[pi], page, pagelen);
        if (st < 200 || st >= 400) continue;
        if (!(got & 1) && grab_near(page, WIFI_KEYS, (int)(sizeof(WIFI_KEYS) / sizeof(*WIFI_KEYS)), true, key, keylen)) got |= 1;
        if (!(got & 2) && grab_near(page, SSID_NAMES, (int)(sizeof(SSID_NAMES) / sizeof(*SSID_NAMES)), false, ssid, ssidlen)) got |= 2;
    }
    return got;
}

static const char *ROUTER_PATHS[] = {
    "/", "/wireless.html", "/wlan.html", "/wifi.html", "/wlbasic.html", "/wlsecurity.html",
    "/html/wireless.html", "/status.html", "/admin/wireless.htm", "/wlwpa.html",
    "/net_wifi.html", "/wireless_basic.html", "/WLG_wireless.html", "/cgi-bin/luci",
};
static const char *PRINTER_PATHS[] = {    /* printer embedded web servers (HP/Epson/Brother/Canon...) */
    "/", "/hp/device/NetworkWireless", "/DevMgmt/NetAppsDyn.xml", "/IoMgmt/Adapters",
    "/PRESENTATION/ADVANCED/NETWORK_WLAN/TOP", "/wlan.html", "/network/wireless.html",
    "/net/wireless/wireless.html", "/general/status.html", "/netconf.html", "/network.html",
    "/cgi-bin/dynamic/printer/config/reports/devicestatus.html", "/webconfig/wlan.html",
};

static void audit_host(const papp_if_net_t *net, int i)
{
    host_t *h = &s_h[i];
    h->detail[0] = 0;
    h->risk = 0;
    bool camera = has(h, 554) || has(h, 37777);
    char server[64], title[64], realm[64];

    /* web panels */
    uint16_t webports[] = { 80, 8080, 8888, 5000 };
    for (int w = 0; w < 4; w++) {
        if (!has(h, webports[w])) continue;
        int st = http_probe(net, i, webports[w], "", server, sizeof(server), title, sizeof(title), realm, sizeof(realm));
        if (st < 0) continue;
        /* http is always unencrypted: that is the real, provable issue */
        addline(h, 1, "Panel web %u sin cifrar (http): la clave viaja en claro por la red", webports[w]);
        addfix(h, fix_for(webports[w]));
        if (st == 401 || realm[0]) {
            /* a browser login box (HTTP Basic): try a few well-known defaults, never on cameras */
            if (!camera) {
                const char *creds[] = { "admin:admin", "admin:", "admin:password", "admin:1234", "root:root" };
                bool hit = false;
                for (int c = 0; c < 5 && !s_quit && !hit; c++) {
                    char raw[48], b[80], hdr[96];
                    snprintf(raw, sizeof(raw), "%s", creds[c]);
                    b64enc(raw, b, strlen(raw));
                    snprintf(hdr, sizeof(hdr), "Basic %s", b);
                    int s2 = http_probe(net, i, webports[w], hdr, NULL, 0, NULL, 0, NULL, 0);
                    if (s2 >= 200 && s2 < 300) {
                        addline(h, 3, "ENTRA con la clave por defecto \"%s\"", creds[c]);
                        addfix(h, "Entra ya con esa clave y cambiala por una larga y distinta en cada aparato.");
                        /* we are in: try to read this device's own Wi-Fi name and key (to recover access) */
                        char *page = malloc(16384);
                        char wifi[80], ssid[40];
                        if (page) {
                            int g = scan_wifi_cfg(net, i, webports[w], hdr, ROUTER_PATHS,
                                                  (int)(sizeof(ROUTER_PATHS) / sizeof(*ROUTER_PATHS)),
                                                  page, 16384, wifi, sizeof(wifi), ssid, sizeof(ssid));
                            if (g & 2) addline(h, 1, "Red WiFi de este equipo: %s", ssid);
                            if (g & 1) addline(h, 3, "Clave WiFi leida de este equipo: %s", wifi);
                            else addline(h, 1, "Entre, pero no muestra la clave WiFi. Leela a mano en su panel (apartado WiFi)");
                            free(page);
                        }
                        hit = true;
                    }
                    papp_delay_ms(150);
                }
                if (!hit) addline(h, 0, "Pide usuario y clave (no entra con las claves por defecto que he probado)");
            }
        } else if (st >= 200 && st < 400) {
            /* a 200 is usually just the login page served over http; only a page with no login at all is open */
            bool login = title[0] && (ci_strstr(title, "login") || ci_strstr(title, "sign"));
            if (!login && !camera && !title[0])
                addline(h, 2, "Panel web %u responde sin pedir nada. Comprueba a mano si tiene login", webports[w]);
        }
        if (server[0] && !ci_strstr(server, "Error")) addline(h, 0, "Servidor %u: %s", webports[w], server);
    }
    if (has(h, 8080) || has(h, 80)) {}
    /* cameras */
    if (has(h, 554)) {
        int st = rtsp_probe(net, i, realm, sizeof(realm));
        if (st == 200) { addline(h, 3, "Camara con VIDEO ABIERTO: cualquiera lo ve sin clave"); addfix(h, fix_for(554)); }
        else if (st == 401 || realm[0]) { addline(h, 1, "Camara: pide clave (bien). Que no sea la de la etiqueta"); addfix(h, fix_for(554)); }
    }
    if (has(h, 37777) && !has(h, 554)) {
        addline(h, 1, "Camara Dahua/Imou (37777). Comprueba que la clave no sea la de la etiqueta");
        addfix(h, fix_for(37777));
    }
    /* printers: their web server often holds the Wi-Fi it is joined to, sometimes without a password */
    bool printer = has(h, 9100) || has(h, 631) || has(h, 515);
    if (printer && (has(h, 80) || has(h, 8080) || has(h, 443))) {
        uint16_t pport = has(h, 80) ? 80 : has(h, 8080) ? 8080 : 443;
        char *page = malloc(16384);
        char wifi[80], ssid[40];
        if (page) {
            /* printer web servers are usually open on the LAN; if not, a couple of defaults */
            const char *auths[] = { "", "Basic YWRtaW46YWRtaW4=" /*admin:admin*/, "Basic YWRtaW46" /*admin:*/ };
            int g = 0;
            for (int ai = 0; ai < 3 && !(g & 1); ai++)
                g |= scan_wifi_cfg(net, i, pport, auths[ai], PRINTER_PATHS,
                                   (int)(sizeof(PRINTER_PATHS) / sizeof(*PRINTER_PATHS)),
                                   page, 16384, wifi, sizeof(wifi), ssid, sizeof(ssid));
            if (g & 2) addline(h, 1, "Impresora: red WiFi a la que esta unida: %s", ssid);
            if (g & 1) { addline(h, 3, "Impresora: clave WiFi leida de su configuracion: %s", wifi);
                addfix(h, "Apunta esa clave; con ella conectas equipos nuevos a esa red."); }
            else if (g & 2) addline(h, 1, "Impresora: ve a su panel web, apartado Red/WiFi, y mira si muestra la clave");
            free(page);
        }
    }
    /* the rest, from the port table */
    for (int k = 0; k < NPORT; k++) {
        if (!(h->open & (1u << k))) continue;
        uint16_t p = PORTS[k].port;
        if (p == 80 || p == 8080 || p == 8888 || p == 5000 || p == 554 || p == 37777) continue;
        addline(h, PORTS[k].risk, "%s (%u): %s", PORTS[k].name, p, PORTS[k].why);
        if (PORTS[k].risk >= 1) addfix(h, fix_for(p));
    }
    if (h->upnp) { addline(h, 1, "UPnP activo: anuncia servicios a toda la red (y puede abrir puertos del router solo)");
        addfix(h, "Apaga UPnP en el router para que ningun aparato abra puertos a Internet solo."); }
    if (h->detail[0] == 0) addline(h, 0, "Nada abierto que destaque");
    h->done = 1;
}

/* alive hosts, worst risk first */
static int order[256], s_norder;
static void rebuild_order(void)
{
    s_norder = 0;
    for (int i = 1; i < 255; i++) if (s_h[i].alive && !s_h[i].me) order[s_norder++] = i;
    for (int a = 0; a < s_norder; a++)        /* insertion sort by risk desc */
        for (int b = a + 1; b < s_norder; b++)
            if (s_h[order[b]].risk > s_h[order[a]].risk) { int t = order[a]; order[a] = order[b]; order[b] = t; }
}

/* ── the final report, written to the SD card ─────────────────────────── */
static char s_report_path[64];
static volatile bool s_report_ok;

static void write_report(void)
{
    const papp_if_fs_t *fs = papp_fs();
    if (!fs) return;
    fs->mkdir("/sd/auditor");
    papp_datetime_t t;
    char stamp[20] = "sin-fecha";
    if (papp_local_time(&t) && t.year >= 2024)
        snprintf(stamp, sizeof(stamp), "%04d%02d%02d_%02d%02d%02d", t.year, t.month, t.day, t.hour, t.minute, t.second);
    snprintf(s_report_path, sizeof(s_report_path), "/sd/auditor/informe_%s.txt", stamp);
    papp_file_t *f = fs->open(s_report_path, "w");
    if (!f) { snprintf(s_report_path, sizeof(s_report_path), "/sd/auditor/informe.txt"); f = fs->open(s_report_path, "w"); }
    if (!f) return;
    char b[640];
    int n = snprintf(b, sizeof(b),
        "INFORME DE AUDITORIA DE RED - NANOHUMANO LABS\r\n"
        "=============================================\r\n"
        "Red: 192.168.%u.0/24    Fecha: %s\r\n"
        "Aparatos vivos: %d    Avisos: %d    Graves: %d    UPnP: %d\r\n\r\n"
        "Leyenda:  [!] grave, arreglalo ya   [*] protegelo   [-] para mirar   [ ] informativo\r\n\r\n",
        s_net3[2], stamp, s_alive, s_warn, s_bad, s_upnp_total);
    fs->write(f, b, n);

    /* a vulnerabilities / passwords summary first */
    n = snprintf(b, sizeof(b), "-- RESUMEN DE VULNERABILIDADES Y CLAVES --\r\n");
    fs->write(f, b, n);
    bool any = false;
    for (int pass = 3; pass >= 2; pass--)
        for (int o = 0; o < s_norder; o++) {
            int i = order[o]; host_t *h = &s_h[i];
            if (h->risk != pass) continue;
            for (char *p = h->detail, *nl; *p; p = nl ? nl + 1 : p + strlen(p)) {
                nl = strchr(p, '\n');
                int ln = nl ? (int)(nl - p) : (int)strlen(p);
                if (!strncmp(p, "[!]", 3) || !strncmp(p, "[*]", 3)) {
                    n = snprintf(b, sizeof(b), "192.168.%u.%-3u  %.*s\r\n", s_net3[2], (unsigned)i, ln, p);
                    fs->write(f, b, n); any = true;
                }
                if (!nl) break;
            }
        }
    if (!any) { n = snprintf(b, sizeof(b), "Ninguna vulnerabilidad grave detectada. Bien.\r\n"); fs->write(f, b, n); }

    /* then every host in full */
    n = snprintf(b, sizeof(b), "\r\n-- DETALLE POR APARATO --\r\n");
    fs->write(f, b, n);
    for (int o = 0; o < s_norder; o++) {
        int i = order[o]; host_t *h = &s_h[i];
        n = snprintf(b, sizeof(b), "\r\n192.168.%u.%u   %s   [%s]\r\n", s_net3[2], (unsigned)i,
                     h->name[0] ? h->name : "(desconocido)",
                     h->risk >= 3 ? "GRAVE" : h->risk == 2 ? "protegelo" : h->risk == 1 ? "revisar" : "ok");
        fs->write(f, b, n);
        /* turn the [tag] markers into words for the file */
        for (char *p = h->detail, *nl; *p; p = nl ? nl + 1 : p + strlen(p)) {
            nl = strchr(p, '\n');
            int ln = nl ? (int)(nl - p) : (int)strlen(p);
            if (ln > 0) { n = snprintf(b, sizeof(b), "   %.*s\r\n", ln, p); fs->write(f, b, n); }
            if (!nl) break;
        }
    }
    n = snprintf(b, sizeof(b),
        "\r\n-- RECOMENDACIONES --\r\n"
        "1. Cambia toda clave por defecto o en blanco que aparezca arriba.\r\n"
        "2. Camaras: usa una clave propia, no la de la etiqueta; ponlas en una VLAN aparte.\r\n"
        "3. Apaga Telnet, FTP y UPnP donde se pueda.\r\n"
        "4. Paneles web sin cifrar (http): usa https o limita quien llega a ellos.\r\n"
        "5. Router: comprueba que no reenvie puertos a Internet sin querer.\r\n");
    fs->write(f, b, n);
    fs->close(f);
    s_report_ok = true;
}

/* ── the run, in its own thread ───────────────────────────────────────── */
static int run_thread(void *arg)
{
    (void)arg;
    const papp_if_net_t *net = papp_net();
    if (net->up(15000) != PAPP_E_OK) { s_phase = 2; return 0; }
    papp_net_info_t info; net->info(&info);
    memcpy(s_net3, info.ip, 3);
    s_me = info.ip[3];
    for (int i = 0; i < 256; i++) { s_h[i].me = (i == s_me); s_h[i].known = s_known[i][0] != 0; snprintf(s_h[i].name, sizeof(s_h[i].name), "%s", s_known[i]); }
    s_h[s_me].alive = 1; if (!s_h[s_me].name[0]) snprintf(s_h[s_me].name, 32, "Esta Tab5");

    papp_thread_t *t[WORKERS] = { 0 };
    for (int k = 0; k < WORKERS; k++) {
        papp_thread_cfg_t tc = { .name = "sweep", .stack_size = 6144, .prio = PAPP_PRIO_NORMAL, .core = -1 };
        t[k] = papp_thread_create(sweep_worker, NULL, &tc);
    }
    ssdp_scan();
    for (int k = 0; k < WORKERS; k++) if (t[k]) papp_thread_join(t[k], 600000, NULL);

    s_phase = 1;
    for (int i = 1; i < 255 && !s_quit; i++) {
        if (!s_h[i].alive || s_h[i].me) continue;
        audit_host(net, i);
        papp_mutex_lock(s_mx);
        if (s_h[i].risk >= 3) s_bad++;
        else if (s_h[i].risk >= 1) s_warn++;
        papp_mutex_unlock(s_mx);
    }
    rebuild_order();
    write_report();
    s_phase = 2;
    return 0;
}

/* ── UI ───────────────────────────────────────────────────────────────── */
static uint16_t risk_color(int r) { return r >= 3 ? C_RED : r == 2 ? C_ORANGE : r == 1 ? C_MINT : C_FAINT; }

#define ROWS 9
static void draw_progress(papp_surface_t *s)
{
    nh_begin(s);
    nh_header("Auditor", "revisando tu red como lo haria un desconocido", NULL);
    int done, alive, phase;
    papp_mutex_lock(s_mx); done = s_done; alive = s_alive; phase = s_phase; papp_mutex_unlock(s_mx);
    int pct = phase == 0 ? done * 100 / 254 : phase == 1 ? 100 : 100;
    char big[8]; snprintf(big, sizeof(big), "%d%%", pct);
    nh_big(true, W / 2 - nh_big_w(true, big) / 2, 210, big, C_MINT);
    int bx = 300, bw = W - 600, by = 440;
    ui_rrect(bx, by, bw, 26, 13, C_RAISED);
    ui_fill(bx + 3, by + 3, (bw - 6) * pct / 100, 20, C_MINT);
    char t[96];
    if (phase == 0) snprintf(t, sizeof(t), "Buscando aparatos... %d de 254   (%d encontrados)", done, alive);
    else snprintf(t, sizeof(t), "Analizando %d aparatos y sus puntos debiles...", alive);
    ui_text_c(ui_med, W / 2, 510, t, C_DIM);
    ui_text_c(ui_small, W / 2, 560, "Solo mira y hace conexiones normales. No ataca ni tumba nada.", C_FAINT);
    ui_end(s);
}

static void draw_results(papp_surface_t *s)
{
    nh_begin(s);
    char sub[80];
    snprintf(sub, sizeof(sub), "%d aparatos   %d avisos   %d graves", s_alive, s_warn, s_bad);
    nh_header("Auditor", sub, NULL);
    nh_button(W - 250, 20, 150, 44, "Repetir", true, ID_RESCAN);

    /* left: the list */
    int lx = 24, lw = 560, top = 104, rh = 60;
    int pages = (s_norder + ROWS - 1) / ROWS; if (pages < 1) pages = 1;
    if (s_page >= pages) s_page = pages - 1;
    for (int r = 0; r < ROWS; r++) {
        int idx = s_page * ROWS + r; s_rowhost[r] = -1;
        if (idx >= s_norder) continue;
        int i = order[idx]; s_rowhost[r] = i; host_t *h = &s_h[i];
        int y = top + r * rh;
        bool on = i == s_sel;
        ui_rrect(lx, y, lw, rh - 6, 10, ui_pressed_color(ID_HOST + r, on ? C_RAISED : C_PANEL));
        ui_fill(lx + 10, y + 12, 6, rh - 30, risk_color(h->risk));
        char ipn[48]; snprintf(ipn, sizeof(ipn), "192.168.%u.%u", s_net3[2], (unsigned)i);
        ui_text_l(ui_med, lx + 28, y + 16, ipn, on ? C_TEXT : C_DIM);
        ui_text_r(ui_small, lx + lw - 16, y + 16, h->name[0] ? h->name : (h->known ? "" : "desconocido"),
                  h->name[0] ? C_FAINT : C_ORANGE);
        /* count open ports */
        int np = 0; for (int k = 0; k < NPORT; k++) if (h->open & (1u << k)) np++;
        char meta[40]; snprintf(meta, sizeof(meta), "%d puertos%s", np, h->upnp ? " · UPnP" : "");
        ui_text_l(ui_small, lx + 28, y + 40, meta, C_FAINT);
        ui_hit(lx, y, lw, rh - 6, ID_HOST + r, UI_TAP);
    }
    if (pages > 1) {
        nh_button(lx, top + ROWS * rh + 6, 120, 46, "< Antes", false, ID_PREV);
        nh_button(lx + 140, top + ROWS * rh + 6, 120, 46, "Mas >", false, ID_NEXT);
        char pg[24]; snprintf(pg, sizeof(pg), "%d / %d", s_page + 1, pages);
        ui_text_l(ui_med, lx + 290, top + ROWS * rh + 28, pg, C_FAINT);
    }

    /* right: detail of the selected host */
    int dx = 612, dw = W - dx - 24;
    ui_rrect(dx, top, dw, H - top - 20, 12, C_PANEL);
    if (s_sel < 0) {
        ui_text_c(ui_med, dx + dw / 2, 300, "Toca un aparato", C_FAINT);
        ui_text_c(ui_small, dx + dw / 2, 340, "para ver que tiene abierto y que arreglar", C_FAINT);
    } else {
        host_t *h = &s_h[s_sel];
        char ipn[48]; snprintf(ipn, sizeof(ipn), "192.168.%u.%u", s_net3[2], (unsigned)s_sel);
        ui_text_l(ui_med, dx + 24, top + 30, ipn, C_TEXT);
        ui_fill(dx + 24, top + 54, 180, 4, risk_color(h->risk));
        const char *rl = h->risk >= 3 ? "GRAVE" : h->risk == 2 ? "Protegelo" : h->risk == 1 ? "Para mirar" : "Correcto";
        ui_text_r(ui_med, dx + dw - 24, top + 30, rl, risk_color(h->risk));
        if (h->name[0]) ui_text_l(ui_small, dx + 24, top + 70, h->name, C_FAINT);
        ui_text_wrap(ui_small, dx + 24, top + 96, dw - 48, h->detail, C_DIM, 18);
    }
    ui_end(s);
}

static void act(int id, int x)
{
    (void)x;
    if (id == NH_ID_CLOSE) { s_quit = true; return; }
    if (s_phase != 2) return;
    if (id == ID_RESCAN) {
        for (int i = 0; i < 256; i++) { s_h[i].alive = s_h[i].open = s_h[i].upnp = s_h[i].risk = s_h[i].done = 0; s_h[i].detail[0] = 0; }
        s_next = s_done = s_alive = s_warn = s_bad = s_upnp_total = 0; s_sel = -1; s_page = 0; s_phase = 0;
        papp_thread_cfg_t tc = { .name = "audit", .stack_size = 8192, .prio = PAPP_PRIO_NORMAL, .core = -1 };
        papp_thread_create(run_thread, NULL, &tc);
    } else if (id == ID_PREV && s_page > 0) s_page--;
    else if (id == ID_NEXT) s_page++;
    else if (id >= ID_HOST && id < ID_HOST + ROWS) { int i = s_rowhost[id - ID_HOST]; if (i >= 0) s_sel = i; }
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    papp_surface_t *s = ui_open();
    if (!s) return 1;
    s_mx = papp_mutex_create(false);
    s_h = calloc(256, sizeof(host_t));
    if (!s_h) return 1;
    load_known();
    papp_thread_cfg_t tc = { .name = "audit", .stack_size = 8192, .prio = PAPP_PRIO_NORMAL, .core = -1 };
    papp_thread_create(run_thread, NULL, &tc);

    int last_phase = -1;
    while (!papp_exit_requested() && !s_quit) {
        if (s_phase == 2 && last_phase != 2) { rebuild_order(); last_phase = 2; }
        ui_touch(s, act);
        if (s_phase == 2) draw_results(s); else draw_progress(s);
        papp_delay_ms(s_phase == 2 ? 40 : 120);
    }
    s_quit = true;
    papp_delay_ms(300);
    return 0;
}
