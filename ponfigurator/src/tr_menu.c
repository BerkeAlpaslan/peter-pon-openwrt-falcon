// SPDX-License-Identifier: GPL-2.0-only
/*
 * ponfigurator: a module whose login is a menu, not a shell (tr_menu.h) — the vendor's firmware of the Zyxel PMG3000-D20B.
 *
 * WHAT IS THERE (read from that firmware's files). Its SSH server runs one script for every login, whatever command SSH asks for:
 * a telnet to a menu on the module itself, with a login of its own; the menu's command `linuxshell` is a second telnet, to a shell
 * on a terminal. The builds without that SSH server have the menu on the telnet port. On the way 0xFF is the telnets' own byte, CR is
 * changed, Ctrl-] ends a telnet, the terminal turns LF into CR LF and tabs into blanks, and every byte sent comes back as echo.
 * There is no stty, scp, base64 or sha256sum; there are uuencode, uudecode, md5sum and dd.
 *
 * WHAT IS DONE. One terminal: the menu's login, `linuxshell`, and in that shell a short script (SCRIPT) which stays for the session:
 * it reads a request, runs it as ONE `sh`, and answers. Commands, their input and what they print travel as base64 lines (uuencode -m),
 * each block with the md5 the module computed of it; a block that arrives damaged is asked for again, and a command that did is
 * never run. The script's own lines begin with '@', which base64 has not, so nothing a command prints can be taken for one; every
 * other line (banners, prompts, echo) is dropped.
 * AN EMPTY LINE MEANS NOTHING to that script, wherever it reads: V2.50's telnets send LF as CR LF and CR as CR LF, and over SSH there are two
 * of them in a row, so an empty line follows every line that is sent (V1.00's leave LF as it is).
 * THE ECHO is switched off without stty: a `read -s` in the background switches it off for as long as it waits, and killed there it
 * never switches it on again. Were it to stay on, it would cost time only: nothing is read from the module while it is sent to.
 *
 *   request   "R N" (run) or "I N" (run with input), answered "@P N go"; the command's block, answered "@P N c MD5"; "+" runs it, "-"
 *             drops it. I: "@P N in", the input's block (lines, then "====": uudecode's own end), "@P N got" once it was read or the
 *             command ended before it
 *   answer    "@P N o MD5" (stdout) or "@P N e MD5" (stderr), a block, "@P N ." — each answered "+", or "-": again. stdout comes as the
 *             command prints it (up to 64 KiB a block), stderr after it, and the output of a command with input after its input
 *   the end   "@P N end RC"
 * A command that is given up (a time limit, a stop, a reader that wants no more) loses its terminal, as one over SSH loses its channel;
 * the next command logs in again.
 */
#include "tr_menu.h"
#include "bar.h"
#include <stdlib.h>
#include <string.h>

/* the menu's logins that firmware is delivered with, tried in this order after the one the user gave: the documented one, and
 * the one of a module whose menu knows no other (its owner's word, GitHub #24) */
static const struct { const char *login, *password; } MAKER[] = { { "twmanu", "twmanu" }, { "admin", "1234" } };
#define NMAKER (sizeof MAKER / sizeof MAKER[0])

#define T_ASK 20000u                /* the menu's answer to one line; the script's to a request */
#define LINE_IN 570u                /* the bytes in one base64 line sent: 760 characters, below a terminal line's 4095 */
#define BAD_MAX 6u                  /* a block asked for this many times */

static const char SCRIPT[] =
	"PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; umask 077\n"
	"for o in /tmp/.ponf_sh.*; do [ -d \"/proc/${o##*.}\" ] || rm -rf \"$o\"; done\n"
	"D=/tmp/.ponf_sh.$$; mkdir $D || exit 1\n"
	"trap 'rm -rf $D' EXIT; trap 'exit 1' HUP TERM\n"
	"exec 4<&0\n"
	"( while read -s x; do :; done <&4 ) & p=$!\n"
	"sleep 1; kill -9 $p 2>/dev/null; wait $p 2>/dev/null\n"
	"Y() { y=; while [ -z \"$y\" ]; do read -r y <&4 || exit 1; done; }\n"
	"F() {\n"
	" while :; do\n"
	"  echo \"@P $i $1 $(md5sum <$2)\"; uuencode -m x <$2; echo \"@P $i .\"\n"
	"  while :; do Y; case $y in +) return 0 ;; -) break ;; esac; done\n"
	" done\n"
	"}\n"
	"echo; echo \"@P ready\"\n"
	"while read -r a i; do\n"
	" case $a in R|I) ;; *) continue ;; esac\n"
	" rm -f $D/*; echo \"@P $i go\"; uudecode -o $D/c 2>/dev/null\n"
	" echo \"@P $i c $(md5sum <$D/c 2>/dev/null)\"\n"
	" Y; [ \"$y\" = + ] || continue\n"
	" if [ $a = I ]; then\n"
	"  echo \"@P $i in\"; uudecode -o - 2>/dev/null | sh $D/c 4<&- >$D/o 2>$D/e; r=$?; echo \"@P $i got\"\n"
	"  if [ -s $D/o ]; then F o $D/o; fi\n"
	" else\n"
	"  { sh $D/c 4<&- </dev/null 2>$D/e; echo $? >$D/r; } | while dd bs=65536 count=1 of=$D/o 2>/dev/null && [ -s $D/o ]; do F o $D/o; done\n"
	"  read -r r <$D/r\n"
	" fi\n"
	" if [ -s $D/e ]; then F e $D/e; fi\n"
	" echo \"@P $i end $r\"\n"
	"done\n";
/* typed at the shell's prompt: the mark says that the line was taken, then the script's block is read (the line as it is echoed
 * does not hold the mark) */
#define START "echo \"@P\" 0; exec sh -c \"$(uudecode -o - 2>/dev/null)\"\n"

struct menu {
	const struct wire *w;
	void *ctx;
	char *login, *password;
	bool up;                            /* the script runs and waits for a request */
	unsigned n;                         /* the requests made */
	struct buf rx;                      /* what arrived and was not looked at yet */
	struct buf tx;                      /* what is to be sent */
	size_t txat;
};

struct menu *menu_new(const struct wire *w, void *ctx, const char *login, const char *password)
{
	struct menu *m = xcalloc(1, sizeof *m);
	m->w = w;
	m->ctx = ctx;
	m->login = xstrdup(login ? login : "");
	m->password = xstrdup(password ? password : "");
	return m;
}

static void menu_down(struct menu *m)
{
	m->w->close(m->ctx);
	m->up = false;
	buf_wipe(&m->rx);
	buf_wipe(&m->tx);
	m->txat = 0;
}

void menu_free(struct menu *m)
{
	if (!m)
		return;
	menu_down(m);
	for (volatile char *v = m->password; *v; v++)
		*v = 0;
	free(m->password);
	free(m->login);
	free(m);
}

/* data as lines of base64 between uuencode's two marks */
static void b64_lines(struct buf *b, const uint8_t *p, size_t n)
{
	static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	for (size_t i = 0; i < n; i += LINE_IN) {
		char l[LINE_IN / 3 * 4 + 1];
		size_t k = n - i < LINE_IN ? n - i : LINE_IN, o = 0;
		for (size_t j = 0; j < k; j += 3) {
			unsigned v = (unsigned)p[i + j] << 16 | (j + 1 < k ? (unsigned)p[i + j + 1] << 8 : 0) | (j + 2 < k ? p[i + j + 2] : 0);
			l[o++] = T[v >> 18];
			l[o++] = T[v >> 12 & 63];
			l[o++] = j + 1 < k ? T[v >> 6 & 63] : '=';
			l[o++] = j + 2 < k ? T[v & 63] : '=';
		}
		l[o++] = '\n';
		buf_add(b, l, o);
	}
}

static void b64_block(struct buf *b, const void *p, size_t n)
{
	buf_adds(b, "begin-base64 600 x\n");
	b64_lines(b, p, n);
	buf_adds(b, "====\n");
}

/* one line of base64 into out: false when it is none (its md5 decides about a block, so a stray line is only left out) */
static bool b64_line(const char *l, size_t n, struct buf *out)
{
	uint8_t d[4096];
	size_t o = 0;
	unsigned v = 0, k = 0, pad = 0;
	if (n % 4 || n / 4 * 3 > sizeof d)
		return false;
	for (size_t i = 0; i < n; i++) {
		char c = l[i];
		int x = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52
			: c == '+' ? 62 : c == '/' ? 63 : c == '=' ? 0 : -1;
		if (x < 0 || (pad && c != '='))
			return false;
		pad += c == '=';
		v = v << 6 | (unsigned)x;
		if (++k == 4) {
			d[o++] = (uint8_t)(v >> 16);
			d[o++] = (uint8_t)(v >> 8);
			d[o++] = (uint8_t)v;
			v = k = 0;
		}
	}
	if (pad > 2)
		return false;
	buf_add(out, d, o - pad);
	return true;
}

/* what can be sent and received now: 1 something moved, 0 nothing, -1 the connection ended */
static int move(struct menu *m)
{
	int moved = 0;
	char b[16384];
	if (m->txat < m->tx.n) {
		long w = m->w->wr(m->ctx, m->tx.p + m->txat, m->tx.n - m->txat);
		if (w < 0)
			return -1;
		if (w) {
			moved = 1;
			m->txat += (size_t)w;
			if (m->txat == m->tx.n) {
				buf_reset(&m->tx);
				m->txat = 0;
			}
		}
	}
	long n;
	while ((n = m->w->rd(m->ctx, b, sizeof b)) > 0) {
		moved = 1;
		buf_add(&m->rx, b, (size_t)n);
		if (m->rx.n > 1u << 20)
			break;
	}
	return n < 0 && !moved ? -1 : moved;
}

/* ---------------------------------------------------------------------------------------------------- the way in */
/* waits until one of the texts is there (its place in the list), or nothing more comes for quiet_ms after something did (-2);
 * -1: the time ran out, the connection ended or a stop was asked for. What was read up to the text is dropped, never kept or shown: it may
 * be the login's echo */
static int expect(struct transport *t, struct menu *m, const char *const *want, unsigned quiet_ms, unsigned limit_ms)
{
	uint64_t dl = now_ms() + limit_ms, last = 0;
	for (;;) {
		int first = -1;
		size_t at = 0;
		for (int i = 0; m->rx.n && want[i]; i++) {
			const char *h = strstr((const char *)m->rx.p, want[i]);
			if (h && (first < 0 || (size_t)(h - (const char *)m->rx.p) < at)) {
				first = i;
				at = (size_t)(h - (const char *)m->rx.p);
			}
		}
		if (first >= 0) {
			at += strlen(want[first]);
			memmove(m->rx.p, m->rx.p + at, m->rx.n - at + 1);
			m->rx.n -= at;
			return first;
		}
		int k = move(m);
		for (size_t i = 0; i < m->rx.n; i++)            /* (a NUL would hide what comes after it) */
			if (!m->rx.p[i])
				m->rx.p[i] = ' ';
		if (k < 0 || now_ms() >= dl || tr_stopped(t))
			return -1;
		if (k)
			last = now_ms();
		else if (quiet_ms && last && now_ms() - last >= quiet_ms)
			return -2;
		else
			m->w->wait(m->ctx, 50);
	}
}

static void say_line(struct menu *m, const char *s)
{
	buf_adds(&m->tx, s);
	buf_adds(&m->tx, "\n");              /* (never CR: the telnets change it, and the menu takes LF) */
}

/* one login at the menu and its shell: 0 the shell answers; 1 the menu refused this login, or its shell; -1 no menu, or none that answers */
static int way_in(struct transport *t, struct menu *m, const char *login, const char *password)
{
	static const char *const LOGIN[] = { "Login: ", NULL }, *const NAME[] = { "Password: ", "Invalid login", "Login: ", "# ", NULL },
		*const PASS[] = { "ncorrect password", "Login: ", "Password: ", "# ", NULL }, *const SHELL[] = { "% ", NULL },
		*const MARK[] = { "@P 0", "% ", NULL }, *const READY[] = { "@P ready", NULL };
	if (m->w->open(m->ctx, t->err, sizeof t->err))
		return -1;
	if (expect(t, m, LOGIN, 0, T_ASK))
		goto silent;
	/* (the telnets still settle how they talk: the menu drops a line that comes with their bytes) */
	expect(t, m, LOGIN, 300, 1000);
	say_line(m, login);
	int k = expect(t, m, NAME, 0, T_ASK);
	if (k == 1 || k == 2)
		return 1;
	if (k == 0) {
		say_line(m, password);
		k = expect(t, m, PASS, 0, T_ASK);
		if (k >= 0 && k < 3)
			return 1;
	}
	if (k < 0)
		goto silent;
	say_line(m, "linuxshell");
	k = expect(t, m, SHELL, 1000, T_ASK);
	if (k == 0)                                    /* "% There is no matched command.", as the menu says it */
		return 1;
	for (int i = 0; i < 3; i++) {
		say_line(m, "");
		buf_adds(&m->tx, START);
		k = expect(t, m, MARK, 0, 6000);
		if (k >= 0)
			break;
		if (bar_stopping() && !t->cleaning)
			return -1;
	}
	if (k == 1)
		return 1;
	if (k)
		goto silent;
	b64_block(&m->tx, SCRIPT, sizeof SCRIPT - 1);
	if (expect(t, m, READY, 0, T_ASK))
		goto silent;
	buf_reset(&m->rx);
	return 0;
silent:
	if (!t->err[0])
		snprintf(t->err, sizeof t->err, "the module's menu did not answer as this program knows it");
	return -1;
}

int menu_open(struct transport *t, struct menu *m)
{
	t->err[0] = 0;
	for (size_t i = 0; i <= NMAKER; i++) {
		const char *login = i ? MAKER[i - 1].login : m->login, *password = i ? MAKER[i - 1].password : m->password;
		if (i && !strcmp(m->login, login) && !strcmp(m->password, password))
			continue;                      /* (the user's own, refused already) */
		int k = way_in(t, m, login, password);
		if (!k) {
			m->up = true;
			return 0;
		}
		menu_down(m);
		if (k < 0)
			return -1;
	}
	snprintf(t->err, sizeof t->err, "the module's own menu refused the login %s, and the one it is delivered with", m->login);
	return -1;
}

/* ---------------------------------------------------------------------------------------------------- a command */
/* the next whole line that arrived, without its end: false when there is none yet. It stays valid until the next call */
static bool next_line(struct menu *m, struct buf *line)
{
	const char *e = m->rx.n ? memchr(m->rx.p, '\n', m->rx.n) : NULL;
	if (!e)
		return false;
	size_t n = (size_t)(e - (const char *)m->rx.p);
	buf_reset(line);
	buf_add(line, m->rx.p, n);
	while (line->n && line->p[line->n - 1] == '\r')
		line->p[--line->n] = 0;
	memmove(m->rx.p, e + 1, m->rx.n - n);            /* (its closing NUL too) */
	m->rx.n -= n + 1;
	return true;
}

int menu_run(struct transport *t, struct menu *m, const char *cmd, const void *in, size_t inlen, unsigned timeout_ms, unsigned still_ms,
	     tr_sink sink, void *sctx, struct tr_res *r)
{
	if (!m->up && menu_open(t, m)) {
		if (tr_stopped(t))
			return -1;                              /* (the connection stays: what is left on the module can be removed) */
		t->lost = true;
		return -1;
	}
	struct buf line = { 0 }, block = { 0 };
	uint64_t dl = now_ms() + T_ASK, moved = now_ms();
	char me[24], md5[33] = "", want[33], got[33];
	unsigned bad = 0;
	size_t enc = 0, told = 0;                        /* the input: encoded so far, told to the progress so far */
	bool running = false, input = false, inside = false, ended = false, stop = false;
	int ret = 0, kind = 0;
	md5_hex(cmd, strlen(cmd), want);
again:
	snprintf(me, sizeof me, "@P %u ", ++m->n);
	buf_printf(&m->tx, "%c %u\n", inlen ? 'I' : 'R', m->n);
	while (!ended) {
		/* the input goes as the connection takes it, a few lines at a time */
		if (input && enc < inlen && m->tx.n - m->txat < 8192) {
			size_t k = inlen - enc < LINE_IN * 32 ? inlen - enc : LINE_IN * 32;
			b64_lines(&m->tx, (const uint8_t *)in + enc, k);
			enc += k;
			if (enc == inlen)
				buf_adds(&m->tx, "====\n");
		}
		int k = move(m);
		if (k < 0) {
			snprintf(t->err, sizeof t->err, "reading from the module failed: the session ended");
			t->lost = true;
			ret = -1;
			break;
		}
		if (told < enc) {
			size_t left = (m->tx.n - m->txat) / 4 * 3, now = enc > left ? enc - left : 0;
			if (now > told) {
				bar_bytes(BAR_SENT, now - told);
				told = now;
			}
		}
		if (k) {
			moved = now_ms();
			bar_bytes(BAR_NONE, 1);
		}
		while (!ended && !stop && next_line(m, &line)) {
			const char *l = buf_str(&line), *a = l + strlen(me);
			if (strncmp(l, me, strlen(me))) {
				if (inside && strncmp(l, "begin-base64 ", 13) && strcmp(l, "===="))
					b64_line(l, line.n, &block);
			} else if (!strcmp(a, "go"))
				b64_block(&m->tx, cmd, strlen(cmd));
			else if (!strncmp(a, "c ", 2)) {
				if (!strncmp(a + 2, want, 32)) {
					buf_adds(&m->tx, "+\n");
					running = true;
					dl = timeout_ms ? now_ms() + timeout_ms : UINT64_MAX;
				} else {
					buf_adds(&m->tx, "-\n");
					if (++bad < BAD_MAX)
						goto again;
					snprintf(t->err, sizeof t->err, "the command did not arrive whole on the module");
					t->lost = true;
					ret = -1;
					ended = true;
				}
			} else if (!strcmp(a, "in")) {
				input = true;
				buf_adds(&m->tx, "begin-base64 600 x\n");
			} else if (!strcmp(a, "got")) {
				/* (the command ended before its input: what was not sent stays here, and a line cut short is ended) */
				if (enc < inlen || m->tx.n) {
					buf_reset(&m->tx);
					m->txat = 0;
					buf_adds(&m->tx, "\n");
				}
				input = false;
			} else if ((a[0] == 'o' || a[0] == 'e') && a[1] == ' ') {
				kind = a[0];
				snprintf(md5, sizeof md5, "%.32s", a + 2);
				buf_reset(&block);
				inside = true;
			} else if (!strcmp(a, ".") && inside) {
				inside = false;
				md5_hex(block.p ? block.p : (const uint8_t *)"", block.n, got);
				if (strcmp(got, md5)) {
					buf_adds(&m->tx, "-\n");
					if (++bad >= BAD_MAX) {
						snprintf(t->err, sizeof t->err, "what the module sent did not arrive whole");
						t->lost = true;
						ret = -1;
						ended = true;
					}
					continue;
				}
				bad = 0;
				buf_adds(&m->tx, "+\n");
				bar_bytes(kind == 'o' ? BAR_GOT : BAR_NONE, block.n);
				if (kind == 'e')
					buf_add(&r->err, block.p, block.n);
				else if (!sink)
					buf_add(&r->out, block.p, block.n);
				else if (sink(sctx, block.p, block.n))
					stop = true;
			} else if (!strncmp(a, "end ", 4)) {
				r->rc = atoi(a + 4);
				ended = true;
			}
		}
		if (ended)
			break;
		if (stop || tr_stopped(t)) {
			menu_down(m);
			ret = stop ? 0 : -1;
			break;
		}
		if (now_ms() >= dl) {
			menu_down(m);
			if (running) {
				r->timed_out = true;
				break;
			}
			snprintf(t->err, sizeof t->err, "the module did not start the command");
			t->lost = true;
			ret = -1;
			break;
		}
		if (!k) {
			if (running && still_ms && now_ms() - moved >= still_ms) {
				tr_still(t, still_ms);
				ret = -1;
				break;
			}
			m->w->wait(m->ctx, 100);
		}
	}
	buf_wipe(&line);
	buf_wipe(&block);
	return ret;
}

/* ---------------------------------------------------------------------------------------------------- the telnet port */
/* the builds whose menu is on the telnet port only: the same terminal without SSH. Of the telnet's own bytes only the data is kept:
 * the menu does not wait for an answer to them, and no byte of what is sent here is one of them */
struct tel {
	sock_t s;
	char host[256], port[16];
	unsigned timeout_ms;
	bool reached;                       /* something answers on the port */
	int st;                             /* within a telnet command: 0 data, 1 after IAC, 2 its option follows, 3 a sub-negotiation, 4 IAC in it */
	struct menu *m;
};

static int tel_connect(void *ctx, char *err, size_t errlen)
{
	struct tel *h = ctx;
	if (h->s != SOCK_BAD)
		net_close(h->s);
	h->st = 0;
	h->s = net_connect(h->host, h->port, h->timeout_ms, err, errlen);
	if (h->s != SOCK_BAD) {
		h->reached = true;
		net_set_nonblock(h->s, true);
	}
	return h->s == SOCK_BAD ? -1 : 0;
}

static long tel_rd(void *ctx, void *p, size_t n)
{
	struct tel *h = ctx;
	uint8_t b[16384], *o = p;
	size_t k = 0;
	if (h->s == SOCK_BAD)
		return -1;
	if (net_wait(h->s, true, false, 0) <= 0)
		return 0;
	long r = net_recv(h->s, b, n < sizeof b ? n : sizeof b);
	if (r <= 0)
		return -1;
	for (long i = 0; i < r; i++) {
		uint8_t c = b[i];
		switch (h->st) {
		case 0: if (c == 255) h->st = 1; else o[k++] = c; break;
		case 1: if (c == 255) { o[k++] = c; h->st = 0; } else h->st = c == 250 ? 3 : c >= 251 ? 2 : 0; break;
		case 2: h->st = 0; break;
		case 3: if (c == 255) h->st = 4; break;
		default: h->st = c == 240 ? 0 : 3;
		}
	}
	return (long)k;
}

static long tel_wr(void *ctx, const void *p, size_t n)
{
	struct tel *h = ctx;
	if (h->s == SOCK_BAD)
		return -1;
	if (net_wait(h->s, false, true, 0) <= 0)
		return 0;
	long w = net_send(h->s, p, n < 4096 ? n : 4096);
	return w > 0 ? w : -1;
}

static void tel_wait(void *ctx, unsigned ms)
{
	struct tel *h = ctx;
	if (h->s == SOCK_BAD)
		sleep_ms(ms);
	else
		net_wait(h->s, true, false, ms);
}

static void tel_shut(void *ctx)
{
	struct tel *h = ctx;
	if (h->s != SOCK_BAD)
		net_close(h->s);
	h->s = SOCK_BAD;
}

static const struct wire TELNET = { tel_connect, tel_rd, tel_wr, tel_wait, tel_shut };

static int tel_run(struct transport *t, const char *cmd, const void *in, size_t inlen, unsigned timeout_ms, unsigned still_ms, tr_sink sink,
		   void *sctx, struct tr_res *r)
{
	return menu_run(t, ((struct tel *)t->impl)->m, cmd, in, inlen, timeout_ms, still_ms, sink, sctx, r);
}

static void tel_close(struct transport *t)
{
	struct tel *h = t->impl;
	menu_free(h->m);
	free(h);
	t->impl = NULL;
}

static const struct tr_ops tel_ops = { tel_run, tel_close };

int tr_telnet_open(struct transport *t, const char *host, const char *port, const char *login, const char *password, unsigned timeout_ms)
{
	struct tel *h = xcalloc(1, sizeof *h);
	h->s = SOCK_BAD;
	snprintf(h->host, sizeof h->host, "%s", host);
	snprintf(h->port, sizeof h->port, "%s", port);
	h->timeout_ms = timeout_ms;
	h->m = menu_new(&TELNET, h, login, password);
	t->kind = "telnet";
	t->impl = h;
	t->ops = &tel_ops;
	if (net_init())
		snprintf(t->err, sizeof t->err, "this computer's network could not be used");
	else if (!menu_open(t, h->m))
		return 0;
	t->refused = !h->reached;
	tr_close(t);
	return -1;
}
