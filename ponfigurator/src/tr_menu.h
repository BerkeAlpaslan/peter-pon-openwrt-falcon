/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ponfigurator: a module whose login is a menu, not a shell (tr_menu.c says what is there and what is done). It gives the primitives of
 * tr.h over ONE terminal: tr_ssh.c opens it on its connection when the module answers with that menu, tr_telnet_open on the
 * telnet port.
 */
#ifndef PONF_TR_MENU_H
#define PONF_TR_MENU_H

#include "tr.h"

/* a terminal on the module, as a stream of bytes; ctx is its owner's */
struct wire {
	int (*open)(void *ctx, char *err, size_t errlen);       /* a new one, at the menu's login: 0, or -1 and why */
	long (*rd)(void *ctx, void *p, size_t n);               /* the bytes there now: 0 none yet, -1 it ended */
	long (*wr)(void *ctx, const void *p, size_t n);         /* the bytes it takes now: 0 none yet, -1 it ended */
	void (*wait)(void *ctx, unsigned ms);                   /* until more arrives, ms at most */
	void (*close)(void *ctx);                               /* also when none is open */
};

struct menu;
struct menu *menu_new(const struct wire *w, void *ctx, const char *login, const char *password);
/* a terminal, the menu's login (login and password, else the one the firmware is documented with), and the shell: 0, or -1 (t->err) */
int menu_open(struct transport *t, struct menu *m);
/* tr_ops.run over it */
int menu_run(struct transport *t, struct menu *m, const char *cmd, const void *in, size_t inlen, unsigned timeout_ms, unsigned still_ms,
	     tr_sink sink, void *sctx, struct tr_res *r);
void menu_free(struct menu *m);

#endif
