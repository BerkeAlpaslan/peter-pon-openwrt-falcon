/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ponfigurator: the language of the module's pages. The firmware's web pages are in English; a release carries each other
 * language as one package (images/lang/luci-i18n-peterpon-CODE.apk), and an installation builds it into the firmware file
 * (langfw.h): there is no other way here, because a package on a running module is gone after a reset to defaults. Here is
 * the setting that names the pages' language.
 * A LIST OF LANGUAGES is their codes, comma- or blank-separated. Where a user gives one, the first is the pages' language, and
 * may be none: English, which every firmware has.
 */
#ifndef PONF_LANG_H
#define PONF_LANG_H

#include "engine.h"
#include "release.h"
#include "tr.h"

#define PAGES_ENGLISH "en"
#define PAGES_ENGLISH_ARG "none"            /* how a user names it */
#define LANGS_MAX 16                        /* languages in a list, and its length */
#define LANGS_LEN 200
/* a language's own name for its code (ru, zh-cn, …), "English" for PAGES_ENGLISH; NULL: not one of ours */
const char *lang_name(const char *code);
/* the next code of a list, *list moved behind it; false at its end (one too long is cut, and then none of ours) */
bool lang_next(const char **list, char *code, size_t cap);
bool lang_in(const char *list, const char *code);
/* code at the end of the list, once */
void lang_put(char *list, size_t cap, const char *code);
/* the names of a list's languages, joined (a code that is none of ours as it is) */
void lang_names(const char *list, char *out, size_t cap);
/* the module's setting (luci.main.lang, zh_cn) as a code of ours or PAGES_ENGLISH, "" when it names none (LuCI then follows
 * the browser, among the languages it has) */
void lang_of_setting(const char *setting, size_t n, char *code, size_t cap);
/* does the release carry it (its checksum list names the package) */
bool lang_offered(const struct release *r, const char *code);
/* [{"code","name"},…]: the languages the release carries */
void lang_list_json(const struct release *r, struct buf *out);
/* make a language the module has (PAGES_ENGLISH: always) its pages': 0 done, -1 not; text: what was done, or why not and how to
 * do it by hand */
int lang_use(struct transport *t, const char *code, char *text, size_t cap);
#endif
