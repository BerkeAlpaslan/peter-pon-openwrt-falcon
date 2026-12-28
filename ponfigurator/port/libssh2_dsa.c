/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ssh-dss host keys for libssh2 1.11.1's mbedTLS backend (patches/libssh2-1.11.1-mbedtls-dsa.patch turns LIBSSH2_DSA on there and
 * declares libssh2_dsa_ctx): the functions libssh2's generic code calls with it on (crypto.h's list, called by hostkey.c's ssh-dss
 * method). mbedTLS has no DSA; its big numbers have all the verification needs. The Zyxel PMG3000-D20B's firmware offers no other
 * host key (HOSTKEY_PREFS in src/tr_ssh.c asks for it last).
 *   _libssh2_dsa_new          the server's public key (p, q, g, y), refused unless it is one FIPS 186-4 allows for RFC 4253's ssh-dss
 *                             (SHA-1: q of 160 bits; p odd, 1024 to 3072 bits, q a divisor of p - 1; g of order q; y in the group g makes)
 *   _libssh2_dsa_sha1_verify  FIPS 186-4 section 4.7 over the 40 bytes r | s
 *   signing and private keys  refused: this program logs in with a password, an ed25519 or an RSA key
 * Every number is reduced after each product, so no more memory is used than a few numbers of p's size, whatever the server sends.
 */
#include "libssh2_priv.h"

#if LIBSSH2_DSA

#define Q_BYTES 20

struct libssh2_mbedtls_dsa {
    mbedtls_mpi p, q, g, y;
};

/* 1 < x < p and x^q = 1 mod p: x is in the subgroup of order q */
static int
in_group(const mbedtls_mpi *x, const libssh2_dsa_ctx *k)
{
    mbedtls_mpi t;
    int ok = 0;
    mbedtls_mpi_init(&t);
    if(mbedtls_mpi_cmp_int(x, 1) > 0 && mbedtls_mpi_cmp_mpi(x, &k->p) < 0 &&
       !mbedtls_mpi_exp_mod(&t, x, &k->q, &k->p, NULL))
        ok = mbedtls_mpi_cmp_int(&t, 1) == 0;
    mbedtls_mpi_free(&t);
    return ok;
}

/* q divides p - 1 */
static int
divides(const libssh2_dsa_ctx *k)
{
    mbedtls_mpi t;
    int ok = 0;
    mbedtls_mpi_init(&t);
    if(!mbedtls_mpi_mod_mpi(&t, &k->p, &k->q))
        ok = mbedtls_mpi_cmp_int(&t, 1) == 0;
    mbedtls_mpi_free(&t);
    return ok;
}

int
_libssh2_dsa_new(libssh2_dsa_ctx **dsactx, const unsigned char *pdata, unsigned long plen, const unsigned char *qdata,
                 unsigned long qlen, const unsigned char *gdata, unsigned long glen, const unsigned char *ydata,
                 unsigned long ylen, const unsigned char *x, unsigned long x_len)
{
    libssh2_dsa_ctx *k;
    size_t bits;
    (void)x;
    (void)x_len;
    if(plen > 3072 / 8 + 1 || qlen > Q_BYTES + 1 || glen > plen || ylen > plen)     /* (+ 1: an mpint's leading zero) */
        return -1;
    k = calloc(1, sizeof *k);
    if(!k)
        return -1;
    mbedtls_mpi_init(&k->p);
    mbedtls_mpi_init(&k->q);
    mbedtls_mpi_init(&k->g);
    mbedtls_mpi_init(&k->y);
    if(mbedtls_mpi_read_binary(&k->p, pdata, plen) || mbedtls_mpi_read_binary(&k->q, qdata, qlen) ||
       mbedtls_mpi_read_binary(&k->g, gdata, glen) || mbedtls_mpi_read_binary(&k->y, ydata, ylen))
        goto bad;
    bits = mbedtls_mpi_bitlen(&k->p);
    if(bits < 1024 || bits > 3072 || !mbedtls_mpi_get_bit(&k->p, 0) || mbedtls_mpi_bitlen(&k->q) != Q_BYTES * 8 ||
       !divides(k) || !in_group(&k->g, k) || !in_group(&k->y, k))
        goto bad;
    *dsactx = k;
    return 0;
bad:
    _libssh2_dsa_free(k);
    return -1;
}

int
_libssh2_dsa_sha1_verify(libssh2_dsa_ctx *k, const unsigned char *sig, const unsigned char *m, size_t m_len)
{
    unsigned char hash[SHA_DIGEST_LENGTH];
    mbedtls_mpi r, s, w, u, v, t;
    int ret = -1;

    if(mbedtls_sha1(m, m_len, hash))
        return -1;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_mpi_init(&w);
    mbedtls_mpi_init(&u);
    mbedtls_mpi_init(&v);
    mbedtls_mpi_init(&t);
    /* 0 < r < q, 0 < s < q */
    if(mbedtls_mpi_read_binary(&r, sig, Q_BYTES) || mbedtls_mpi_read_binary(&s, sig + Q_BYTES, Q_BYTES) ||
       mbedtls_mpi_cmp_int(&r, 0) <= 0 || mbedtls_mpi_cmp_mpi(&r, &k->q) >= 0 ||
       mbedtls_mpi_cmp_int(&s, 0) <= 0 || mbedtls_mpi_cmp_mpi(&s, &k->q) >= 0)
        goto out;
    /* w = s^-1 mod q; v = g^(hash w mod q) mod p */
    if(mbedtls_mpi_inv_mod(&w, &s, &k->q) || mbedtls_mpi_read_binary(&u, hash, sizeof hash) ||
       mbedtls_mpi_mul_mpi(&u, &u, &w) || mbedtls_mpi_mod_mpi(&u, &u, &k->q) ||
       mbedtls_mpi_exp_mod(&v, &k->g, &u, &k->p, NULL))
        goto out;
    /* v = v y^(r w mod q) mod p mod q: the signature holds when it is r */
    if(mbedtls_mpi_mul_mpi(&u, &r, &w) || mbedtls_mpi_mod_mpi(&u, &u, &k->q) ||
       mbedtls_mpi_exp_mod(&t, &k->y, &u, &k->p, NULL) || mbedtls_mpi_mul_mpi(&v, &v, &t) ||
       mbedtls_mpi_mod_mpi(&v, &v, &k->p) || mbedtls_mpi_mod_mpi(&v, &v, &k->q))
        goto out;
    ret = mbedtls_mpi_cmp_mpi(&v, &r) == 0 ? 0 : -1;
out:
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&w);
    mbedtls_mpi_free(&u);
    mbedtls_mpi_free(&v);
    mbedtls_mpi_free(&t);
    return ret;
}

int
_libssh2_dsa_sha1_sign(libssh2_dsa_ctx *k, const unsigned char *hash, size_t hash_len, unsigned char *sig)
{
    (void)k;
    (void)hash;
    (void)hash_len;
    (void)sig;
    return -1;
}

int
_libssh2_dsa_new_private(libssh2_dsa_ctx **k, LIBSSH2_SESSION *session, const char *filename, unsigned const char *passphrase)
{
    (void)k;
    (void)filename;
    (void)passphrase;
    return _libssh2_error(session, LIBSSH2_ERROR_FILE, "a DSA private key is not taken");
}

int
_libssh2_dsa_new_private_frommemory(libssh2_dsa_ctx **k, LIBSSH2_SESSION *session, const char *filedata, size_t filedata_len,
                                    unsigned const char *passphrase)
{
    (void)k;
    (void)filedata;
    (void)filedata_len;
    (void)passphrase;
    return _libssh2_error(session, LIBSSH2_ERROR_FILE, "a DSA private key is not taken");
}

void
_libssh2_dsa_free(libssh2_dsa_ctx *k)
{
    if(!k)
        return;
    mbedtls_mpi_free(&k->p);
    mbedtls_mpi_free(&k->q);
    mbedtls_mpi_free(&k->g);
    mbedtls_mpi_free(&k->y);
    free(k);
}

#endif /* LIBSSH2_DSA */
