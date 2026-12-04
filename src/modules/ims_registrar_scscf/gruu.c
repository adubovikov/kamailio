/*
 * GRUU (RFC 5627) support for the IMS S-CSCF registrar
 *
 * Copyright (C) 2026 Alexandr Dubovikov
 *
 * This file is part of Kamailio, a free SIP server.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Kamailio is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * Kamailio is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

/*!
 * \file
 * \brief IMS S-CSCF registrar - GRUU (RFC 5627, 3GPP TS 24.229) handling
 */

#include <string.h>
#include <strings.h>
#include <stdint.h>

#include "../../core/dprint.h"
#include "../../core/ut.h"
#include "../../core/parser/parse_uri.h"
#include "../../core/parser/parse_option_tags.h"
#include "../../core/crypto/sha256.h"
#include "../../core/crypto/rijndael.h"
#include "../../core/rand/cryptorand.h"
#include "gruu.h"

#define GRUU_KEY_LEN 32
#define GRUU_BLOCK 16
#define GRUU_IV_LEN 16
#define GRUU_CSEQ_LEN 4
#define GRUU_INSTANCE_MAX 256
#define GRUU_CALLID_MAX 512

/* IV + ciphertext of CSeq and the longest public identity, padded */
#define GRUU_TOKEN_RAW_MAX \
	(GRUU_IV_LEN           \
			+ ((GRUU_CSEQ_LEN + GRUU_IMPU_MAX) / GRUU_BLOCK + 1) * GRUU_BLOCK)
#define GRUU_TOKEN_MAX ((GRUU_TOKEN_RAW_MAX * 4 + 2) / 3)

static str gr_param = str_init(";gr");
static str gr_param_value = str_init(";gr=");
static str sip_instance_param = str_init("+sip.instance");

static unsigned char gruu_mac_key[GRUU_KEY_LEN];
static rijndael_ctx gruu_enc_ctx;
static rijndael_ctx gruu_dec_ctx;

/* the AES key is read as 32-bit words */
static uint32_t gruu_aes_key[4];

static void hmac_sha256(const unsigned char *key, const unsigned char *msg,
		int msg_len, unsigned char out[SHA256_DIGEST_LENGTH])
{
	SHA256_CTX ctx;
	unsigned char k_ipad[SHA256_BLOCK_LENGTH];
	unsigned char k_opad[SHA256_BLOCK_LENGTH];
	unsigned char inner[SHA256_DIGEST_LENGTH];
	int i;

	memset(k_ipad, 0, sizeof(k_ipad));
	memcpy(k_ipad, key, GRUU_KEY_LEN);
	memcpy(k_opad, k_ipad, sizeof(k_opad));
	for(i = 0; i < SHA256_BLOCK_LENGTH; i++) {
		k_ipad[i] ^= 0x36;
		k_opad[i] ^= 0x5c;
	}

	sr_SHA256_Init(&ctx);
	sr_SHA256_Update(&ctx, k_ipad, SHA256_BLOCK_LENGTH);
	sr_SHA256_Update(&ctx, msg, msg_len);
	sr_SHA256_Final(inner, &ctx);

	sr_SHA256_Init(&ctx);
	sr_SHA256_Update(&ctx, k_opad, SHA256_BLOCK_LENGTH);
	sr_SHA256_Update(&ctx, inner, SHA256_DIGEST_LENGTH);
	sr_SHA256_Final(out, &ctx);
}

/* derive a key: SHA-256 over a label and the secret */
static void gruu_derive(const char *label, unsigned char *secret,
		int secret_len, unsigned char out[SHA256_DIGEST_LENGTH])
{
	SHA256_CTX ctx;

	sr_SHA256_Init(&ctx);
	sr_SHA256_Update(&ctx, (const uint8_t *)label, strlen(label));
	sr_SHA256_Update(&ctx, secret, secret_len);
	sr_SHA256_Final(out, &ctx);
}

int gruu_init(void)
{
	unsigned char secret[GRUU_KEY_LEN];
	unsigned char *s;
	int s_len, i;
	unsigned int r;
	unsigned char key[SHA256_DIGEST_LENGTH];

	if(!reg_gruu_enabled)
		return 0;

	if(reg_gruu_secret.s && reg_gruu_secret.len > 0) {
		s = (unsigned char *)reg_gruu_secret.s;
		s_len = reg_gruu_secret.len;
	} else {
		LM_INFO("gruu_secret is not set - temporary GRUUs will not survive "
				"a restart\n");
		for(i = 0; i < GRUU_KEY_LEN; i += sizeof(r)) {
			r = cryptorand();
			memcpy(secret + i, &r, sizeof(r));
		}
		s = secret;
		s_len = GRUU_KEY_LEN;
	}

	gruu_derive("ims-gruu-mac", s, s_len, gruu_mac_key);
	gruu_derive("ims-gruu-enc", s, s_len, key);
	memcpy(gruu_aes_key, key, sizeof(gruu_aes_key));
	aes_set_key(&gruu_enc_ctx, (const u_int8_t *)gruu_aes_key, 128, 1);
	aes_set_key(&gruu_dec_ctx, (const u_int8_t *)gruu_aes_key, 128, 0);

	memset(secret, 0, sizeof(secret));
	memset(key, 0, sizeof(key));
	return 0;
}

int gruu_requested(struct sip_msg *msg)
{
	struct hdr_field *h;
	unsigned int tags;

	if(!msg)
		return 0;
	/* save() parsed the REGISTER up to the end of the header, and msg
	 * may be its clone in shared memory: neither parse more headers nor
	 * store the parsed option tags in the message */
	for(h = msg->headers; h; h = h->next) {
		if(h->type != HDR_SUPPORTED_T)
			continue;
		if(parse_option_tag_body(&h->body, &tags) == 0
				&& (tags & F_OPTION_TAG_GRUU))
			return 1;
	}
	return 0;
}

/* characters allowed in the "gr" URI parameter value without escaping;
 * '&' is left out too, so the GRUU can be put in reginfo XML as it is */
static int gruu_instance_char(char c)
{
	if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			|| (c >= '0' && c <= '9'))
		return 1;
	switch(c) {
		case '-':
		case '_':
		case '.':
		case '!':
		case '~':
		case '*':
		case '\'':
		case '(':
		case ')':
		case '[':
		case ']':
		case '/':
		case ':':
		case '+':
		case '$':
		case '%':
			return 1;
	}
	return 0;
}

int gruu_contact_instance(ucontact_t *c, str *instance)
{
	param_t *p;
	str v;
	int i;

	for(p = c->params; p; p = p->next) {
		if(p->name.len == sip_instance_param.len
				&& strncasecmp(p->name.s, sip_instance_param.s, p->name.len)
						   == 0)
			break;
	}
	if(!p || p->body.len <= 0)
		return -1;

	v = p->body;
	if(v.len >= 2 && v.s[0] == '"' && v.s[v.len - 1] == '"') {
		v.s++;
		v.len -= 2;
	}
	if(v.len >= 2 && v.s[0] == '<' && v.s[v.len - 1] == '>') {
		v.s++;
		v.len -= 2;
	}
	if(v.len <= 0 || v.len > GRUU_INSTANCE_MAX)
		return -1;
	for(i = 0; i < v.len; i++) {
		if(!gruu_instance_char(v.s[i])) {
			LM_DBG("instance ID [%.*s] of [%.*s] cannot be used in a GRUU\n",
					v.len, v.s, c->c.len, c->c.s);
			return -1;
		}
	}
	*instance = v;
	return 0;
}

int gruu_impu_allowed(str *impu)
{
	if(!impu || impu->len <= 4 || impu->len > GRUU_IMPU_MAX)
		return 0;
	/* GRUUs are SIP URIs: no GRUU for a tel URI (RFC 5627, section 3) */
	if(strncasecmp(impu->s, "sip:", 4) == 0)
		return 1;
	if(impu->len > 5 && strncasecmp(impu->s, "sips:", 5) == 0)
		return 1;
	return 0;
}

int gruu_print_public(char *buf, int max, str *impu, str *instance)
{
	int len;

	len = impu->len + gr_param_value.len + instance->len;
	if(len > max)
		return -1;
	memcpy(buf, impu->s, impu->len);
	memcpy(buf + impu->len, gr_param_value.s, gr_param_value.len);
	memcpy(buf + impu->len + gr_param_value.len, instance->s, instance->len);
	return len;
}

static const char b64url[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* unpadded base64url (RFC 4648, section 5) */
static int b64url_enc(const unsigned char *in, int len, char *out)
{
	int i, o = 0;
	unsigned int v;

	for(i = 0; i + 2 < len; i += 3) {
		v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
		out[o++] = b64url[(v >> 18) & 0x3f];
		out[o++] = b64url[(v >> 12) & 0x3f];
		out[o++] = b64url[(v >> 6) & 0x3f];
		out[o++] = b64url[v & 0x3f];
	}
	if(len - i == 1) {
		v = in[i] << 16;
		out[o++] = b64url[(v >> 18) & 0x3f];
		out[o++] = b64url[(v >> 12) & 0x3f];
	} else if(len - i == 2) {
		v = (in[i] << 16) | (in[i + 1] << 8);
		out[o++] = b64url[(v >> 18) & 0x3f];
		out[o++] = b64url[(v >> 12) & 0x3f];
		out[o++] = b64url[(v >> 6) & 0x3f];
	}
	return o;
}

static int b64url_val(char c)
{
	if(c >= 'A' && c <= 'Z')
		return c - 'A';
	if(c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if(c >= '0' && c <= '9')
		return c - '0' + 52;
	if(c == '-')
		return 62;
	if(c == '_')
		return 63;
	return -1;
}

static int b64url_dec(const char *in, int len, unsigned char *out, int max)
{
	int i, o = 0, n = 0, d;
	unsigned int v = 0;

	if(len % 4 == 1)
		return -1;
	for(i = 0; i < len; i++) {
		d = b64url_val(in[i]);
		if(d < 0)
			return -1;
		v = (v << 6) | d;
		n += 6;
		if(n >= 8) {
			n -= 8;
			if(o >= max)
				return -1;
			out[o++] = (v >> n) & 0xff;
		}
	}
	return o;
}

/* the synthetic IV: HMAC over the binding the temporary GRUU belongs to */
static int gruu_temp_iv(str *impu, str *instance, str *callid,
		unsigned int cseq, unsigned char *iv)
{
	unsigned char mac[SHA256_DIGEST_LENGTH];
	unsigned char *m, *p;
	static unsigned char m_buf[GRUU_IMPU_MAX + 1 + GRUU_INSTANCE_MAX + 1
							   + GRUU_CALLID_MAX + 1 + GRUU_CSEQ_LEN];

	/* impu NUL instance NUL callid NUL cseq */
	if(impu->len > GRUU_IMPU_MAX || instance->len > GRUU_INSTANCE_MAX
			|| callid->len <= 0 || callid->len > GRUU_CALLID_MAX)
		return -1;
	m = p = m_buf;
	memcpy(p, impu->s, impu->len);
	p += impu->len;
	*p++ = 0;
	memcpy(p, instance->s, instance->len);
	p += instance->len;
	*p++ = 0;
	memcpy(p, callid->s, callid->len);
	p += callid->len;
	*p++ = 0;
	*p++ = (cseq >> 24) & 0xff;
	*p++ = (cseq >> 16) & 0xff;
	*p++ = (cseq >> 8) & 0xff;
	*p++ = cseq & 0xff;

	hmac_sha256(gruu_mac_key, m, p - m, mac);
	memcpy(iv, mac, GRUU_IV_LEN);
	return 0;
}

/* host part of a SIP URI */
static int gruu_impu_host(str *impu, str *host)
{
	char *at, *end;

	at = memchr(impu->s, '@', impu->len);
	if(!at)
		return -1;
	host->s = at + 1;
	end = impu->s + impu->len;
	host->len = end - host->s;
	/* drop URI parameters and headers from the domain part */
	for(at = host->s; at < end; at++) {
		if(*at == ';' || *at == '?') {
			host->len = at - host->s;
			break;
		}
	}
	return host->len > 0 ? 0 : -1;
}

int gruu_print_temp(char *buf, int max, str *impu, str *instance, ucontact_t *c)
{
	/* aligned: the AES routines work on 32-bit words */
	uint32_t raw32[GRUU_TOKEN_RAW_MAX / 4 + 1];
	unsigned char *raw = (unsigned char *)raw32;
	uint32_t iv32[GRUU_IV_LEN / 4];
	unsigned char *iv = (unsigned char *)iv32;
	unsigned char *pt;
	unsigned int cseq;
	str host, scheme;
	int pt_len, pad, len, i;
	char *p;

	if(!gruu_impu_allowed(impu))
		return -1;

	if(reg_temp_gruu_domain.s && reg_temp_gruu_domain.len > 0) {
		host = reg_temp_gruu_domain;
	} else if(gruu_impu_host(impu, &host) < 0) {
		LM_ERR("no domain in public identity [%.*s]\n", impu->len, impu->s);
		return -1;
	}
	scheme.s = impu->s;
	scheme.len = (impu->s[3] == ':') ? 4 : 5;

	cseq = (unsigned int)c->cseq;
	if(gruu_temp_iv(impu, instance, &c->callid, cseq, iv) < 0)
		return -1;

	/* IV | AES-CBC(cseq | impu | PKCS#7 padding) */
	memcpy(raw, iv, GRUU_IV_LEN);
	pt = raw + GRUU_IV_LEN;
	pt[0] = (cseq >> 24) & 0xff;
	pt[1] = (cseq >> 16) & 0xff;
	pt[2] = (cseq >> 8) & 0xff;
	pt[3] = cseq & 0xff;
	memcpy(pt + GRUU_CSEQ_LEN, impu->s, impu->len);
	pt_len = GRUU_CSEQ_LEN + impu->len;
	pad = GRUU_BLOCK - (pt_len % GRUU_BLOCK);
	for(i = 0; i < pad; i++)
		pt[pt_len + i] = (unsigned char)pad;
	pt_len += pad;
	aes_cbc_encrypt(&gruu_enc_ctx, iv, pt, pt_len);

	len = scheme.len + GRUU_TOKEN_MAX + 1 + host.len + gr_param.len;
	if(len > max)
		return -1;
	p = buf;
	memcpy(p, scheme.s, scheme.len);
	p += scheme.len;
	p += b64url_enc(raw, GRUU_IV_LEN + pt_len, p);
	*p++ = '@';
	memcpy(p, host.s, host.len);
	p += host.len;
	memcpy(p, gr_param.s, gr_param.len);
	p += gr_param.len;
	return p - buf;
}

int gruu_uri_type(struct sip_uri *puri)
{
	if(!puri->gr.s)
		return GRUU_NONE;
	if(puri->gr_val.len > 0)
		return GRUU_PUBLIC;
	return GRUU_TEMPORARY;
}

int gruu_temp_decode(str *user, gruu_temp_t *t)
{
	uint32_t raw32[GRUU_TOKEN_RAW_MAX / 4 + 1];
	unsigned char *raw = (unsigned char *)raw32;
	uint32_t iv32[GRUU_IV_LEN / 4];
	unsigned char *pt;
	int raw_len, pt_len, pad, i;

	if(!user || user->len <= 0 || user->len > GRUU_TOKEN_MAX)
		return -1;
	raw_len = b64url_dec(user->s, user->len, raw, sizeof(raw32));
	if(raw_len < GRUU_IV_LEN + GRUU_BLOCK
			|| (raw_len - GRUU_IV_LEN) % GRUU_BLOCK != 0)
		return -1;

	memcpy(t->iv, raw, GRUU_IV_LEN);
	memcpy(iv32, raw, GRUU_IV_LEN);
	pt = raw + GRUU_IV_LEN;
	pt_len = raw_len - GRUU_IV_LEN;
	aes_cbc_decrypt(&gruu_dec_ctx, (u_int8_t *)iv32, pt, pt_len);

	pad = pt[pt_len - 1];
	if(pad < 1 || pad > GRUU_BLOCK || pad > pt_len - GRUU_CSEQ_LEN)
		return -1;
	for(i = pt_len - pad; i < pt_len; i++)
		if(pt[i] != pad)
			return -1;
	pt_len -= pad;

	t->cseq = ((unsigned int)pt[0] << 24) | ((unsigned int)pt[1] << 16)
			  | ((unsigned int)pt[2] << 8) | pt[3];
	t->impu.len = pt_len - GRUU_CSEQ_LEN;
	if(t->impu.len <= 0 || t->impu.len > GRUU_IMPU_MAX)
		return -1;
	memcpy(t->impu_buf, pt + GRUU_CSEQ_LEN, t->impu.len);
	t->impu_buf[t->impu.len] = 0;
	t->impu.s = t->impu_buf;
	/* the IV authenticates the token; checked against a binding in
	 * gruu_temp_match() */
	if(!gruu_impu_allowed(&t->impu))
		return -1;
	return 0;
}

int gruu_temp_match(gruu_temp_t *t, str *instance, ucontact_t *c)
{
	unsigned char iv[GRUU_IV_LEN];
	unsigned char d = 0;
	int i;

	if(gruu_temp_iv(&t->impu, instance, &c->callid, t->cseq, iv) < 0)
		return 0;
	/* constant time compare */
	for(i = 0; i < GRUU_IV_LEN; i++)
		d |= iv[i] ^ t->iv[i];
	return d == 0;
}

int gruu_public_match(str *gr_instance, ucontact_t *c)
{
	str instance;

	if(gruu_contact_instance(c, &instance) < 0)
		return 0;
	return instance.len == gr_instance->len
		   && strncasecmp(instance.s, gr_instance->s, instance.len) == 0;
}
