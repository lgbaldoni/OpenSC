/*
 * card-cie.c: Support for Italian Electronic Identity Card (CIE 3.0)
 *
 * Copyright (C) 2026 OpenSC Project
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "libopensc/internal.h"
#include "libopensc/opensc.h"
#include "sm/sm-iso.h"
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

extern struct sc_card_driver *sc_get_iasecc_driver(void);

static struct sc_card_operations cie_ops;

static struct sc_card_driver cie_drv = {
	"Italian Electronic Identity Card (CIE 3.0)",
	"cie",
	&cie_ops,
	NULL, 0, NULL
};

/*
 * Known ATRs for Italian CIE 3.0 smart cards (Gemalto, NXP, STMicroelectronics).
 * Historical bytes vary across chip batches and are masked out.
 */
static struct sc_atr_table cie_atrs[] = {
	/* Gemalto / Thales (20 bytes) */
	{
		"3b:8f:80:01:80:31:80:65:b0:00:00:00:00:00:00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff:ff:ff:ff:00:00:00:00:00:00:00:00:00:00:00",
		"Italian CIE 3.0 (Gemalto)", SC_CARD_TYPE_CIE_BASE, 0, NULL
	},
	/* STMicroelectronics / Idemia / Infineon (20 bytes, 'IT' prefix) */
	{
		"3b:8f:80:01:80:31:80:65:49:54:00:00:00:00:00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:00:00:00:00:00:00:00:00:00:00",
		"Italian CIE 3.0 (IT)", SC_CARD_TYPE_CIE_BASE, 0, NULL
	},
	/* NXP JCOP variant (18 bytes) */
	{
		"3b:8d:80:01:80:73:c0:21:c0:00:00:00:00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff:ff:ff:ff:00:00:00:00:00:00:00:00:00",
		"Italian CIE 3.0 (NXP)", SC_CARD_TYPE_CIE_BASE, 0, NULL
	},
	{ NULL, NULL, NULL, 0, 0, NULL }
};

static const u8 cie_df_aid[] = {
	0xA0, 0x00, 0x00, 0x00, 0x00, 0x39
};

static const u8 cie_extauth_privexp[256] = {
	0x18, 0x6B, 0x31, 0x48, 0x8C, 0x25, 0xDC, 0xF8, 0x5D, 0x95, 0x3D, 0x36, 0x30, 0xC0, 0xD0, 0x73,
	0xBA, 0x1C, 0x6A, 0xA2, 0x45, 0x81, 0xAD, 0x25, 0x4F, 0x3B, 0x67, 0x19, 0xC5, 0xD7, 0x2C, 0xCA,
	0x3E, 0x5C, 0xDC, 0x5A, 0x1E, 0x53, 0x16, 0x57, 0x8D, 0x75, 0x95, 0x4F, 0xF7, 0x3B, 0x23, 0x7B,
	0x53, 0x2C, 0x9F, 0x8D, 0xE4, 0xA2, 0xC4, 0xC9, 0x11, 0x38, 0x5A, 0x23, 0xE6, 0x3E, 0x33, 0xE4,
	0x7E, 0xE4, 0x5E, 0x66, 0xEF, 0xD4, 0x9B, 0x18, 0xE0, 0x2C, 0xFF, 0x87, 0x59, 0x8C, 0x39, 0x10,
	0x9E, 0x8F, 0x86, 0xA6, 0x6B, 0xC3, 0x30, 0x24, 0x9C, 0xE3, 0xFC, 0xAD, 0x65, 0x5D, 0xCD, 0xBF,
	0x98, 0xC9, 0xC5, 0xE4, 0x79, 0x32, 0x1A, 0xF5, 0x3B, 0x51, 0x7D, 0x04, 0x10, 0x61, 0x88, 0x0A,
	0x64, 0x7B, 0xBE, 0x0F, 0xF8, 0x13, 0x68, 0x34, 0x70, 0xE6, 0xC5, 0x00, 0x94, 0xCE, 0x81, 0xD0,
	0x64, 0xE2, 0x04, 0xE3, 0x51, 0xBD, 0x3A, 0xE0, 0xA7, 0x94, 0x7D, 0x8E, 0x91, 0xC3, 0xFD, 0x5C,
	0x0A, 0x15, 0x23, 0x3C, 0x34, 0x9A, 0x52, 0x15, 0xA4, 0xE6, 0x6E, 0x21, 0xC5, 0xD3, 0x34, 0x98,
	0xE7, 0x19, 0x91, 0xEA, 0x24, 0x47, 0x3B, 0x29, 0xF1, 0x47, 0x5F, 0x6F, 0xD9, 0xBE, 0x39, 0x96,
	0xE1, 0x9B, 0xD4, 0x74, 0xFA, 0xD1, 0xB4, 0x1E, 0xA0, 0xDC, 0xD2, 0xFC, 0x16, 0xC9, 0xBF, 0xFA,
	0x07, 0x1B, 0xFE, 0xC1, 0xB2, 0x24, 0x15, 0x18, 0x48, 0x11, 0xC1, 0x98, 0x5F, 0xBF, 0xE3, 0xE7,
	0xB4, 0xF4, 0x4A, 0x4B, 0x3C, 0x8D, 0xFA, 0xB4, 0xD9, 0x0C, 0xEC, 0xFC, 0x5E, 0x60, 0x8D, 0x67,
	0x3E, 0x67, 0x62, 0xC6, 0x2C, 0xB7, 0x98, 0x34, 0x12, 0x71, 0x14, 0x9B, 0xA6, 0x88, 0x16, 0x2E,
	0xC7, 0xD0, 0xE3, 0x46, 0x8F, 0x65, 0xA9, 0x4A, 0xB4, 0xAD, 0x1A, 0xB6, 0x7E, 0x37, 0xBF, 0xC1
};

static const u8 cie_ts_module[256] = {
	0xba, 0x28, 0x37, 0xab, 0x4c, 0x6b, 0xb8, 0x27, 0x57, 0x7b, 0xff, 0x4e, 0xb7, 0xb1, 0xe4, 0x9c,
	0xdd, 0xe0, 0xf1, 0x66, 0x14, 0xd1, 0xef, 0x24, 0xc1, 0xb7, 0x5c, 0xf7, 0x0f, 0xb1, 0x2c, 0xd1,
	0x8f, 0x4d, 0x14, 0xe2, 0x81, 0x4b, 0xa4, 0x87, 0x7e, 0xa8, 0x00, 0xe1, 0x75, 0x90, 0x60, 0x76,
	0xb5, 0x62, 0xba, 0x53, 0x59, 0x73, 0xc5, 0xd8, 0xb3, 0x78, 0x05, 0x1d, 0x8a, 0xfc, 0x74, 0x07,
	0xa1, 0xd9, 0x19, 0x52, 0x9e, 0x03, 0xc1, 0x06, 0xcd, 0xa1, 0x8d, 0x69, 0x9a, 0xfb, 0x0d, 0x8a,
	0xb4, 0xfd, 0xdd, 0x9d, 0xc7, 0x19, 0x15, 0x9a, 0x50, 0xde, 0x94, 0x68, 0xf0, 0x2a, 0xb1, 0x03,
	0xe2, 0x82, 0xa5, 0x0e, 0x71, 0x6e, 0xc2, 0x3c, 0xda, 0x5b, 0xfc, 0x4a, 0x23, 0x2b, 0x09, 0xa4,
	0xb2, 0xc7, 0x07, 0x45, 0x93, 0x95, 0x49, 0x09, 0x9b, 0x44, 0x83, 0xcb, 0xae, 0x62, 0xd0, 0x09,
	0x96, 0x74, 0xdb, 0xf6, 0xf3, 0x9b, 0x72, 0x23, 0xa9, 0x9d, 0x88, 0xe3, 0x3f, 0x1a, 0x0c, 0xde,
	0xde, 0xeb, 0xbd, 0xc3, 0x55, 0x17, 0xab, 0xe9, 0x88, 0x0a, 0xab, 0x24, 0x0e, 0x1e, 0xa1, 0x66,
	0x28, 0x3a, 0x27, 0x4a, 0x9a, 0xd9, 0x3b, 0x4b, 0x1d, 0x19, 0xf3, 0x67, 0x9f, 0x3e, 0x8b, 0x5f,
	0xf6, 0xa1, 0xe0, 0xed, 0x73, 0x6e, 0x84, 0xd5, 0xab, 0xe0, 0x3c, 0x59, 0xe7, 0x34, 0x6b, 0x42,
	0x18, 0x75, 0x5d, 0x75, 0x36, 0x6c, 0xbf, 0x41, 0x36, 0xf0, 0xa2, 0x6c, 0x3d, 0xc7, 0x0a, 0x69,
	0xab, 0xaa, 0xf6, 0x6e, 0x13, 0xa1, 0xb2, 0xfa, 0xad, 0x05, 0x2c, 0xa6, 0xec, 0x9c, 0x51, 0xe2,
	0xae, 0xd1, 0x4d, 0x16, 0xe0, 0x90, 0x25, 0x4d, 0xc3, 0xf6, 0x4e, 0xa2, 0xbd, 0x8a, 0x83, 0x6b,
	0xba, 0x99, 0xde, 0xfa, 0xcb, 0xa3, 0xa6, 0x13, 0xae, 0xed, 0xd9, 0x3a, 0x96, 0x15, 0x27, 0x3d
};

static const u8 cie_ts_privexp[256] = {
	0x47, 0x16, 0xc2, 0xa3, 0x8c, 0xcc, 0x7a, 0x07, 0xb4, 0x15, 0xeb, 0x1a, 0x61, 0x75, 0xf2, 0xaa,
	0xa0, 0xe4, 0x9c, 0xea, 0xf1, 0xba, 0x75, 0xcb, 0xa0, 0x9a, 0x68, 0x4b, 0x04, 0xd8, 0x11, 0x18,
	0x79, 0xd3, 0xe2, 0xcc, 0xd8, 0xb9, 0x4d, 0x3c, 0x5c, 0xf6, 0xc5, 0x57, 0x53, 0xf0, 0xed, 0x95,
	0x87, 0x91, 0x0b, 0x3c, 0x77, 0x25, 0x8a, 0x01, 0x46, 0x0f, 0xe8, 0x4c, 0x2e, 0xde, 0x57, 0x64,
	0xee, 0xbe, 0x9c, 0x37, 0xfb, 0x95, 0xcd, 0x69, 0xce, 0xaf, 0x09, 0xf4, 0xb1, 0x35, 0x7c, 0x27,
	0x63, 0x14, 0xab, 0x43, 0xec, 0x5b, 0x3c, 0xef, 0xb0, 0x40, 0x3f, 0x86, 0x8f, 0x68, 0x8e, 0x2e,
	0xc0, 0x9a, 0x49, 0x73, 0xe9, 0x87, 0x75, 0x6f, 0x8d, 0xa7, 0xa1, 0x01, 0xa2, 0xca, 0x75, 0xa5,
	0x4a, 0x8c, 0x4c, 0xcf, 0x9a, 0x1b, 0x61, 0x47, 0xe4, 0xde, 0x56, 0x42, 0x3a, 0xf7, 0x0b, 0x20,
	0x67, 0x17, 0x9c, 0x5e, 0xeb, 0x64, 0x68, 0x67, 0x86, 0x34, 0x78, 0xd7, 0x52, 0xc7, 0xf4, 0x12,
	0xdb, 0x27, 0x75, 0x41, 0x57, 0x5a, 0xa0, 0x61, 0x9d, 0x30, 0xbc, 0xcc, 0x8d, 0x87, 0xe6, 0x17,
	0x0b, 0x33, 0x43, 0x9a, 0x2c, 0x93, 0xf2, 0xd9, 0x7e, 0x18, 0xc0, 0xa8, 0x23, 0x43, 0xa6, 0x01,
	0x2a, 0x5b, 0xb1, 0x82, 0x28, 0x08, 0xf0, 0x1b, 0x5c, 0xfd, 0x85, 0x67, 0x3a, 0xc0, 0x96, 0x4c,
	0x5f, 0x3c, 0xfd, 0x2d, 0xaf, 0x81, 0x42, 0x35, 0x97, 0x64, 0xa9, 0xad, 0xb9, 0xe3, 0xf7, 0x6d,
	0xb6, 0x13, 0x46, 0x1c, 0x1b, 0xc9, 0x13, 0xdc, 0x9a, 0xc0, 0xab, 0x50, 0xd3, 0x65, 0xf7, 0x7c,
	0xb9, 0x31, 0x94, 0xc9, 0x8a, 0xa9, 0x66, 0xd8, 0x9c, 0xdd, 0x55, 0x51, 0x25, 0xa5, 0xe5, 0x9e,
	0xcf, 0x4f, 0xa3, 0xf0, 0xc3, 0xfd, 0x61, 0x0c, 0xd3, 0xd0, 0x56, 0x43, 0x93, 0x38, 0xfd, 0x81
};

static const u8 cie_ts_pubexp[4] = { 0x00, 0x01, 0x00, 0x01 };

/*
 * Cryptographic state for ISO/IEC 7816-4 Secure Messaging
 * (3DES-CBC encryption + ISO/IEC 9797-1 Alg. 3 Retail-MAC).
 * Ref: "CIE 3.0 - Specifiche Chip", Section 6.10.2.
 */
struct cie_sm_priv {
	u8 k_enc[24]; /* 2-key 3DES-EDE (K1 || K2 || K1) for EVP_des_ede3_cbc */
	u8 k_mac[16]; /* 2-key Retail-MAC (K1 || K2) */
	u8 ssc[8];    /* 64-bit big-endian Send Sequence Counter */
};

struct cie_drv_data {
	u8 dh_p[256];
	u8 dh_q[32];
	u8 dh_g[256];
	u8 dh_y_ifd[256];
	u8 dh_y_icc[256];
	u8 ca_mod[256];
	u8 ca_car[8];
	u8 ca_aid[6];
	u8 dapp_mod[256];
	u8 dapp_exp[8];
	size_t dapp_exp_len;
	u8 ssc[8];
	struct cie_sm_priv *sm_priv;
	u8 selected_sfi;
};

static void cie_inc_ssc(u8 ssc[8])
{
	int i;
	for (i = 7; i >= 0; i--) {
		if (++ssc[i] != 0)
			break;
	}
}

/*
 * Computes ISO/IEC 9797-1 MAC Algorithm 3 (Retail-MAC) with ISO/IEC 9797-1
 * padding method 2 (already applied to `data` by sm-iso).
 * Uses EVP_des_ede3_ecb with repeated 8-byte subkeys so it works natively on
 * OpenSSL 3.x default provider without requiring the legacy provider.
 */
static int cie_retail_mac(const u8 k_mac[16], const u8 ssc[8],
			  const u8 *data, size_t datalen, u8 mac[8])
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	u8 k1_3des[24], k2_3des[24];
	u8 iv[8], block[8];
	size_t offset = 0;
	int outl = 0, r = SC_ERROR_INTERNAL;

	if (!ctx)
		return SC_ERROR_OUT_OF_MEMORY;

	memcpy(k1_3des, k_mac, 8);
	memcpy(k1_3des + 8, k_mac, 8);
	memcpy(k1_3des + 16, k_mac, 8);

	memcpy(k2_3des, k_mac + 8, 8);
	memcpy(k2_3des + 8, k_mac + 8, 8);
	memcpy(k2_3des + 16, k_mac + 8, 8);

	/* Step 1: Encrypt SSC with DES(K1) as initial CBC chaining value */
	if (EVP_EncryptInit_ex(ctx, EVP_des_ede3_ecb(), NULL, k1_3des, NULL) != 1)
		goto err;
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	if (EVP_EncryptUpdate(ctx, iv, &outl, ssc, 8) != 1)
		goto err;

	/* Step 2: Single-DES CBC-MAC with K1 across all 8-byte blocks */
	while (offset < datalen) {
		size_t i;
		for (i = 0; i < 8; i++)
			block[i] = iv[i] ^ ((offset + i < datalen) ? data[offset + i] : 0x00);
		if (EVP_EncryptUpdate(ctx, iv, &outl, block, 8) != 1)
			goto err;
		offset += 8;
	}

	/* Step 3: Decrypt final block with DES(K2) and re-encrypt with DES(K1) */
	EVP_CIPHER_CTX_reset(ctx);
	if (EVP_DecryptInit_ex(ctx, EVP_des_ede3_ecb(), NULL, k2_3des, NULL) != 1)
		goto err;
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	if (EVP_DecryptUpdate(ctx, block, &outl, iv, 8) != 1)
		goto err;

	EVP_CIPHER_CTX_reset(ctx);
	if (EVP_EncryptInit_ex(ctx, EVP_des_ede3_ecb(), NULL, k1_3des, NULL) != 1)
		goto err;
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	if (EVP_EncryptUpdate(ctx, mac, &outl, block, 8) != 1)
		goto err;

	r = SC_SUCCESS;
err:
	OPENSSL_cleanse(k1_3des, sizeof(k1_3des));
	OPENSSL_cleanse(k2_3des, sizeof(k2_3des));
	EVP_CIPHER_CTX_free(ctx);
	return r;
}

static int cie_sm_encrypt(sc_card_t *card, const struct iso_sm_ctx *ctx,
			  const u8 *data, size_t datalen, u8 **enc)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
	u8 iv[8] = { 0 };
	u8 *buf = malloc(datalen + 8);
	int outl = 0;

	if (!cctx || !buf) {
		EVP_CIPHER_CTX_free(cctx);
		free(buf);
		return SC_ERROR_OUT_OF_MEMORY;
	}

	EVP_EncryptInit_ex(cctx, EVP_des_ede3_cbc(), NULL, priv->k_enc, iv);
	EVP_CIPHER_CTX_set_padding(cctx, 0);
	EVP_EncryptUpdate(cctx, buf, &outl, data, (int)datalen);
	EVP_CIPHER_CTX_free(cctx);

	*enc = buf;
	return outl;
}

static int cie_sm_decrypt(sc_card_t *card, const struct iso_sm_ctx *ctx,
			  const u8 *enc, size_t enclen, u8 **data)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
	u8 iv[8] = { 0 };
	u8 *buf = malloc(enclen + 8);
	int outl = 0;

	if (!cctx || !buf) {
		EVP_CIPHER_CTX_free(cctx);
		free(buf);
		return SC_ERROR_OUT_OF_MEMORY;
	}

	EVP_DecryptInit_ex(cctx, EVP_des_ede3_cbc(), NULL, priv->k_enc, iv);
	EVP_CIPHER_CTX_set_padding(cctx, 0);
	EVP_DecryptUpdate(cctx, buf, &outl, enc, (int)enclen);
	EVP_CIPHER_CTX_free(cctx);

	*data = buf;
	return outl;
}

static int cie_sm_authenticate(sc_card_t *card, const struct iso_sm_ctx *ctx,
			       const u8 *data, size_t datalen, u8 **outdata)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	u8 *mac = malloc(8);
	int r;

	if (!mac)
		return SC_ERROR_OUT_OF_MEMORY;

	r = cie_retail_mac(priv->k_mac, priv->ssc, data, datalen, mac);
	if (r != SC_SUCCESS) {
		free(mac);
		return r;
	}
	*outdata = mac;
	return 8;
}

static int cie_sm_verify_auth(sc_card_t *card, const struct iso_sm_ctx *ctx,
			      const u8 *mac, size_t maclen,
			      const u8 *macdata, size_t macdatalen)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	u8 expected[8];
	int r;

	if (maclen != 8)
		return SC_ERROR_INVALID_DATA;

	r = cie_retail_mac(priv->k_mac, priv->ssc, macdata, macdatalen, expected);
	if (r != SC_SUCCESS)
		return r;

	if (memcmp(mac, expected, 8) != 0)
		return SC_ERROR_SM_AUTHENTICATION_FAILED;

	return SC_SUCCESS;
}

static int cie_sm_pre_transmit(sc_card_t *card, const struct iso_sm_ctx *ctx, sc_apdu_t *apdu)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	cie_inc_ssc(priv->ssc);
	return SC_SUCCESS;
}

static int cie_sm_post_transmit(sc_card_t *card, const struct iso_sm_ctx *ctx, sc_apdu_t *sm_apdu)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	cie_inc_ssc(priv->ssc);
	return SC_SUCCESS;
}

static void cie_sm_clear_free(const struct iso_sm_ctx *ctx)
{
	if (ctx && ctx->priv_data) {
		OPENSSL_cleanse(ctx->priv_data, sizeof(struct cie_sm_priv));
		free(ctx->priv_data);
	}
}

/*
 * Selects the root IAS-ECC application followed by DF_CIE (A0 00 00 00 00 39),
 * which contains EF.Cert_CIE (1003), SDO PIN (BF8101), SDO Cert_CIE.Kpriv (BF9001),
 * and SDO K_DH (BFA101).
 * Ref: "CIE 3.0 - Specifiche Chip", Section 6.8 & Annex A (pp. 24-27).
 */
static const u8 cie_ias_root_aid[] = {
	0xA0, 0x00, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00, 0x09, 0x81, 0x60, 0x01
};

static int cie_select_ias(sc_card_t *card)
{
	sc_apdu_t apdu;
	int r;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	/* 1. Direct SELECT DF_CIE (works on ST/InCard - card B) */
	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x04, 0x0C,
			  cie_df_aid, sizeof(cie_df_aid), NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	if (r == SC_SUCCESS && apdu.sw1 == 0x90 && apdu.sw2 == 0x00)
		LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);

	/* 2. Fallback: SELECT IAS Root + DF_CIE (works on Gemalto - card A) */
	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x04, 0x0C,
			  cie_ias_root_aid, sizeof(cie_ias_root_aid), NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "SELECT IAS Root failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "SELECT IAS Root SW error");

	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x04, 0x0C,
			  cie_df_aid, sizeof(cie_df_aid), NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "SELECT DF_CIE failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "SELECT DF_CIE SW error");

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

/*
 * Reads EF.DH (EFID = D004, SFI = 1B) under Master File (3F00) and extracts the
 * 2048-bit Diffie-Hellman domain parameters: prime p (tag 0x81) and generator g (tag 0x83),
 * then re-selects DF_CIE.
 * Ref: "CIE 3.0 - Specifiche Chip", Section 6.10.2 & Annex A (p. 24).
 */
static int cie_read_dh_params(sc_card_t *card, u8 *p_buf, size_t *p_len,
			      u8 *q_buf, size_t *q_len, u8 *g_buf, size_t *g_len)
{
	sc_apdu_t apdu;
	u8 mf[2] = { 0x3F, 0x00 };
	u8 fid[2] = { 0xD0, 0x04 };
	u8 raw[600];
	size_t total = 0, pos = 0;
	int r;

	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x00, 0x0C, mf, 2, NULL, 0);
	LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "SELECT MF failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "SELECT MF SW error");

	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x02, 0x0C, fid, 2, NULL, 0);
	LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "SELECT D004 failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "SELECT D004 SW error");

	while (total < 564) {
		size_t chunk = (564 - total > 255) ? 255 : (564 - total);
		sc_format_apdu_ex(&apdu, 0x00, 0xB0, (total >> 8) & 0xFF, total & 0xFF,
				  NULL, 0, raw + total, chunk);
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "READ D004 failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "READ D004 SW error");
		if (apdu.resplen == 0)
			break;
		total += apdu.resplen;
	}

	*p_len = 0;
	*q_len = 0;
	*g_len = 0;
	while (pos + 4 <= total) {
		if (raw[pos] == 0x81 && raw[pos + 1] == 0x82 &&
		    raw[pos + 2] == 0x01 && raw[pos + 3] == 0x00 && pos + 260 <= total) {
			memcpy(p_buf, raw + pos + 4, 256);
			*p_len = 256;
			pos += 260;
		} else if (raw[pos] == 0x82 && raw[pos + 1] == 0x20 && pos + 34 <= total) {
			memcpy(q_buf, raw + pos + 2, 32);
			*q_len = 32;
			pos += 34;
		} else if (raw[pos] == 0x83 && raw[pos + 1] == 0x82 &&
			   raw[pos + 2] == 0x01 && raw[pos + 3] == 0x00 && pos + 260 <= total) {
			memcpy(g_buf, raw + pos + 4, 256);
			*g_len = 256;
			pos += 260;
		} else {
			pos++;
		}
	}

	LOG_TEST_RET(card->ctx, cie_select_ias(card), "Re-select DF_CIE failed");
	return (*p_len == 256 && *q_len == 32 && *g_len == 256) ? SC_SUCCESS : SC_ERROR_INVALID_DATA;
}

/*
 * Performs the ephemeral Diffie-Hellman key agreement and starts ISO/IEC 7816-4
 * Secure Messaging (3DES-CBC + SHA-1 KDF).
 * Ref: "CIE 3.0 - Specifiche Chip", Section 6.10.2 (pp. 15-16):
 *   1. Generates ephemeral PrK.IFD and computes PuK.IFD = g^PrK.IFD mod p.
 *   2. Sends PuK.IFD via MSE:SET KAT (00 22 41 A6, alg=0x9B, key_ref=0x81).
 *   3. Retrieves PuK.ICC via GET DATA (00 CB 3F FF 06 4D 04 A6 02 91 00).
 *   4. Computes ZZ = PuK.ICC^PrK.IFD mod p and derives K_enc, K_mac via SHA-1.
 *   5. Starts OpenSC's native ISO SM layer via iso_sm_start().
 */

static int cie_establish_dh_sm(sc_card_t *card, struct cie_drv_data *drv)
{
	u8 zz_buf[256];
	size_t p_len = sizeof(drv->dh_p), q_len = sizeof(drv->dh_q), g_len = sizeof(drv->dh_g);
	BIGNUM *p = NULL, *q = NULL, *g = NULL, *x = NULL, *y = NULL, *bn_icc = NULL, *zz = NULL;
	BN_CTX *bn_ctx = NULL;
	sc_apdu_t apdu;
	u8 mse_data[266];
	const u8 get_y[] = { 0x4D, 0x04, 0xA6, 0x02, 0x91, 0x00 };
	struct cie_sm_priv *priv = NULL;
	struct iso_sm_ctx *sctx = NULL;
	u8 kdf_in[260], digest[SHA256_DIGEST_LENGTH];
	int r = SC_ERROR_INTERNAL;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	r = cie_read_dh_params(card, drv->dh_p, &p_len, drv->dh_q, &q_len, drv->dh_g, &g_len);
	LOG_TEST_RET(card->ctx, r, "Cannot parse DH parameters from EF.DH");

	bn_ctx = BN_CTX_new();
	p = BN_bin2bn(drv->dh_p, (int)p_len, NULL);
	q = BN_bin2bn(drv->dh_q, (int)q_len, NULL);
	g = BN_bin2bn(drv->dh_g, (int)g_len, NULL);
	x = BN_new();
	y = BN_new();
	zz = BN_new();
	if (!bn_ctx || !p || !q || !g || !x || !y || !zz) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}

	do {
		BN_rand(x, 256, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY);
	} while (BN_cmp(x, q) >= 0);
	BN_set_bit(x, 0);
	BN_mod_exp(y, g, x, p, bn_ctx);
	BN_bn2binpad(y, drv->dh_y_ifd, 256);

	mse_data[0] = 0x80; mse_data[1] = 0x01; mse_data[2] = 0x9B;
	mse_data[3] = 0x83; mse_data[4] = 0x01; mse_data[5] = 0x81;
	mse_data[6] = 0x91; mse_data[7] = 0x82; mse_data[8] = 0x01; mse_data[9] = 0x00;
	memcpy(mse_data + 10, drv->dh_y_ifd, 256);

	sc_format_apdu_ex(&apdu, 0x10, 0x22, 0x41, 0xA6, mse_data, 200, NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	if (r != SC_SUCCESS || apdu.sw1 != 0x90) {
		r = SC_ERROR_CARD_CMD_FAILED;
		goto done;
	}

	sc_format_apdu_ex(&apdu, 0x00, 0x22, 0x41, 0xA6, mse_data + 200, 66, NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	if (r != SC_SUCCESS || apdu.sw1 != 0x90) {
		r = SC_ERROR_CARD_CMD_FAILED;
		goto done;
	}

	{
		u8 y_resp[300] = { 0 };
		sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0xCB, 0x3F, 0xFF);
		apdu.data = get_y;
		apdu.datalen = sizeof(get_y);
		apdu.lc = sizeof(get_y);
		apdu.resp = y_resp;
		apdu.resplen = 256;
		apdu.le = 0;
		apdu.flags |= SC_APDU_FLAGS_NO_GET_RESP;
		r = sc_transmit_apdu(card, &apdu);
		if (r != SC_SUCCESS || apdu.resplen != 256 || apdu.sw1 != 0x61) {
			r = SC_ERROR_CARD_CMD_FAILED;
			goto done;
		}
		sc_format_apdu(card, &apdu, SC_APDU_CASE_2_SHORT, 0xC0, 0x00, 0x00);
		apdu.resp = y_resp + 256;
		apdu.resplen = 8;
		apdu.le = 8;
		r = sc_transmit_apdu(card, &apdu);
		if (r != SC_SUCCESS || apdu.sw1 != 0x90 || apdu.resplen != 8) {
			r = SC_ERROR_CARD_CMD_FAILED;
			goto done;
		}
		memcpy(drv->dh_y_icc, y_resp + 8, 256);
	}

	bn_icc = BN_bin2bn(drv->dh_y_icc, 256, NULL);
	if (!bn_icc) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}
	BN_mod_exp(zz, bn_icc, x, p, bn_ctx);
	BN_bn2binpad(zz, zz_buf, 256);

	priv = calloc(1, sizeof(*priv));
	sctx = iso_sm_ctx_create();
	if (!priv || !sctx) {
		free(priv);
		iso_sm_ctx_clear_free(sctx);
		r = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}

	memcpy(kdf_in, zz_buf, 256);
	kdf_in[256] = 0x00; kdf_in[257] = 0x00; kdf_in[258] = 0x00; kdf_in[259] = 0x01;
	SHA256(kdf_in, 260, digest);
	memcpy(priv->k_enc, digest, 16);
	memcpy(priv->k_enc + 16, priv->k_enc, 8);

	kdf_in[259] = 0x02;
	SHA256(kdf_in, 260, digest);
	memcpy(priv->k_mac, digest, 16);

	priv->ssc[7] = 1;

	OPENSSL_cleanse(zz_buf, sizeof(zz_buf));
	OPENSSL_cleanse(kdf_in, sizeof(kdf_in));

	sctx->priv_data = priv;
	sctx->padding_indicator = SM_ISO_PADDING;
	sctx->block_length = 8;
	sctx->encrypt = cie_sm_encrypt;
	sctx->decrypt = cie_sm_decrypt;
	sctx->authenticate = cie_sm_authenticate;
	sctx->verify_authentication = cie_sm_verify_auth;
	sctx->pre_transmit = cie_sm_pre_transmit;
	sctx->post_transmit = cie_sm_post_transmit;
	sctx->clear_free = cie_sm_clear_free;

	r = iso_sm_start(card, sctx);
	if (r != SC_SUCCESS) {
		iso_sm_ctx_clear_free(sctx);
		goto done;
	}
	drv->sm_priv = priv;

	sc_log(card->ctx, "CIE 3.0 Secure Messaging established");

done:
	BN_clear_free(p);
	BN_clear_free(q);
	BN_clear_free(g);
	BN_clear_free(x);
	BN_clear_free(y);
	BN_clear_free(bn_icc);
	BN_clear_free(zz);
	BN_CTX_free(bn_ctx);
	LOG_FUNC_RETURN(card->ctx, r);
}

static int cie_read_dapp_keys(sc_card_t *card, struct cie_drv_data *drv)
{
	sc_apdu_t apdu;
	const u8 get_ca[] = { 0x4D, 0x09, 0x70, 0x07, 0xBF, 0xA0, 0x04, 0x03, 0x7F, 0x49, 0x80 };
	u8 ca_resp[400] = { 0 }, ca_chr[16] = { 0 }, ca_cha[16] = { 0 };
	size_t ca_chr_len = 0, ca_cha_len = 0, total = 0, pos = 0;
	u8 int_kpub[400] = { 0 };
	int got_ca = 0, got_dapp = 0, r;

	/* 1. GET DATA ExtCV.Kpub (BF A0 04, 308 bytes: 256 B + GET RESPONSE 52 B) */
	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0xCB, 0x3F, 0xFF);
	apdu.data = get_ca;
	apdu.datalen = sizeof(get_ca);
	apdu.lc = sizeof(get_ca);
	apdu.resp = ca_resp;
	apdu.resplen = 256;
	apdu.le = 0;
	apdu.flags |= SC_APDU_FLAGS_NO_GET_RESP;
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "GET DATA ExtCV.Kpub failed");
	total = apdu.resplen;

	if (apdu.sw1 == 0x61) {
		u8 rem = apdu.sw2 ? apdu.sw2 : 52;
		sc_format_apdu(card, &apdu, SC_APDU_CASE_2_SHORT, 0xC0, 0x00, 0x00);
		apdu.resp = ca_resp + total;
		apdu.resplen = rem;
		apdu.le = rem;
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "GET RESPONSE ExtCV failed");
		total += apdu.resplen;
	}
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "ExtCV.Kpub SW error");

	while (pos + 4 <= total) {
		if (ca_resp[pos] == 0x81 && ca_resp[pos + 1] == 0x82 &&
		    ca_resp[pos + 2] == 0x01 && ca_resp[pos + 3] == 0x00 && pos + 260 <= total) {
			memcpy(drv->ca_mod, ca_resp + pos + 4, 256);
			got_ca = 1;
			pos += 260;
		} else if (ca_resp[pos] == 0x5F && ca_resp[pos + 1] == 0x20 && pos + 3 < total) {
			ca_chr_len = ca_resp[pos + 2];
			if (ca_chr_len <= sizeof(ca_chr) && pos + 3 + ca_chr_len <= total)
				memcpy(ca_chr, ca_resp + pos + 3, ca_chr_len);
			pos += 3 + ca_chr_len;
		} else if (ca_resp[pos] == 0x5F && ca_resp[pos + 1] == 0x4C && pos + 3 < total) {
			ca_cha_len = ca_resp[pos + 2];
			if (ca_cha_len <= sizeof(ca_cha) && pos + 3 + ca_cha_len <= total)
				memcpy(ca_cha, ca_resp + pos + 3, ca_cha_len);
			pos += 3 + ca_cha_len;
		} else {
			pos++;
		}
	}
	if (!got_ca || ca_chr_len < 12 || ca_cha_len < 6)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);

	memcpy(drv->ca_car, ca_chr + 4, 8);
	memcpy(drv->ca_aid, ca_cha, 6);

	/* 2. Read EF.Int.Kpub (1004, SFI 04 = P1 0x84) in two short chunks */
	sc_format_apdu_ex(&apdu, 0x00, 0xB0, 0x84, 0x00, NULL, 0, int_kpub, 200);
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "READ SFI 04 chunk 1 failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "READ SFI 04 chunk 1 SW");
	total = apdu.resplen;

	sc_format_apdu_ex(&apdu, 0x00, 0xB0, 0x84, 200, NULL, 0, int_kpub + total, 100);
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "READ SFI 04 chunk 2 failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "READ SFI 04 chunk 2 SW");
	total += apdu.resplen;

	/* Parse PKCS#1 RSAPublicKey (ASN.1 SEQUENCE of two INTEGERs: tag 0x02) */
	pos = 0;
	while (pos + 4 <= total) {
		if (int_kpub[pos] == 0x02 && int_kpub[pos + 1] == 0x82) {
			size_t mlen = ((size_t)int_kpub[pos + 2] << 8) | int_kpub[pos + 3];
			if (mlen == 257 && int_kpub[pos + 4] == 0x00 && pos + 5 + 256 <= total) {
				memcpy(drv->dapp_mod, int_kpub + pos + 5, 256);
				got_dapp = 1;
				pos += 5 + 256;
				continue;
			} else if (mlen == 256 && pos + 4 + 256 <= total) {
				memcpy(drv->dapp_mod, int_kpub + pos + 4, 256);
				got_dapp = 1;
				pos += 4 + 256;
				continue;
			}
		} else if (got_dapp && int_kpub[pos] == 0x02 &&
			   pos + 2 < total && int_kpub[pos + 1] > 0 && int_kpub[pos + 1] <= 8) {
			drv->dapp_exp_len = int_kpub[pos + 1];
			if (pos + 2 + drv->dapp_exp_len <= total)
				memcpy(drv->dapp_exp, int_kpub + pos + 2, drv->dapp_exp_len);
			break;
		}
		pos++;
	}
	if (!got_dapp || drv->dapp_exp_len == 0)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);

	sc_log(card->ctx, "DAPP keys OK: CAR=%02X%02X%02X%02X%02X%02X%02X%02X, Int.Kpub exp_len=%zu",
	       drv->ca_car[0], drv->ca_car[1], drv->ca_car[2], drv->ca_car[3],
	       drv->ca_car[4], drv->ca_car[5], drv->ca_car[6], drv->ca_car[7],
	       drv->dapp_exp_len);
	return SC_SUCCESS;
}

static int cie_rsa_raw(const u8 *mod, size_t mod_len, const u8 *exp, size_t exp_len,
		       const u8 *in, size_t in_len, u8 *out, size_t out_len)
{
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *n = BN_bin2bn(mod, (int)mod_len, NULL);
	BIGNUM *e = BN_bin2bn(exp, (int)exp_len, NULL);
	BIGNUM *m = BN_bin2bn(in, (int)in_len, NULL);
	BIGNUM *res = BN_new();
	int r = SC_ERROR_INTERNAL;

	if (ctx && n && e && m && res && BN_mod_exp(res, m, e, n, ctx) == 1) {
		BN_bn2binpad(res, out, (int)out_len);
		r = SC_SUCCESS;
	}
	BN_clear_free(n);
	BN_clear_free(e);
	BN_clear_free(m);
	BN_clear_free(res);
	BN_CTX_free(ctx);
	return r;
}

static size_t cie_build_cv_cert_selfdesc(const struct cie_drv_data *drv,
					 const u8 chr[12], u8 *out_tlv)
{
	u8 body[340], to_sign[256], sig[256], digest[32];
	size_t blen = 0, tlen = 0;

	/* 5F29: Certificate Profile Identifier (0x80 for ISO/IEC 9796-2 + SHA-256) */
	body[blen++] = 0x5F; body[blen++] = 0x29; body[blen++] = 0x01; body[blen++] = 0x80;

	/* 42: Certification Authority Reference (CAR, 8 bytes) */
	body[blen++] = 0x42; body[blen++] = 0x08;
	memcpy(body + blen, drv->ca_car, 8); blen += 8;

	/* 5F20: Certificate Holder Reference (CHR, 12 bytes) */
	body[blen++] = 0x5F; body[blen++] = 0x20; body[blen++] = 0x0C;
	memcpy(body + blen, chr, 12); blen += 12;

	/* 7F4C: Certificate Holder Authorization Template (AID 6 B + role 0x01) */
	body[blen++] = 0x7F; body[blen++] = 0x4C; body[blen++] = 0x09;
	body[blen++] = 0x06; body[blen++] = 0x06;
	memcpy(body + blen, drv->ca_aid, 6); blen += 6;
	body[blen++] = 0x53; body[blen++] = 0x01; body[blen++] = 0x01;

	/* 7F49: Public Key Template (OID 9 B + Modulus 256 B + Exponent 4 B) */
	body[blen++] = 0x7F; body[blen++] = 0x49;
	body[blen++] = 0x82; body[blen++] = 0x01; body[blen++] = 0x16;
	body[blen++] = 0x06; body[blen++] = 0x09;
	{
		const u8 oid[9] = { 0x2A, 0x81, 0x22, 0xF4, 0x2A, 0x02, 0x04, 0x01, 0x04 };
		memcpy(body + blen, oid, 9); blen += 9;
	}
	body[blen++] = 0x81; body[blen++] = 0x82; body[blen++] = 0x01; body[blen++] = 0x00;
	memcpy(body + blen, cie_ts_module, 256); blen += 256;
	body[blen++] = 0x82; body[blen++] = 0x04;
	memcpy(body + blen, cie_ts_pubexp, 4); blen += 4;

	/* ISO/IEC 9796-2 signature over body (first 222 bytes recoverable) */
	SHA256(body, blen, digest);
	to_sign[0] = 0x6A;
	memcpy(to_sign + 1, body, 222);
	memcpy(to_sign + 223, digest, 32);
	to_sign[255] = 0xBC;

	if (cie_rsa_raw(drv->ca_mod, 256, cie_extauth_privexp, 256,
			to_sign, 256, sig, 256) != SC_SUCCESS)
		return 0;

	/* Wrap in 7F21 [ 7F4E (body) | 5F37 (signature) ] */
	{
		size_t total_inner = 5 + blen + 5 + 256;
		out_tlv[tlen++] = 0x7F; out_tlv[tlen++] = 0x21;
		out_tlv[tlen++] = 0x82;
		out_tlv[tlen++] = (total_inner >> 8) & 0xFF;
		out_tlv[tlen++] = total_inner & 0xFF;

		out_tlv[tlen++] = 0x7F; out_tlv[tlen++] = 0x4E;
		out_tlv[tlen++] = 0x82;
		out_tlv[tlen++] = (blen >> 8) & 0xFF;
		out_tlv[tlen++] = blen & 0xFF;
		memcpy(out_tlv + tlen, body, blen); tlen += blen;

		out_tlv[tlen++] = 0x5F; out_tlv[tlen++] = 0x37;
		out_tlv[tlen++] = 0x82; out_tlv[tlen++] = 0x01; out_tlv[tlen++] = 0x00;
		memcpy(out_tlv + tlen, sig, 256); tlen += 256;
	}
	return tlen;
}

static int cie_mutual_auth(sc_card_t *card, struct cie_drv_data *drv)
{
	sc_apdu_t apdu;
	u8 sn_ifd[8] = { 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
	u8 chr[12] = { 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
	u8 end_cert[320], to_sign[256], cert_sign[256], cert_tlv[360];
	u8 rnd_icc[8], rnd_ifd[8], prnd[222], digest[32], sign_resp[256], ch_resp[264];
	u8 int_resp[280] = { 0 }, int_plain[256], calc_hash[32];
	size_t end_len = 0, cert_tlv_len = 0, off = 0;
	EVP_MD_CTX *mdctx = NULL;
	int r;

	/* 1. Build & sign Cert.TS (non-self-descriptive format for Gemalto/NXP) */
	end_cert[end_len++] = 0x8A;
	memcpy(end_cert + end_len, drv->ca_car, 8); end_len += 8;
	memcpy(end_cert + end_len, chr, 12); end_len += 12;
	memcpy(end_cert + end_len, drv->ca_aid, 6); end_len += 6;
	end_cert[end_len++] = 0x01;
	{
		const u8 oid[9] = { 0x2A, 0x81, 0x22, 0xF4, 0x2A, 0x02, 0x04, 0x01, 0x04 };
		memcpy(end_cert + end_len, oid, 9); end_len += 9;
	}
	memcpy(end_cert + end_len, cie_ts_module, 256); end_len += 256;
	memcpy(end_cert + end_len, cie_ts_pubexp, 4); end_len += 4;

	SHA256(end_cert, end_len, digest);
	to_sign[0] = 0x6A;
	memcpy(to_sign + 1, end_cert, 222);
	memcpy(to_sign + 223, digest, 32);
	to_sign[255] = 0xBC;

	LOG_TEST_RET(card->ctx, cie_rsa_raw(drv->ca_mod, 256, cie_extauth_privexp, 256,
					   to_sign, 256, cert_sign, 256), "Sign Cert.TS failed");

	{
		size_t rem_len = end_len - 222;
		size_t body_len = 5 + 256 + 3 + rem_len + 2 + 8;
		cert_tlv[cert_tlv_len++] = 0x7F; cert_tlv[cert_tlv_len++] = 0x21;
		cert_tlv[cert_tlv_len++] = 0x82;
		cert_tlv[cert_tlv_len++] = (body_len >> 8) & 0xFF;
		cert_tlv[cert_tlv_len++] = body_len & 0xFF;

		cert_tlv[cert_tlv_len++] = 0x5F; cert_tlv[cert_tlv_len++] = 0x37;
		cert_tlv[cert_tlv_len++] = 0x82; cert_tlv[cert_tlv_len++] = 0x01; cert_tlv[cert_tlv_len++] = 0x00;
		memcpy(cert_tlv + cert_tlv_len, cert_sign, 256); cert_tlv_len += 256;

		cert_tlv[cert_tlv_len++] = 0x5F; cert_tlv[cert_tlv_len++] = 0x38;
		cert_tlv[cert_tlv_len++] = (u8)rem_len;
		memcpy(cert_tlv + cert_tlv_len, end_cert + 222, rem_len); cert_tlv_len += rem_len;

		cert_tlv[cert_tlv_len++] = 0x42; cert_tlv[cert_tlv_len++] = 0x08;
		memcpy(cert_tlv + cert_tlv_len, drv->ca_car, 8); cert_tlv_len += 8;
	}

	/* 2. MSE SET CRT DST + PSO:VERIFY CERTIFICATE */
	{
		u8 dst[] = { 0x80, 0x01, 0x41, 0x83, 0x01, 0x84 };
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x81, 0xB6);
		apdu.data = dst; apdu.datalen = sizeof(dst); apdu.lc = sizeof(dst);
		LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "MSE:SET DST failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "MSE:SET DST SW");

		off = 0;
		while (off < cert_tlv_len) {
			size_t chunk = (cert_tlv_len - off > 200) ? 200 : (cert_tlv_len - off);
			u8 cla = (off + chunk < cert_tlv_len) ? 0x10 : 0x00;
			sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x2A, 0x00, 0xAE);
			apdu.cla = cla; apdu.data = cert_tlv + off; apdu.datalen = chunk; apdu.lc = chunk;
			LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "PSO:VERIFY CERT failed");
			if (cla == 0x10)
				LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "PSO:VERIFY CERT chunk SW");
			off += chunk;
		}

		/* Fallback to self-descriptive CV certificate (7F4E + 5F37) for ST/InCard chips */
		if (apdu.sw1 == 0x6A && apdu.sw2 == 0x80) {
			u8 sd_tlv[650];
			size_t sd_len = cie_build_cv_cert_selfdesc(drv, chr, sd_tlv);
			if (sd_len == 0)
				LOG_FUNC_RETURN(card->ctx, SC_ERROR_INTERNAL);

			off = 0;
			while (off < sd_len) {
				size_t chunk = (sd_len - off > 200) ? 200 : (sd_len - off);
				u8 cla = (off + chunk < sd_len) ? 0x10 : 0x00;
				sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x2A, 0x00, 0xAE);
				apdu.cla = cla; apdu.data = sd_tlv + off; apdu.datalen = chunk; apdu.lc = chunk;
				LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "PSO:VERIFY CERT (SD) failed");
				LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "PSO:VERIFY CERT (SD) SW");
				off += chunk;
			}
		} else {
			LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "PSO:VERIFY CERT SW");
		}
	}

	/* 3. MSE SET AT (CHR) + GET CHALLENGE (RND.ICC) */
	{
		u8 set_chr[14] = { 0x83, 0x0C };
		memcpy(set_chr + 2, chr, 12);
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x81, 0xA4);
		apdu.data = set_chr; apdu.datalen = sizeof(set_chr); apdu.lc = sizeof(set_chr);
		LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "MSE:SET CHR failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "MSE:SET CHR SW");

		sc_format_apdu_ex(&apdu, 0x00, 0x84, 0x00, 0x00, NULL, 0, rnd_icc, 8);
		LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "GET CHALLENGE failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "GET CHALLENGE SW");
	}

	/* 4. EXTERNAL AUTHENTICATE (00 82 00 00) */
	RAND_bytes(prnd, sizeof(prnd));
	mdctx = EVP_MD_CTX_new();
	EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
	EVP_DigestUpdate(mdctx, prnd, sizeof(prnd));
	EVP_DigestUpdate(mdctx, drv->dh_y_ifd, 256);
	EVP_DigestUpdate(mdctx, sn_ifd, 8);
	EVP_DigestUpdate(mdctx, rnd_icc, 8);
	EVP_DigestUpdate(mdctx, drv->dh_y_icc, 256);
	EVP_DigestUpdate(mdctx, drv->dh_g, 256);
	EVP_DigestUpdate(mdctx, drv->dh_p, 256);
	EVP_DigestUpdate(mdctx, drv->dh_q, 32);
	EVP_DigestFinal_ex(mdctx, digest, NULL);

	to_sign[0] = 0x6A;
	memcpy(to_sign + 1, prnd, 222);
	memcpy(to_sign + 223, digest, 32);
	to_sign[255] = 0xBC;

	LOG_TEST_RET(card->ctx, cie_rsa_raw(cie_ts_module, 256, cie_ts_privexp, 256,
					   to_sign, 256, sign_resp, 256), "Sign ExtAuth failed");
	memcpy(ch_resp, sn_ifd, 8);
	memcpy(ch_resp + 8, sign_resp, 256);

	off = 0;
	while (off < 264) {
		size_t chunk = (264 - off > 200) ? 200 : (264 - off);
		u8 cla = (off + chunk < 264) ? 0x10 : 0x00;
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x82, 0x00, 0x00);
		apdu.cla = cla; apdu.data = ch_resp + off; apdu.datalen = chunk; apdu.lc = chunk;
		LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "EXTERNAL AUTHENTICATE failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "EXTERNAL AUTH SW");
		off += chunk;
	}

	/* 5. INTERNAL AUTHENTICATE (Section 6.10.4) */
	{
		u8 mse_ia[] = { 0x84, 0x01, 0x82, 0x80, 0x01, 0x9B };
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x41, 0xA4);
		apdu.data = mse_ia; apdu.datalen = sizeof(mse_ia); apdu.lc = sizeof(mse_ia);
		LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "MSE:SET IntAuth failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "MSE:SET IntAuth SW");

		RAND_bytes(rnd_ifd, 8);
		sc_format_apdu_ex(&apdu, 0x00, 0x88, 0x00, 0x00, rnd_ifd, 8, int_resp, 264);
		apdu.le = 0;
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "INTERNAL AUTHENTICATE failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "INTERNAL AUTH SW");

		if (apdu.resplen < 264 ||
		    cie_rsa_raw(drv->dapp_mod, 256, drv->dapp_exp, drv->dapp_exp_len,
				int_resp + 8, 256, int_plain, 256) != SC_SUCCESS ||
		    int_plain[0] != 0x6A || int_plain[255] != 0xBC) {
			EVP_MD_CTX_free(mdctx);
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_SM_AUTHENTICATION_FAILED);
		}

		EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
		EVP_DigestUpdate(mdctx, int_plain + 1, 222);
		EVP_DigestUpdate(mdctx, drv->dh_y_icc, 256);
		EVP_DigestUpdate(mdctx, int_resp, 8);
		EVP_DigestUpdate(mdctx, rnd_ifd, 8);
		EVP_DigestUpdate(mdctx, drv->dh_y_ifd, 256);
		EVP_DigestUpdate(mdctx, drv->dh_g, 256);
		EVP_DigestUpdate(mdctx, drv->dh_p, 256);
		EVP_DigestUpdate(mdctx, drv->dh_q, 32);
		EVP_DigestFinal_ex(mdctx, calc_hash, NULL);
		EVP_MD_CTX_free(mdctx);

		if (memcmp(calc_hash, int_plain + 223, 32) != 0)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_SM_AUTHENTICATION_FAILED);
	}

	if (drv->sm_priv) {
		memcpy(drv->sm_priv->ssc, rnd_icc + 4, 4);
		memcpy(drv->sm_priv->ssc + 4, rnd_ifd + 4, 4);
	}
	sc_log(card->ctx, "CIE 3.0 Mutual Authentication (DAPP) succeeded!");
	return SC_SUCCESS;
}

static int cie_pin_cmd(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	sc_apdu_t apdu;
	u8 pin_ref = (data && data->pin_reference) ? (u8)data->pin_reference : 0x81;
	int r;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	if (!data || data->pin_type != SC_AC_CHV)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_ARGUMENTS);

	if (data->cmd == SC_PIN_CMD_VERIFY) {
		if (!data->pin1.data || data->pin1.len != 8)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_PIN_LENGTH);

		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x20, 0x00, pin_ref);
		apdu.data = data->pin1.data;
		apdu.datalen = data->pin1.len;
		apdu.lc = data->pin1.len;
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "VERIFY PIN failed");
		if (apdu.sw1 == 0x63 && (apdu.sw2 & 0xF0) == 0xC0)
			data->pin1.tries_left = apdu.sw2 & 0x0F;
		LOG_FUNC_RETURN(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2));
	}

	if (data->cmd == SC_PIN_CMD_GET_INFO) {
		sc_format_apdu(card, &apdu, SC_APDU_CASE_1, 0x20, 0x00, pin_ref);
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "GET PIN INFO failed");
		if (apdu.sw1 == 0x63 && (apdu.sw2 & 0xF0) == 0xC0) {
			data->pin1.tries_left = apdu.sw2 & 0x0F;
			LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
		}
		LOG_FUNC_RETURN(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2));
	}

	LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED);
}

static int cie_set_security_env(sc_card_t *card,
				const struct sc_security_env *env, int se_num)
{
	sc_apdu_t apdu;
	u8 mse_data[6] = { 0x80, 0x01, 0x02, 0x84, 0x01, 0x81 };

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	if (env && (env->flags & SC_SEC_ENV_KEY_REF_PRESENT) && env->key_ref_len > 0)
		mse_data[5] = env->key_ref[0];

	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x41, 0xA4);
	apdu.data = mse_data;
	apdu.datalen = sizeof(mse_data);
	apdu.lc = sizeof(mse_data);
	LOG_TEST_RET(card->ctx, sc_transmit_apdu(card, &apdu), "MSE:SET AT Sign failed");
	LOG_FUNC_RETURN(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2));
}

static int cie_compute_signature(sc_card_t *card,
				 const u8 *data, size_t datalen,
				 u8 *out, size_t outlen)
{
	sc_apdu_t apdu;
	u8 resp[300] = { 0 };
	int r;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	if (!data || datalen == 0 || datalen > 245 || !out || outlen < 256)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_ARGUMENTS);

	/* IAS-ECC Alg 0x02: card performs PKCS#1 v1.5 padding on-card over DigestInfo */
	sc_format_apdu_ex(&apdu, 0x00, 0x88, 0x00, 0x00, data, datalen, resp, sizeof(resp));
	apdu.le = 0;
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "INTERNAL AUTHENTICATE Sign failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "INTERNAL AUTHENTICATE Sign SW");

	if (apdu.resplen < 256)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);

	memcpy(out, resp, 256);
	LOG_FUNC_RETURN(card->ctx, 256);
}

static int cie_select_file(sc_card_t *card, const sc_path_t *in_path, sc_file_t **file_out)
{
	struct cie_drv_data *drv = card->drv_data;
	sc_file_t *file = NULL;
	unsigned short fid;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	if (!in_path || in_path->len < 2)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_ARGUMENTS);

	fid = ((unsigned short)in_path->value[in_path->len - 2] << 8) | in_path->value[in_path->len - 1];

	/* Map DF_CIE elementary files to their Annex A Short File Identifiers (SFI) */
	if (fid == 0x1001)
		drv->selected_sfi = 0x01;
	else if (fid == 0x1002)
		drv->selected_sfi = 0x02;
	else if (fid == 0x1003)
		drv->selected_sfi = 0x03;
	else if (fid == 0x1004)
		drv->selected_sfi = 0x04;
	else
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_FILE_NOT_FOUND);

	if (file_out) {
		file = sc_file_new();
		if (!file)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
		file->path = *in_path;
		file->id = fid;
		file->type = SC_FILE_TYPE_WORKING_EF;
		file->ef_structure = SC_FILE_EF_TRANSPARENT;
		file->size = (fid == 0x1003) ? 2048 : 256;
		*file_out = file;
	}
	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int cie_read_binary(sc_card_t *card, unsigned int idx, u8 *buf, size_t count, unsigned long *flags)
{
	struct cie_drv_data *drv = card->drv_data;
	sc_apdu_t apdu;
	size_t total = 0;
	int r;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	if (!drv || drv->selected_sfi == 0)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_FILE_NOT_FOUND);

	while (total < count) {
		unsigned int off = idx + (unsigned int)total;
		size_t chunk = (count - total > 200) ? 200 : (count - total);
		u8 p1, p2;

		if (off == 0) {
			/* First read uses SFI in P1 (0x80 | SFI) so no prior SELECT is needed */
			p1 = 0x80 | drv->selected_sfi;
			p2 = 0x00;
		} else {
			/* Subsequent reads continue from the file implicitly selected by SFI */
			p1 = (off >> 8) & 0x7F;
			p2 = off & 0xFF;
		}

		sc_format_apdu_ex(&apdu, 0x00, 0xB0, p1, p2, NULL, 0, buf + total, chunk);
		r = sc_transmit_apdu(card, &apdu);
		if (r != SC_SUCCESS)
			return r;
		if (apdu.sw1 == 0x6B && apdu.sw2 == 0x00)
			break; /* EOF reached */
		if (apdu.sw1 != 0x90) {
			if (total > 0 && apdu.sw1 == 0x62 && apdu.sw2 == 0x82) {
				total += apdu.resplen;
				break;
			}
			return sc_check_sw(card, apdu.sw1, apdu.sw2);
		}
		total += apdu.resplen;
		if (apdu.resplen < chunk)
			break;
	}

	LOG_FUNC_RETURN(card->ctx, (int)total);
}

static int cie_match_card(sc_card_t *card)
{
	int i;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	i = _sc_match_atr(card, cie_atrs, &card->type);
	if (i < 0)
		return 0;

	if (cie_select_ias(card) != SC_SUCCESS)
		return 0;

	return 1;
}

static int cie_init(sc_card_t *card)
{
	struct cie_drv_data *drv;
	unsigned long flags;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	drv = calloc(1, sizeof(*drv));
	if (!drv)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
	card->drv_data = drv;
	card->name = "Italian CIE 3.0";
	card->type = SC_CARD_TYPE_CIE_BASE;
	card->cla = 0x00;
	card->max_send_size = 255;
	card->max_recv_size = 512;

	if (!card->ef_atr) {
		card->ef_atr = calloc(1, sizeof(struct sc_ef_atr));
		if (!card->ef_atr)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
	}
	memcpy(card->ef_atr->aid.value, cie_df_aid, sizeof(cie_df_aid));
	card->ef_atr->aid.len = sizeof(cie_df_aid);

	flags = SC_ALGORITHM_RSA_PAD_PKCS1 | SC_ALGORITHM_RSA_HASH_NONE;
	_sc_card_add_rsa_alg(card, 2048, flags, 0x10001);

	LOG_TEST_RET(card->ctx, cie_select_ias(card), "Failed to select CIE DF_CIE");

	LOG_TEST_RET(card->ctx, cie_read_dapp_keys(card, drv),
		     "Failed to read CIE 3.0 DAPP public keys");

	LOG_TEST_RET(card->ctx, cie_establish_dh_sm(card, drv),
		     "Failed to establish CIE 3.0 Secure Messaging");

	LOG_TEST_RET(card->ctx, cie_mutual_auth(card, drv),
		     "Failed to complete CIE 3.0 Mutual Authentication");

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int cie_finish(sc_card_t *card)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	sc_sm_stop(card);
	if (card->ef_atr) {
		free(card->ef_atr);
		card->ef_atr = NULL;
	}
	if (card->drv_data) {
		OPENSSL_cleanse(card->drv_data, sizeof(struct cie_drv_data));
		free(card->drv_data);
		card->drv_data = NULL;
	}
	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static struct sc_card_driver *sc_get_driver(void)
{
	struct sc_card_driver *iasecc_drv = sc_get_iasecc_driver();

	if (cie_ops.match_card == NULL) {
		cie_ops = *iasecc_drv->ops;
		cie_ops.match_card = cie_match_card;
		cie_ops.init = cie_init;
		cie_ops.finish = cie_finish;
		cie_ops.pin_cmd = cie_pin_cmd;
		cie_ops.set_security_env = cie_set_security_env;
		cie_ops.compute_signature = cie_compute_signature;
		cie_ops.select_file = cie_select_file;
		cie_ops.read_binary = cie_read_binary;
		cie_drv.atr_map = cie_atrs;
	}
	return &cie_drv;
}

struct sc_card_driver *sc_get_cie_driver(void)
{
	return sc_get_driver();
}
