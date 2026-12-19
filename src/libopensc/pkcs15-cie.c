/*
 * pkcs15-cie.c: PKCS#15 emulation for Italian Electronic Identity Card (CIE 3.0)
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

#include <stdlib.h>
#include <string.h>

#include "common/compat_strlcpy.h"
#include "internal.h"
#include "pkcs15.h"

#define CIE_PIN_AUTH_ID 0x01
#define CIE_KEY_ID      0x01

static int cie_add_pin(sc_pkcs15_card_t *p15card)
{
	sc_card_t *card = p15card->card;
	struct sc_pkcs15_auth_info info;
	struct sc_pkcs15_object obj;
	struct sc_pin_cmd_data pin_cmd_data;

	memset(&info, 0, sizeof(info));
	info.auth_id.len = 1;
	info.auth_id.value[0] = CIE_PIN_AUTH_ID;
	info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	info.attrs.pin.reference = 0x81;
	info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED |
			       SC_PKCS15_PIN_FLAG_CASE_SENSITIVE;
	info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	info.attrs.pin.min_length = 8;
	info.attrs.pin.max_length = 8;
	info.attrs.pin.stored_length = 0;
	info.attrs.pin.pad_char = 0x00;
	info.tries_left = 3;
	info.max_tries = 3;
	info.logged_in = SC_PIN_STATE_UNKNOWN;

	memset(&pin_cmd_data, 0, sizeof(pin_cmd_data));
	pin_cmd_data.cmd = SC_PIN_CMD_GET_INFO;
	pin_cmd_data.pin_type = SC_AC_CHV;
	pin_cmd_data.pin_reference = 0x81;
	if (sc_pin_cmd(card, &pin_cmd_data) == SC_SUCCESS)
		info.tries_left = pin_cmd_data.pin1.tries_left;

	memset(&obj, 0, sizeof(obj));
	strlcpy(obj.label, "PIN CIE", sizeof(obj.label));
	obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;

	return sc_pkcs15emu_add_pin_obj(p15card, &obj, &info);
}

static int cie_add_cert(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_cert_info info;
	struct sc_pkcs15_object obj;

	memset(&info, 0, sizeof(info));
	info.id.len = 1;
	info.id.value[0] = CIE_KEY_ID;
	sc_format_path("1003", &info.path);

	memset(&obj, 0, sizeof(obj));
	strlcpy(obj.label, "Certificato CIE", sizeof(obj.label));
	obj.auth_id.len = 1;
	obj.auth_id.value[0] = CIE_PIN_AUTH_ID;
	obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;

	return sc_pkcs15emu_add_x509_cert(p15card, &obj, &info);
}

static int cie_add_prkey(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_prkey_info info;
	struct sc_pkcs15_object obj;

	memset(&info, 0, sizeof(info));
	info.id.len = 1;
	info.id.value[0] = CIE_KEY_ID;
	info.modulus_length = 2048;
	info.usage = SC_PKCS15_PRKEY_USAGE_SIGN |
		     SC_PKCS15_PRKEY_USAGE_NONREPUDIATION;
	info.native = 1;
	info.key_reference = 0x81;

	memset(&obj, 0, sizeof(obj));
	strlcpy(obj.label, "Autenticazione CIE", sizeof(obj.label));
	obj.auth_id.len = 1;
	obj.auth_id.value[0] = CIE_PIN_AUTH_ID;
	obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;

	return sc_pkcs15emu_add_rsa_prkey(p15card, &obj, &info);
}

int sc_pkcs15emu_cie_init_ex(sc_pkcs15_card_t *p15card, struct sc_aid *aid)
{
	sc_card_t *card = p15card->card;
	u8 id_servizi[16] = { 0 };
	int r;

	(void)aid;
	LOG_FUNC_CALLED(card->ctx);
	if (card->type != SC_CARD_TYPE_CIE_BASE)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_WRONG_CARD);

	set_string(&p15card->tokeninfo->label, "CIE 3.0");
	set_string(&p15card->tokeninfo->manufacturer_id, "IPZS / Ministero dell'Interno");

	/* Read public NIS (EF.ID_Servizi = 1001) as token serial number */
	{
		sc_path_t path;
		sc_format_path("1001", &path);
		if (sc_select_file(card, &path, NULL) == SC_SUCCESS) {
			r = sc_read_binary(card, 0, id_servizi, 12, 0);
			if (r == 12) {
				char serial[13] = { 0 };
				memcpy(serial, id_servizi, 12);
				set_string(&p15card->tokeninfo->serial_number, serial);
			}
		}
	}

	r = cie_add_pin(p15card);
	LOG_TEST_RET(card->ctx, r, "add CIE PIN failed");

	r = cie_add_cert(p15card);
	LOG_TEST_RET(card->ctx, r, "add CIE certificate failed");

	r = cie_add_prkey(p15card);
	LOG_TEST_RET(card->ctx, r, "add CIE private key failed");

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}
