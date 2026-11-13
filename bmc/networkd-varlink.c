/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Netflix, Inc.
 */

#include <err.h>
#include <stdlib.h>
#include <string.h>
#include <systemd/sd-varlink.h>

#include "networkd.h"

/* systemd-networkd varlink socket. */
#define	NETWORKD_VARLINK	"/run/systemd/netif/io.systemd.Network"

/*
 * Each call uses its own connection, so a systemd-networkd restart between
 * calls needs no reconnect.
 */
static sd_varlink *
connect_vl(void)
{
	sd_varlink *vl;
	int r;

	r = sd_varlink_connect_address(&vl, NETWORKD_VARLINK);
	if (r < 0) {
		warnx("connect to systemd-networkd: %s", strerror(-r));
		return NULL;
	}
	r = sd_varlink_set_relative_timeout(vl, CALL_TIMEOUT_USEC);
	if (r < 0)
		errx(EXIT_FAILURE, "sd_varlink_set_relative_timeout: %s",
		    strerror(-r));
	return vl;
}

static int
call(const char *method, const char *ifname)
{
	const char *error_id;
	sd_varlink *vl;
	int r;

	vl = connect_vl();
	if (vl == NULL)
		return -1;
	r = sd_varlink_callbo(vl, method, NULL, &error_id,
	    SD_JSON_BUILD_PAIR_CONDITION(ifname != NULL, "InterfaceName",
	    SD_JSON_BUILD_STRING(ifname)));
	if (r < 0)
		warnx("%s: %s", method, strerror(-r));
	else if (error_id != NULL)
		warnx("%s: %s", method, error_id);
	r = r < 0 || error_id != NULL ? -1 : 0;
	sd_varlink_close_unref(vl);
	return r;
}

int
networkd_init(void)
{
	return 0;
}

int
networkd_reload(void)
{
	return call("io.systemd.service.Reload", NULL);
}

int
networkd_reconfigure_link(const char *ifname)
{
	return call("io.systemd.Network.Link.Reconfigure", ifname);
}

/* Returns a string field of the link's description, which the caller frees. */
static char *
describe(const char *ifname, const char *key)
{
	const char *error_id, *val;
	sd_json_variant *reply;
	sd_varlink *vl;
	char *ret = NULL;

	vl = connect_vl();
	if (vl == NULL)
		return NULL;
	if (sd_varlink_callbo(vl, "io.systemd.Network.Link.Describe", &reply,
	    &error_id, SD_JSON_BUILD_PAIR_STRING("InterfaceName", ifname)) < 0 ||
	    error_id != NULL)
		warnx("describe %s: %s", ifname, error_id ? error_id : "call failed");
	else if ((val = sd_json_variant_string(sd_json_variant_by_key(
	    sd_json_variant_by_key(reply, "Interface"), key))) != NULL)
		ret = strdup(val);
	sd_varlink_close_unref(vl);
	return ret;
}

char *
networkd_link_network_file(const char *ifname)
{
	return describe(ifname, "NetworkFile");
}

char *
networkd_link_state(const char *ifname)
{
	char *state;

	state = describe(ifname, "AdministrativeState");
	if (state == NULL)
		errx(EXIT_FAILURE, "get %s state", ifname);
	return state;
}
