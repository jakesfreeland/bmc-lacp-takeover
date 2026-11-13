/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Netflix, Inc.
 */

#include <err.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-json.h>

#include "networkd.h"

/* D-Bus name for systemd-networkd service. */
#define	NETWORK1	"org.freedesktop.network1"

static sd_bus *bus;

int
networkd_init(void)
{
	int r;

	r = sd_bus_open_system(&bus);
	if (r < 0) {
		warnx("sd_bus_open_system: %s", strerror(-r));
		return -1;
	}
	r = sd_bus_set_method_call_timeout(bus, CALL_TIMEOUT_USEC);
	if (r < 0) {
		warnx("sd_bus_set_method_call_timeout: %s", strerror(-r));
		return -1;
	}

	/* Complete the Hello handshake, or the bus drops the idle connection. */
	r = sd_bus_flush(bus);
	if (r < 0) {
		warnx("sd_bus_flush: %s", strerror(-r));
		return -1;
	}

	return 0;
}

static int
call(const char *path, const char *iface, const char *method)
{
	sd_bus_error e = SD_BUS_ERROR_NULL;
	int r;

	r = sd_bus_call_method(bus, NETWORK1, path, iface, method, &e,
	    NULL, "");
	if (r < 0)
		warnx("%s: %s", method, e.message ? e.message : strerror(-r));
	sd_bus_error_free(&e);
	return r < 0 ? -1 : 0;
}

static char *
link_path(const char *ifname)
{
	char idx[16], *path;
	unsigned int if_idx;
	int r;

	if_idx = if_nametoindex(ifname);
	if (if_idx == 0)
		err(EXIT_FAILURE, "if_nametoindex(%s)", ifname);

	snprintf(idx, sizeof(idx), "%u", if_idx);
	r = sd_bus_path_encode("/org/freedesktop/network1/link", idx, &path);
	if (r < 0)
		errx(EXIT_FAILURE, "sd_bus_path_encode: %s", strerror(-r));
	return path;
}

int
networkd_reload(void)
{
	return call("/org/freedesktop/network1", NETWORK1 ".Manager", "Reload");
}

int
networkd_reconfigure_link(const char *ifname)
{
	char *path;
	int r;

	path = link_path(ifname);
	r = call(path, NETWORK1 ".Link", "Reconfigure");
	free(path);
	return r;
}

char *
networkd_link_network_file(const char *ifname)
{
	sd_bus_error e = SD_BUS_ERROR_NULL;
	sd_bus_message *reply = NULL;
	sd_json_variant *v = NULL;
	const char *json, *file;
	char *path, *ret = NULL;

	path = link_path(ifname);
	if (sd_bus_call_method(bus, NETWORK1, path, NETWORK1 ".Link",
	    "Describe", &e, &reply, "") < 0 ||
	    sd_bus_message_read(reply, "s", &json) < 0 ||
	    sd_json_parse(json, 0, &v, NULL, NULL) < 0) {
		warnx("describe %s: %s", ifname,
		    e.message ? e.message : "invalid reply");
	} else if ((file = sd_json_variant_string(sd_json_variant_by_key(v,
	    "NetworkFile"))) != NULL) {
		ret = strdup(file);
	}
	sd_json_variant_unref(v);
	sd_bus_message_unref(reply);
	sd_bus_error_free(&e);
	free(path);
	return ret;
}

char *
networkd_link_state(const char *ifname)
{
	sd_bus_error e = SD_BUS_ERROR_NULL;
	char *path, *state;

	path = link_path(ifname);
	if (sd_bus_get_property_string(bus, NETWORK1, path,
	    NETWORK1 ".Link", "AdministrativeState", &e, &state) < 0)
		errx(EXIT_FAILURE, "get %s state: %s", ifname, e.message);
	free(path);
	return state;
}
