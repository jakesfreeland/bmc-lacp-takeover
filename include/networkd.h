/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Netflix, Inc.
 */

#ifndef NETWORKD_H
#define NETWORKD_H

/* Time to wait for systemd-networkd to answer a call. */
#define	CALL_TIMEOUT_USEC	(5 * 1000000ULL)

/* Returns 0 on success, -1 on failure. */
int networkd_init(void);

/* Return 0 once systemd-networkd accepted the request, -1 on failure. */
int networkd_reload(void);
int networkd_reconfigure_link(const char *ifname);

/* Returns the path of the link's .network file, which the caller frees. */
char *networkd_link_network_file(const char *ifname);

/* Returns the link's AdministrativeState, which the caller frees. */
char *networkd_link_state(const char *ifname);

#endif
