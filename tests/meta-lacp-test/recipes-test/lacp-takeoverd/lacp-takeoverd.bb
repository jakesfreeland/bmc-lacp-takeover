SUMMARY = "BMC LACP takeover daemon"
LICENSE = "BSD-2-Clause"
LIC_FILES_CHKSUM = "file://LICENSE;md5=3d51671892b5725d153c5bac343ebee0"

FILESEXTRAPATHS:prepend := "${THISDIR}/../../../..:"
SRC_URI = " \
    file://LICENSE \
    file://Makefile \
    file://bmc/lacp-neighbord.c \
    file://bmc/lacp-takeoverd.c \
    file://bmc/networkd-dbus.c \
    file://bmc/networkd-varlink.c \
    file://common/netlink.c \
    file://conf/00-bmc-bond0.netdev \
    file://conf/00-bmc-bond0.network \
    file://include/lacp-pdu.h \
    file://include/lacp-watchdog.h \
    file://include/netlink.h \
    file://include/networkd.h \
    file://init/lacp-neighbord.service \
    file://init/lacp-takeoverd.service \
"
S = "${UNPACKDIR}"

DEPENDS = "systemd"

inherit systemd

SYSTEMD_SERVICE:${PN} = "lacp-neighbord.service lacp-takeoverd.service"

do_compile() {
    oe_runmake -B lacp-takeoverd NETWORKD=varlink
    mv lacp-takeoverd lacp-takeoverd-varlink
    oe_runmake -B lacp-neighbord lacp-takeoverd
}

do_install() {
    install -Dm 0755 -t ${D}/usr/sbin lacp-neighbord lacp-takeoverd lacp-takeoverd-varlink
    install -Dm 0644 -t ${D}${systemd_system_unitdir} init/lacp-neighbord.service init/lacp-takeoverd.service
    install -Dm 0644 -t ${D}${sysconfdir}/systemd/network conf/00-bmc-bond0.netdev conf/00-bmc-bond0.network
}

FILES:${PN} += "/usr/sbin ${sysconfdir}/systemd/network"
