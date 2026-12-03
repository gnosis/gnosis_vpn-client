#
# Gnosis VPN (HOPR mixnet) client for OpenWrt
#
# Upstream publishes static-musl aarch64 binaries inside its signed .deb, so no
# rebuild is needed: the package unpacks the official release artifact, pins it
# by PKG_HASH, and ships the three binaries xz-compressed (43 MB of binaries plus
# a 6.5 MB geoip database do not fit a stock overlay; the init script expands
# them into tmpfs).
#
include $(TOPDIR)/rules.mk

PKG_NAME:=gnosisvpn
PKG_VERSION:=1.2.0
PKG_RELEASE:=7
PKG_LICENSE:=LGPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=LegitClub <hello@legitclub.com>

# Upstream only builds static aarch64 Linux binaries, and the shipped binaries
# are statically linked, so this package is aarch64-only by construction.
PKG_ARCH_DEPENDS:=aarch64

PKG_SOURCE:=$(PKG_NAME)_$(PKG_VERSION)_arm64.deb
PKG_SOURCE_URL:=https://github.com/gnosis/gnosis_vpn/releases/download/v$(PKG_VERSION)
PKG_HASH:=b02c24bdcdbaf6e199e5153a8402f0a6a5ee171ec9f0198c372295adb826d9b8

PKG_BUILD_DEPENDS:=xz/host

include $(INCLUDE_DIR)/package.mk

define Package/gnosisvpn
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Gnosis VPN (HOPR mixnet) client
  URL:=https://vpn.gnosis.eth.limo
  # zram-swap is a hard requirement on 512 MB boards: the worker peaks around
  # 190 MB anon RSS and is OOM-killed within seconds without swap. The payload
  # already takes 48 MB of tmpfs, so there is no headroom to borrow.
  # curl is the egress probe: without it `up` cannot prove the exit and
  # refuses to steer, so the package would install and never route.
  DEPENDS:=+kmod-tun +nftables +ip-full +ca-bundle +curl +shadow-su +xz +zram-swap
endef

define Package/gnosisvpn/description
 Gnosis VPN routes traffic through the HOPR mixnet to Gnosis-operated exits.
 Ships the privileged root daemon, the unprivileged worker and the control CLI.

 The client insists on owning the default route and installs a default-drop
 killswitch, so it runs inside its own network namespace and only LAN traffic
 is steered into it: the router's own uplink (and therefore Tailscale) keeps
 working while the LAN exits through the mixnet.
endef

define Package/gnosisvpn/conffiles
/etc/config/gnosisvpn
/etc/gnosisvpn/config.toml
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	# A .deb is an ar archive, not a tarball: pull data.tar.gz out first.
	cd $(PKG_BUILD_DIR) && ar p $(DL_DIR)/$(PKG_SOURCE) data.tar.gz | $(TAR) xzf - --no-same-owner
endef

define Build/Compile
	$(STAGING_DIR_HOST)/bin/xz -6 -T0 -c $(PKG_BUILD_DIR)/usr/bin/gnosis_vpn-root > $(PKG_BUILD_DIR)/gnosis_vpn-root.xz
	$(STAGING_DIR_HOST)/bin/xz -6 -T0 -c $(PKG_BUILD_DIR)/usr/bin/gnosis_vpn-worker > $(PKG_BUILD_DIR)/gnosis_vpn-worker.xz
	$(STAGING_DIR_HOST)/bin/xz -6 -T0 -c $(PKG_BUILD_DIR)/usr/bin/gnosis_vpn-ctl > $(PKG_BUILD_DIR)/gnosis_vpn-ctl.xz
	$(STAGING_DIR_HOST)/bin/xz -6 -T0 -c $(PKG_BUILD_DIR)/usr/share/gnosisvpn/geoip.mmdb > $(PKG_BUILD_DIR)/geoip.mmdb.xz
endef

define Package/gnosisvpn/install
	$(INSTALL_DIR) $(1)/usr/share/gnosisvpn/payload
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/gnosis_vpn-root.xz $(1)/usr/share/gnosisvpn/payload/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/gnosis_vpn-worker.xz $(1)/usr/share/gnosisvpn/payload/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/gnosis_vpn-ctl.xz $(1)/usr/share/gnosisvpn/payload/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/geoip.mmdb.xz $(1)/usr/share/gnosisvpn/payload/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/gnosisvpn/geoip.NOTICE $(1)/usr/share/gnosisvpn/
	$(INSTALL_DATA) ./files/LICENSE $(1)/usr/share/gnosisvpn/LICENSE
	$(INSTALL_DIR) $(1)/usr/share/gnosisvpn/curvy-zk

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/gnosis-ctl $(1)/usr/bin/
	$(INSTALL_BIN) ./files/gnosis-ns.sh $(1)/usr/bin/
	$(INSTALL_BIN) ./files/gnosis-ns-run.sh $(1)/usr/bin/
	$(INSTALL_BIN) ./files/gnosis-ns-client.sh $(1)/usr/bin/
	$(INSTALL_BIN) ./files/gnosis-ns-watch.sh $(1)/usr/bin/

	# Survives a firewall reload: fw4 rebuilds inet fw4 from scratch, so an
	# imperative insert into its forward chain lasts until the next ifup.
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/forward
	$(INSTALL_DATA) ./files/nftables-forward.nft $(1)/usr/share/nftables.d/chain-pre/forward/10-gnosisvpn.nft

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/gnosisvpn.init $(1)/etc/init.d/gnosisvpn
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/gnosisvpn.config $(1)/etc/config/gnosisvpn
	$(INSTALL_DIR) $(1)/etc/gnosisvpn
	$(INSTALL_CONF) ./files/config.toml $(1)/etc/gnosisvpn/config.toml
endef

# The worker refuses to run as root, and this image has no adduser/useradd, so
# the account is written straight into the user database.
define Package/gnosisvpn/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
# 65533 has to be free: writing a second account with that uid would hand the
# worker someone else's files.
owner=$$(awk -F: '$$3 == 65533 { print $$1; exit }' /etc/passwd)
if [ -n "$$owner" ] && [ "$$owner" != gnosisvpn ]; then
	logger -t gnosisvpn "uid 65533 is already used by $$owner, not creating an account"
	logger -t gnosisvpn "the service will fail until that uid is free"
else
grep -q '^gnosisvpn:' /etc/group || echo 'gnosisvpn:x:65533:' >> /etc/group
# The identity (hopr.id, hopr.pass) is the funded node and is unrecoverable
# if lost, so its home has to be on the overlay: /var is a symlink to /tmp
# on OpenWrt, i.e. RAM, so a home there loses the identity on every reboot.
grep -q '^gnosisvpn:' /etc/passwd || echo 'gnosisvpn:x:65533:65533:gnosisvpn:/etc/gnosisvpn/state:/bin/sh' >> /etc/passwd
grep -q '^gnosisvpn:' /etc/shadow || echo 'gnosisvpn:!:19000:0:99999:7:::' >> /etc/shadow
fi
mkdir -p /etc/gnosisvpn/state /run/gnosisvpn /var/log/gnosisvpn /run/gnosis-ns
chmod 700 /run/gnosis-ns /etc/gnosisvpn/state
chown -R 65533:65533 /etc/gnosisvpn/state /run/gnosisvpn /var/log/gnosisvpn
# Migrate an identity created by a pre-1.2.0-r7 install, where the home lived
# in /var (RAM). Do not clobber a newer identity if both exist.
if [ -d /var/lib/gnosisvpn/.local ] && [ ! -d /etc/gnosisvpn/state/.local ]; then
	cp -a /var/lib/gnosisvpn/.local /etc/gnosisvpn/state/.local
	chown -R 65533:65533 /etc/gnosisvpn/state/.local
	logger -t gnosisvpn "moved the node identity to /etc/gnosisvpn/state"
fi
# Enable once, on first install: an upgrade must not re-enable a service the
# admin turned off on purpose.
if [ ! -f /etc/gnosisvpn/.installed ]; then
	/etc/init.d/gnosisvpn enable
	: > /etc/gnosisvpn/.installed
fi
# Without swap the worker does not survive its own start on a 496 MB router
# (OOM kill at ~190 MB anon RSS). Enable compressed swap when there is none.
if [ ! -s /proc/swaps ] || [ "$$(wc -l < /proc/swaps)" -le 1 ]; then
	if [ "$$(awk '/MemTotal/{print int($$2/1024)}' /proc/meminfo)" -lt 640 ]; then
		/etc/init.d/zram enable >/dev/null 2>&1
		/etc/init.d/zram start >/dev/null 2>&1
		logger -t gnosisvpn "enabled zram swap: the worker needs it on a small board"
	fi
fi
exit 0
endef

define Package/gnosisvpn/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ -x /usr/bin/gnosis-ns.sh ] && /usr/bin/gnosis-ns.sh down >/dev/null 2>&1
/etc/init.d/gnosisvpn stop
/etc/init.d/gnosisvpn disable
exit 0
endef

$(eval $(call BuildPackage,gnosisvpn))