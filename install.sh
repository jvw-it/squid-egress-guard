#!/bin/bash
# Lets a Debian server and its containers reach the internet only through Squid, and refuses known malicious sites.
# Usage: sudo ./install.sh <step> [--dry-run]     Settings: egress-guard.conf next to this script
#   server      install Squid, log which site each device contacts, decrypt nothing
#   clients     send apt and Docker downloads through Squid (restarts Docker)
#   blocklist   refuse sites on the HaGeZi threat list, update it every night
#   alerts      push message when a device asks for a site on the list
#   n8n         start n8n with the workflow that explains blocked sites, once a day
#   lock        block direct internet access; undone after some minutes without lock-keep
#   lock-keep   make the lock permanent
#   lock-off    allow direct internet access again
#   remove      undo all steps; Squid, the logs and the n8n data stay
set -euo pipefail

step="${1:-}"
dry=0
[ "${2:-}" = "--dry-run" ] && dry=1
here="$(cd "$(dirname "$0")" && pwd)"

fail() { echo "$*" >&2; exit 1; }
usage() { sed -n '2,12p' "$0"; exit 1; }
run() { echo "+ $*"; [ "$dry" -eq 1 ] || "$@"; }
# write PATH MODE: stdin becomes the file
write() {
	echo "+ write $1 (mode $2)"
	if [ "$dry" -eq 1 ]; then cat >/dev/null; else install -D -m "$2" /dev/stdin "$1"; fi
}

[ -n "$step" ] || usage
[ "$dry" -eq 1 ] || [ "$(id -u)" -eq 0 ] || fail "Run with sudo."
[ -e "$here/egress-guard.conf" ] || fail "Copy egress-guard.conf.example to egress-guard.conf and fill it in first."
# shellcheck source=egress-guard.conf.example
. "$here/egress-guard.conf"

containers=172.16.0.0/12 # Docker's default networks
logdir=/var/log/egress-guard
squidconf=/etc/squid/conf.d/20-egress-guard.conf
listconf=/etc/squid/conf.d/10-egress-guard-blocklist.conf # read first, so a refusal wins
lockconf=/etc/egress-guard/lock.nft
proxy="http://$SERVER_IP:3128"

# Checks the settings and writes them for the Python program
settings() {
	python3 - "$SERVER_IP" "$HOME_NET" "$DEVICES" "$LOCK_MINUTES" <<-'EOF' | write /etc/egress-guard/settings.json 644
		import ipaddress, json, sys
		server, net, devices = ipaddress.ip_address(sys.argv[1]), ipaddress.ip_network(sys.argv[2]), {}
		if server not in net:
		    sys.exit(f"SERVER_IP {server} is not in HOME_NET {net}")
		if net.overlaps(ipaddress.ip_network("172.16.0.0/12")):
		    sys.exit("HOME_NET overlaps with Docker's networks (172.16.0.0/12). This setup cannot tell them apart.")
		if int(sys.argv[4]) < 1:
		    sys.exit("LOCK_MINUTES must be 1 or more")
		for entry in sys.argv[3].split():
		    name, _, ip = entry.partition("=")
		    if not name or ipaddress.ip_address(ip) not in net:
		        sys.exit(f"DEVICES: {entry} is not NAME=ADDRESS inside HOME_NET")
		    devices[ip] = name
		print(json.dumps({"server": str(server), "devices": {str(server): "server", **devices}}, indent=2))
	EOF
}

server_on() {
	run apt-get update
	run apt-get install -y squid python3 nftables
	run install -m 755 "$here/egress-guard" /usr/local/sbin/egress-guard

	run install -d -m 750 -o proxy -g proxy "$logdir"
	# Debian 13 ships this profile switched off. The rule is for those who use it.
	if [ -e /etc/apparmor.d/usr.sbin.squid ]; then
		write /etc/apparmor.d/local/usr.sbin.squid 644 <<-EOF
			$logdir/ r,
			$logdir/* rw,
			/etc/egress-guard/*.txt r,
		EOF
		[ ! -d /sys/kernel/security/apparmor ] || run apparmor_parser -r /etc/apparmor.d/usr.sbin.squid
	fi

	addresses="$SERVER_IP"
	for device in $DEVICES; do addresses+=" ${device#*=}"; done

	# Debian's squid.conf stays untouched: it includes this file, then refuses everyone else
	write "$squidconf" 644 <<-EOF
		# Installed by egress-guard
		acl guard_devices src $addresses
		acl guard_containers src $containers
		acl guard_private dst 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10

		# No way around to the router, a NAS or other devices at home
		http_access deny guard_private
		http_access allow guard_devices
		http_access allow guard_containers

		cache deny all
		forwarded_for delete
		shutdown_lifetime 5 seconds

		# One device cannot use up all connections
		client_ip_max_connections 200
		max_filedescriptors 16384

		# Time, device, result, bytes, method, site. No paths, no content.
		logformat guard %{%F %T}tl %>a %Ss/%03>Hs %<st %rm %>rd:%>rP
		access_log daemon:$logdir/access.log guard
	EOF
	run squid -k parse
	run systemctl enable squid
	run systemctl restart squid

	write /etc/logrotate.d/egress-guard 644 <<-EOF
		$logdir/access.log {
			daily
			rotate 30
			maxage 30
			compress
			delaycompress
			missingok
			nocreate
			postrotate
				test ! -e /run/squid.pid || /usr/sbin/squid -k rotate
			endscript
		}
	EOF

	if command -v ufw >/dev/null; then
		for address in $addresses $containers; do
			run ufw allow proto tcp from "$address" to "$SERVER_IP" port 3128 comment egress-guard
		done
	fi
}

docker_proxy() { # on|off
	command -v docker >/dev/null || return 0
	echo "+ set proxies in /etc/docker/daemon.json: $1"
	[ "$dry" -eq 1 ] || python3 - "$1" "$proxy" <<-'EOF'
		import json, os, sys
		path = "/etc/docker/daemon.json"
		conf = json.load(open(path)) if os.path.exists(path) else {}
		conf.pop("proxies", None)
		if sys.argv[1] == "on":
		    conf["proxies"] = {"http-proxy": sys.argv[2], "https-proxy": sys.argv[2], "no-proxy": "localhost,127.0.0.0/8"}
		os.makedirs("/etc/docker", exist_ok=True)
		with open(path, "w") as f:
		    json.dump(conf, f, indent=2)
	EOF
	run systemctl restart docker
}

clients_on() {
	write /etc/apt/apt.conf.d/80egress-guard 644 <<-EOF
		Acquire::http::Proxy "$proxy";
		Acquire::https::Proxy "$proxy";
	EOF
	docker_proxy on
}

# timer NAME DESCRIPTION WHEN COMMAND WRITABLE-PATHS: runs egress-guard COMMAND with few rights
timer() {
	write "/etc/systemd/system/$1.service" 644 <<-EOF
		[Unit]
		Description=$2
		After=network-online.target squid.service
		Wants=network-online.target

		[Service]
		Type=oneshot
		ExecStart=/usr/local/sbin/egress-guard $4
		TimeoutStartSec=15min
		MemoryMax=600M
		UMask=0077
		StateDirectory=egress-guard
		NoNewPrivileges=yes
		ProtectSystem=strict
		ProtectHome=yes
		PrivateTmp=yes
		ReadWritePaths=$5
	EOF
	write "/etc/systemd/system/$1.timer" 644 <<-EOF
		[Unit]
		Description=$2

		[Timer]
		OnCalendar=$3
		Persistent=true

		[Install]
		WantedBy=timers.target
	EOF
	run systemctl daemon-reload
	run systemctl enable --now "$1.timer"
}

blocklist_on() {
	# Never refused, even if the list names them by mistake. Kept when the step runs again.
	[ -e /etc/egress-guard/exceptions.txt ] || write /etc/egress-guard/exceptions.txt 644 <<-EOF
		.debian.org
		.docker.com
		.docker.io
		.githubusercontent.com
		.ntfy.sh
	EOF
	run /usr/local/sbin/egress-guard update-list --no-reload
	write "$listconf" 644 <<-EOF
		# Installed by egress-guard
		acl guard_blocklist dstdomain "/etc/egress-guard/blocklist.txt"
		acl guard_exceptions dstdomain -n "/etc/egress-guard/exceptions.txt"
		http_access deny guard_blocklist !guard_exceptions
	EOF
	run squid -k parse || { rm -f "$listconf"; fail "Squid rejects the blocklist, nothing activated."; }
	run systemctl reload squid
	timer egress-guard-list "Update the list of malicious sites" "*-*-* 04:15" update-list /etc/egress-guard
}

need_list() { [ "$dry" -eq 1 ] || [ -e "$listconf" ] || fail "Run the step blocklist first."; }

alerts_on() {
	need_list
	# Whoever knows the channel name can read the messages: long, random, readable by root only
	[ -e /etc/egress-guard/ntfy-topic ] || od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | write /etc/egress-guard/ntfy-topic 600
	timer egress-guard-alert "Report requests to malicious sites" "*:0/5" alert /var/lib/egress-guard
	[ "$dry" -eq 1 ] || echo "Subscribe to this channel in the ntfy app: $(cat /etc/egress-guard/ntfy-topic)"
}

n8n_on() {
	need_list
	[ "$dry" -eq 1 ] || docker compose version >/dev/null 2>&1 || fail "Install Docker first: apt-get install docker.io docker-compose"
	[ -e /etc/egress-guard/n8n-token ] || od -An -N32 -tx1 /dev/urandom | tr -d ' \n' | write /etc/egress-guard/n8n-token 600

	write /etc/egress-guard/n8n/compose.yaml 644 <"$here/n8n/compose.yaml"
	ollama_host="${OLLAMA_URL#*://}"
	# Own names: variables such as NO_PROXY in the shell would win over this file
	write /etc/egress-guard/n8n/.env 600 <<-EOF
		GUARD_PROXY=$proxy
		GUARD_NO_PROXY=localhost,127.0.0.1,::1,${ollama_host%%[:/]*}
		GUARD_TZ=$(cat /etc/timezone 2>/dev/null || echo UTC)
	EOF
	compose=(docker compose -f /etc/egress-guard/n8n/compose.yaml)
	run "${compose[@]}" up -d --wait
	if [ "$dry" -eq 0 ]; then
		echo "+ import the workflow and its token into n8n"
		# Through stdin, so the token is in no command line
		python3 - "$here/n8n/explain-blocked-sites.json" "$OLLAMA_URL" "$OLLAMA_MODEL" <<-'EOF' | "${compose[@]}" exec -T n8n sh -c 'umask 077; cat >/tmp/w.json; n8n import:workflow --input=/tmp/w.json; r=$?; rm -f /tmp/w.json; exit $r'
			import json, sys
			text = open(sys.argv[1], encoding="utf-8").read()
			print(text.replace("__OLLAMA_URL__", json.dumps(sys.argv[2])[1:-1]).replace("__OLLAMA_MODEL__", json.dumps(sys.argv[3])[1:-1]))
		EOF
		python3 - <<-'EOF' | "${compose[@]}" exec -T n8n sh -c 'umask 077; cat >/tmp/c.json; n8n import:credentials --input=/tmp/c.json; r=$?; rm -f /tmp/c.json; exit $r'
			import json
			token = open("/etc/egress-guard/n8n-token").read().strip()
			print(json.dumps([{"id": "egressGuardToken", "name": "Egress guard token", "type": "httpHeaderAuth",
			                   "data": {"name": "X-Guard-Token", "value": token}}]))
		EOF
		"${compose[@]}" exec -T n8n n8n publish:workflow --id=explainBlocked01 </dev/null
		run "${compose[@]}" restart
	fi
	timer egress-guard-explain "Explain the blocked sites of yesterday" "*-*-* 07:00" explain /var/lib/egress-guard
}

# The lock only lets DNS through to the home network. With no DNS server there, every name would fail.
check_dns() {
	python3 - "$HOME_NET" <<-'EOF'
		import ipaddress, os, re, sys
		def servers(path):
		    text = open(path).read() if os.path.exists(path) else ""
		    return [ipaddress.ip_address(a) for a in re.findall(r"^nameserver\s+([0-9a-fA-F.:]+)", text, re.M)]
		found = servers("/etc/resolv.conf")
		if any(str(a) in ("127.0.0.53", "127.0.0.54") for a in found):  # systemd-resolved asks these
		    found = servers("/run/systemd/resolve/resolv.conf")
		local = [ipaddress.ip_network(n) for n in (sys.argv[1], "127.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]
		if not any(a in n for a in found for n in local):
		    sys.exit(f"No DNS server in {sys.argv[1]}, found: {', '.join(map(str, found)) or 'none'}. "
		             "Set your router as DNS server first. Nothing was locked.")
	EOF
}

lock_on() {
	# Without these, the lock would cut off apt and Docker
	[ "$dry" -eq 1 ] || [ -e /etc/apt/apt.conf.d/80egress-guard ] || fail "Run the step clients first."
	[ "$dry" -eq 1 ] || check_dns

	# Time sync, but only for the program that sets the clock: any other could use port 123 to send data out
	local timesync="" user
	for user in systemd-timesync _chrony ntpsec; do
		! id "$user" >/dev/null 2>&1 || timesync+="meta skuid \"$user\" udp dport 123 accept; "
	done

	# Own table next to ufw and Docker, so it can be removed without touching their rules
	write "$lockconf" 644 <<-EOF
		table inet egress_guard
		delete table inet egress_guard
		table inet egress_guard {
			chain local_targets {
				# Answers to connections from outside, such as SSH. Not "established": that would keep
				# direct connections alive that were opened before the lock.
				ct state established ct direction reply accept
				ip daddr { $HOME_NET, $containers, 224.0.0.0/4, 255.255.255.255 } accept
				ip6 daddr { fe80::/10, fc00::/7, ff00::/8 } accept
			}
			chain refuse {
				limit rate 10/minute log prefix "direct-blocked: "
				reject with icmpx type admin-prohibited
			}
			chain output {
				type filter hook output priority 10; policy accept;
				# Debian's Squid rules trust localhost, so nobody may come in that way
				ip saddr 127.0.0.0/8 tcp dport 3128 reject with tcp reset
				ip6 saddr ::1 tcp dport 3128 reject with tcp reset
				oifname "lo" accept
				meta skuid "proxy" accept
				jump local_targets
				$timesync
				icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
				jump refuse
			}
			chain forward {
				type filter hook forward priority 10; policy accept;
				# Some Docker versions let other devices reach ports that are published on 127.0.0.1 only
				ip daddr $containers ct state new iifname != "br-*" iifname != "docker0" jump refuse
				jump local_targets
				jump refuse
			}
		}
	EOF
	run nft -c -f "$lockconf"
	write /etc/systemd/system/egress-guard-lock.service 644 <<-EOF
		[Unit]
		Description=Block direct internet access, only Squid may go out
		After=ufw.service
		Before=docker.service

		[Service]
		Type=oneshot
		RemainAfterExit=yes
		ExecStart=/usr/sbin/nft -f $lockconf
		ExecStop=/usr/sbin/nft delete table inet egress_guard

		[Install]
		WantedBy=multi-user.target
	EOF
	run systemctl daemon-reload
	# The way back first, then the lock. A reboot before lock-keep also removes it.
	run systemctl stop egress-guard-rollback.timer 2>/dev/null || true
	run systemd-run --unit=egress-guard-rollback --on-active="${LOCK_MINUTES}min" --timer-property=AccuracySec=1s \
		systemctl stop egress-guard-lock.service
	run systemctl restart egress-guard-lock.service
	[ "$dry" -eq 1 ] || echo "Locked. Test a new login now, then run lock-keep. Without it, this is undone in $LOCK_MINUTES minutes."
}

lock_keep() {
	run systemctl is-active egress-guard-lock.service
	run systemctl enable egress-guard-lock.service
	run systemctl stop egress-guard-rollback.timer
}

lock_off() {
	run systemctl stop egress-guard-rollback.timer 2>/dev/null || true
	[ ! -e /etc/systemd/system/egress-guard-lock.service ] || run systemctl disable --now egress-guard-lock.service
}

remove() {
	lock_off # first, otherwise nothing could reach the internet
	run rm -f /etc/apt/apt.conf.d/80egress-guard
	docker_proxy off
	[ ! -e /etc/egress-guard/n8n/compose.yaml ] || run docker compose -f /etc/egress-guard/n8n/compose.yaml down
	for name in list alert explain; do
		[ ! -e "/etc/systemd/system/egress-guard-$name.timer" ] || run systemctl disable --now "egress-guard-$name.timer"
		run rm -f "/etc/systemd/system/egress-guard-$name.timer" "/etc/systemd/system/egress-guard-$name.service"
	done
	run rm -f /etc/systemd/system/egress-guard-lock.service "$squidconf" "$listconf" /etc/squid/conf.d/05-egress-guard-own.conf /etc/logrotate.d/egress-guard \
		/usr/local/sbin/egress-guard
	run rm -rf /etc/egress-guard
	run systemctl daemon-reload
	run systemctl restart squid
	if command -v ufw >/dev/null; then echo "Delete the ufw rules with the comment egress-guard by hand: ufw status numbered"; fi
}

case "$step" in
	server | clients | blocklist | alerts | n8n | lock) settings ;;&
	server) server_on ;;
	clients) clients_on ;;
	blocklist) blocklist_on ;;
	alerts) alerts_on ;;
	n8n) n8n_on ;;
	lock) lock_on ;;
	lock-keep) lock_keep ;;
	lock-off) lock_off ;;
	remove) remove ;;
	*) usage ;;
esac
