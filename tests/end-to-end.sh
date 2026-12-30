#!/bin/bash
# Runs every step on a real Debian, with a simulated home network: a laptop, a stranger and a model server.
# Changes the system and needs the internet. Only for a throwaway machine: sudo THROWAWAY=yes tests/end-to-end.sh
set -uo pipefail
[ "${THROWAWAY:-}" = yes ] && [ "$(id -u)" -eq 0 ] || { sed -n '2,3p' "$0"; exit 1; }
cd "$(dirname "$0")/.." || exit 1

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy # WSL takes them over from Windows
export NO_PROXY=wrong no_proxy=wrong # must not get into the n8n container

failed=0
ok() { # NAME COMMAND...: the command must succeed
	local name="$1"; shift
	if "$@" >/tmp/out 2>&1; then echo "ok    $name"; else echo "FAIL  $name"; tail -5 /tmp/out | sed 's/^/      /'; failed=$((failed + 1)); fi
}
no() { local name="$1"; shift; ok "$name" bash -c '! "$@"' _ "$@"; }
step() { echo "--- step $1"; ./install.sh "$1" >/tmp/step 2>&1 || { tail -15 /tmp/step; echo "Step $1 failed"; exit 1; }; }
get() { curl -sf -o /dev/null -m 20 "$@"; }
code() { curl -s -o /dev/null -m 20 -w '%{http_code}%{http_connect}' "$@"; }
refused() { [[ "$(code "$@")" =~ ^(403000|000403)$ ]]; } # plain HTTP or HTTPS
wait_squid() { for _ in $(seq 60); do (exec 3<>/dev/tcp/192.168.77.1/3128) 2>/dev/null && return; sleep 1; done; }
ntp() { python3 -c 'import socket; s = socket.socket(2, 2); s.settimeout(4); s.sendto(b"\x1b" + bytes(47), ("162.159.200.1", 123)); s.recv(48)'; }
export -f get code refused
in_net() { local ns="$1"; shift; ip netns exec "$ns" bash -c '"$@"' _ "$@"; }

p=http://192.168.77.1:3128
today=$(date +%F)

echo "--- simulated home network"
apt-get update -q >/dev/null && apt-get install -yq curl docker.io docker-compose iproute2 iputils-ping >/dev/null 2>&1 || exit 1
ip link add lan0 type bridge && ip addr add 192.168.77.1/24 dev lan0 && ip link set lan0 up
for pair in laptop=21 stranger=99 model=30; do
	ns=${pair%=*}
	ip netns add "$ns"
	ip link add "v-$ns" type veth peer name eth0 netns "$ns"
	ip link set "v-$ns" master lan0 up
	ip -n "$ns" addr add "192.168.77.${pair#*=}/24" dev eth0
	ip -n "$ns" link set eth0 up
	ip -n "$ns" link set lo up
	ip -n "$ns" route add default via 192.168.77.1
done
cat >/tmp/model.py <<'P'
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        open("/tmp/model-got.json", "wb").write(self.rfile.read(int(self.headers["Content-Length"])))
        body = json.dumps({"message": {"content": "MODEL-TEXT see https://bad.example \x1b[31m"}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
http.server.HTTPServer(("0.0.0.0", 11434), H).serve_forever()
P
ip netns exec model python3 /tmp/model.py >/dev/null 2>&1 &
model=$!
# The router of this network: a DNS server that passes questions on. It runs as the user proxy, the only one the
# lock lets out.
cat >/tmp/dns.py <<'P'
import socket, sys, threading
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("192.168.77.1", 53))
def ask(data, client):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
        up.settimeout(5); up.sendto(data, (sys.argv[1], 53)); s.sendto(up.recv(4096), client)
while True: threading.Thread(target=ask, args=s.recvfrom(4096)).start()
P
upstream=$(cat /run/systemd/resolve/resolv.conf /etc/resolv.conf 2>/dev/null | awk '$1 == "nameserver" && $2 !~ /:/ && $2 !~ /^127/ { print $2; exit }')
setpriv --reuid=proxy --regid=proxy --clear-groups --ambient-caps=+net_bind_service --inh-caps=+net_bind_service \
	python3 /tmp/dns.py "$upstream" >/dev/null 2>&1 &
systemctl disable --now systemd-resolved 2>/dev/null
rm -f /etc/resolv.conf; echo 'nameserver 192.168.77.1' >/etc/resolv.conf
ok "lab: names are resolved by the router" getent hosts example.com

cat >egress-guard.conf <<C
SERVER_IP=192.168.77.1
HOME_NET=192.168.77.0/24
DEVICES="laptop=192.168.77.21"
LOCK_MINUTES=1
OLLAMA_URL=http://192.168.77.30:11434
OLLAMA_MODEL=test
C

step server; wait_squid
ok "server: a known device reaches the internet" in_net laptop get -x $p https://example.com
ok "server: an unknown device is refused" in_net stranger refused -x $p https://example.com
ok "server: no way to other devices at home" in_net laptop refused -x $p http://192.168.77.30/

step blocklist; wait_squid
bad=$(sed -n '1000s/^\.//p' /etc/egress-guard/blocklist.txt)
ok "blocklist: a malicious site is refused" in_net laptop refused -x $p "https://$bad"
ok "blocklist: its subdomains too" in_net laptop refused -x $p "https://made-up.$bad"
ok "blocklist: normal sites still work" in_net laptop get -x $p https://example.com
ok "blocklist: report names device and site" bash -c "egress-guard blocked | grep -E '2 +laptop +$bad'"
ok "blocklist: nightly update works with few rights" systemctl start egress-guard-list.service

echo "--- own rules"
rule() { egress-guard "$@" && sleep 1 && wait_squid; }
ok "rules: block a site" rule block https://example.com/page
ok "rules: it is refused, with subdomains" in_net laptop bash -c "refused -x $p https://example.com && refused -x $p https://www.example.com"
ok "rules: check says why" bash -c "egress-guard check www.example.com | grep 'blocked by you for all'"
ok "rules: unblock it" rule unblock example.com
ok "rules: it works again" in_net laptop get -x $p https://example.com
ok "rules: block it for one device" rule block example.com laptop
ok "rules: that device is refused" in_net laptop refused -x $p https://example.com
ok "rules: the server is not" get -x $p https://example.com
ok "rules: take that back" rule unblock example.com laptop
no "rules: a malicious site needs --sure" egress-guard allow "$bad"
ok "rules: allow it" rule allow "$bad" --sure
no "rules: Squid lets it through" in_net laptop refused -x $p "https://$bad"
ok "rules: end the exception" rule disallow "$bad"
ok "rules: it is refused again" in_net laptop refused -x $p "https://$bad"
no "rules: nonsense is rejected" egress-guard block 'a b;c'

step clients
docker pull -q curlimages/curl >/dev/null
box() { docker run --rm curlimages/curl -sf -o /dev/null -m 15 "$@"; }
ok "before the lock: direct access works" get https://example.com
ok "before the lock: ping works" ping -c1 -W3 1.1.1.1
ok "before the lock: the time port works" ntp
ok "before the lock: containers get out directly" box https://example.com

echo 'nameserver 203.0.113.1' >/etc/resolv.conf
no "lock: refuses to start without a DNS server at home" ./install.sh lock
no "lock: and has locked nothing" nft list table inet egress_guard
echo 'nameserver 192.168.77.1' >/etc/resolv.conf
(exec 3<>/dev/tcp/example.com/80; sleep 25; printf 'GET / HTTP/1.0\r\nHost: example.com\r\n\r\n' >&3; timeout 8 head -1 <&3 >/tmp/old-connection) 2>/dev/null &
old=$!
sleep 2
step lock
no "lock: the server cannot get out directly" get https://example.com
no "lock: containers cannot get out directly" box https://example.com
ok "lock: the server gets out through Squid" get -x $p https://example.com
ok "lock: containers get out through Squid" box -x $p https://example.com
no "lock: no ping to the internet" ping -c1 -W3 1.1.1.1
no "lock: no data out through the time port" ntp
no "lock: no detour through localhost" get -x http://127.0.0.1:3128 https://example.com
ok "lock: apt still works" apt-get -o APT::Update::Error-Mode=any update
ok "lock: a site that was never opened before works, so DNS does" get -x $p https://www.iana.org
wait $old
no "lock: a connection from before the lock is cut" grep HTTP /tmp/old-connection
sleep 62
ok "lock: undone after one minute without lock-keep" get https://example.com

step lock; step lock-keep
sleep 62
no "lock-keep: the lock stays" get https://example.com
ok "lock-keep: and is on after a reboot" systemctl is-enabled egress-guard-lock.service

step n8n # downloads the image through Squid, because the lock is on
docker run --rm curlimages/curl -s -m 15 -x $p "https://$bad" >/dev/null
hook=http://127.0.0.1:5678/webhook/blocked-sites
for _ in $(seq 40); do [ "$(code -X POST $hook)" = 403000 ] && break; sleep 1; done
ok "n8n: refuses a call without token" test "$(code -X POST $hook)" = 403000
no "n8n: not reachable from the home network" in_net laptop get http://192.168.77.1:5678/healthz
ok "n8n: explains the blocked sites" egress-guard explain "$today"
r=/var/lib/egress-guard/reports/$today.txt
ok "n8n: rule marks the container" bash -c "sed -n '/CHECK THE DEVICE/,/^\$/p' $r | grep 'container'"
ok "n8n: laptop needs no action" bash -c "sed -n '/no action needed/,/^\$/p' $r | grep 'laptop'"
ok "n8n: model text is in, without link or control characters" bash -c "grep 'MODEL-TEXT see bad.example' $r && ! grep -P '\x1b|https://' $r"
ok "n8n: the model gets no addresses" bash -c "grep -q laptop /tmp/model-got.json && ! grep -q 192.168 /tmp/model-got.json"
kill $model
ok "n8n: report without the model" bash -c "egress-guard explain $today && grep 'did not answer' $r && grep '$bad' $r"
ok "n8n: daily job works with few rights" systemctl start egress-guard-explain.service

step alerts
topic=$(cat /etc/egress-guard/ntfy-topic)
systemctl stop egress-guard-alert.timer
ok "alerts: job works with few rights" systemctl start egress-guard-alert.service
sleep 2
curl -s -m 20 -x $p "https://ntfy.sh/$topic/json?poll=1" >/tmp/ntfy
ok "alerts: message arrived" grep "dangerous site" /tmp/ntfy
no "alerts: it does not name the site" grep -F "$bad" /tmp/ntfy
systemctl start egress-guard-alert.service; sleep 2
ok "alerts: sent only once" test "$(curl -s -m 20 -x $p "https://ntfy.sh/$topic/json?poll=1" | grep -c 'dangerous site')" = 1

step remove
ok "remove: direct access works again" get https://example.com
no "remove: no settings, timers or rules left" bash -c 'ls -d /etc/egress-guard /etc/systemd/system/egress-guard* /etc/squid/conf.d/*egress* /etc/apt/apt.conf.d/*egress* 2>/dev/null; nft list tables | grep egress'

echo; if [ "$failed" -eq 0 ]; then echo "All tests passed"; else echo "$failed failed"; exit 1; fi
