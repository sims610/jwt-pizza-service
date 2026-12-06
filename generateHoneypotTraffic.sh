#!/bin/bash

# Simulates attackers hitting the honeypot, at escalating stages:
#   scanner        probes trap paths              -> kind="scan"     (warn)
#   bait grabber   downloads the fake .env        -> kind="bait"     (warn)
#   credential     logs in with the canary values -> kind="tripwire" (error)
#   token forger   signs an admin JWT with the canary secret -> kind="tripwire" (error)
#
# WARNING: run against production and every tripwire fires your real alert.

if [ -z "$1" ]; then
  echo "Usage: $0 <host>"
  echo "Example: $0 http://localhost:3000"
  exit 1
fi
host=$1

cleanup() {
  echo "Terminating background processes..."
  kill $pid1 $pid2 $pid3 $pid4
  exit 0
}
trap cleanup SIGINT

# Paths from TRAP_PATHS in src/honeypot.js.
trap_paths=(/.env /.git/config /wp-login.php /wp-admin /phpmyadmin /admin /api/admin /server-status /config.json /backup.sql)
user_agents=("Mozilla/5.0 zgrab/0.x" "sqlmap/1.8" "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)" "python-requests/2.32" "curl/8.9")

# A fake client address from the reserved documentation ranges. Locally there is
# no load balancer, so the service logs this as the IP, which fills in the
# "Top honeypot IPs" panel. In production the load balancer appends the real
# address and this is ignored (see 'trust proxy' in src/service.js).
fake_ip() {
  echo "203.0.113.$((RANDOM % 8 + 1))"
}

random_item() {
  local items=("$@")
  echo "${items[$((RANDOM % ${#items[@]}))]}"
}

# Prints just the HTTP status code.
status() {
  curl -s -o /dev/null -w "%{http_code}" "$@"
}

# Downloads the bait and reads one value out of it, the way an attacker would.
# Reading it each time means it still works after you set your own canaries.
bait_value() {
  curl -s "$host/.env" -H "X-Forwarded-For: $(fake_ip)" | grep "^$1=" | cut -d= -f2 | tr -d '\r'
}

base64url() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

# Builds an HS256 JWT by hand: base64url(header).base64url(payload).signature
forge_jwt() {
  local secret=$1 email=$2
  local header payload signature
  header=$(printf '{"alg":"HS256","typ":"JWT"}' | base64url)
  payload=$(printf '{"id":1,"name":"admin","email":"%s","roles":[{"role":"admin"}]}' "$email" | base64url)
  signature=$(printf '%s.%s' "$header" "$payload" | openssl dgst -sha256 -hmac "$secret" -binary | base64url)
  echo "$header.$payload.$signature"
}

# Scanner: probes a random trap path every 5 seconds, sometimes with POST.
while true; do
  path=$(random_item "${trap_paths[@]}")
  method=$(random_item GET GET GET POST)
  # GET /.env is bait, not a scan; the bait grabber below covers it.
  [ "$path" = "/.env" ] && method=POST
  result=$(status -X "$method" "$host$path" -A "$(random_item "${user_agents[@]}")" -H "X-Forwarded-For: $(fake_ip)")
  echo "Scanning $method $path..." $result
  sleep 5
done &
pid1=$!

# Bait grabber: downloads the fake .env every 30 seconds.
while true; do
  result=$(status "$host/.env" -A "python-requests/2.32" -H "X-Forwarded-For: $(fake_ip)")
  echo "Grabbing .env bait..." $result
  sleep 30
done &
pid2=$!

# Credential stuffer: tries the stolen admin login every 2 minutes. Counts as
# bait too, since it downloads the .env first.
while true; do
  email=$(bait_value ADMIN_EMAIL)
  password=$(bait_value ADMIN_PASSWORD)
  result=$(status -X PUT "$host/api/auth" -H 'Content-Type: application/json' -H "X-Forwarded-For: $(fake_ip)" \
    -d "{\"email\":\"$email\", \"password\":\"$password\"}")
  echo "Trying canary login $email... (tripwire)" $result
  sleep 120
done &
pid3=$!

# Token forger: signs an admin token with the stolen JWT_SECRET every 3 minutes.
while true; do
  token=$(forge_jwt "$(bait_value JWT_SECRET)" "$(bait_value ADMIN_EMAIL)")
  result=$(status "$host/api/user/me" -H "Authorization: Bearer $token" -H "X-Forwarded-For: $(fake_ip)")
  echo "Using forged admin token... (tripwire)" $result
  sleep 180
done &
pid4=$!

wait $pid1 $pid2 $pid3 $pid4
