#!/bin/bash
# Installs (or updates) the PharmaApp relay server on Ubuntu.
# Run as:  curl -fsSL https://raw.githubusercontent.com/adershfrancis-stark/pharmaapp-relay/main/install.sh | sudo bash
# Running it again updates the program and keeps the certificate, the linked devices and the messages.
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/adershfrancis-stark/pharmaapp-relay/main"
APP=/opt/pharmaapp-relay
ETC=/etc/pharmaapp-relay
DATA=/var/lib/pharmaapp-relay
USER_NAME=pharmarelay

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo."
    exit 1
fi

echo "== Installing what the server needs"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 openssl curl unattended-upgrades >/dev/null

echo "== Applying the latest Ubuntu security updates (this can take a few minutes)"
apt-get -y -qq -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade >/dev/null
# Keep installing security updates automatically from now on
echo 'APT::Periodic::Update-Package-Lists "1";' > /etc/apt/apt.conf.d/20auto-upgrades
echo 'APT::Periodic::Unattended-Upgrade "1";' >> /etc/apt/apt.conf.d/20auto-upgrades

echo "== Creating the service account and folders"
id -u "$USER_NAME" >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin "$USER_NAME"
mkdir -p "$APP" "$ETC" "$DATA"

echo "== Downloading the relay program"
curl -fsSL "$REPO_RAW/relay.py" -o "$APP/relay.py.new"
python3 -m py_compile "$APP/relay.py.new"
mv "$APP/relay.py.new" "$APP/relay.py"
chmod 755 "$APP/relay.py"

PUBLIC_IP=$(curl -4 -fsS https://checkip.amazonaws.com | tr -d '[:space:]')
echo "== This server's public address: $PUBLIC_IP"

if [ ! -f "$ETC/cert.pem" ]; then
    echo "== Creating the server's security certificate"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=pharmaapp-relay" -addext "subjectAltName=IP:$PUBLIC_IP" \
        -keyout "$ETC/key.pem" -out "$ETC/cert.pem" 2>/dev/null
fi
chown root:"$USER_NAME" "$ETC/key.pem" "$ETC/cert.pem"
chmod 640 "$ETC/key.pem"
chmod 644 "$ETC/cert.pem"

cat > "$ETC/config.json" <<EOF
{
  "data": "$DATA",
  "cert": "$ETC/cert.pem",
  "key": "$ETC/key.pem",
  "port": 443,
  "listen": "0.0.0.0",
  "publicAddress": "$PUBLIC_IP"
}
EOF
chown -R "$USER_NAME":"$USER_NAME" "$DATA"
chmod 700 "$DATA"

echo "== Setting it up to start automatically"
cat > /etc/systemd/system/pharmaapp-relay.service <<EOF
[Unit]
Description=PharmaApp relay server
After=network-online.target
Wants=network-online.target

[Service]
User=$USER_NAME
Group=$USER_NAME
ExecStart=/usr/bin/python3 $APP/relay.py serve --config $ETC/config.json
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA

[Install]
WantedBy=multi-user.target
EOF

# Helper command: prints a new one-time line for connecting the shop computer
cat > /usr/local/bin/pharmaapp-relay-code <<EOF
#!/bin/bash
sudo -u $USER_NAME /usr/bin/python3 $APP/relay.py connection-line --config $ETC/config.json
EOF
chmod 755 /usr/local/bin/pharmaapp-relay-code

systemctl daemon-reload
systemctl enable pharmaapp-relay >/dev/null 2>&1
systemctl restart pharmaapp-relay
sleep 2

if systemctl is-active --quiet pharmaapp-relay && curl -fsSk https://127.0.0.1/v1/health >/dev/null; then
    echo "== The relay server is running."
else
    echo "!! The relay server did not start. Send a screenshot of the next lines:"
    journalctl -u pharmaapp-relay -n 20 --no-pager
    exit 1
fi

# Only make a new setup code if the shop computer is not connected yet
if ! grep -q '"hubId": "' "$DATA/state.json" 2>/dev/null; then
    /usr/local/bin/pharmaapp-relay-code
else
    echo
    echo "The shop computer is already connected. To connect it again (for example after"
    echo "reinstalling Windows), run:   sudo pharmaapp-relay-code"
fi
