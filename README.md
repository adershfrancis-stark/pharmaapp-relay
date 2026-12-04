# PharmaApp relay server

A small server that passes **encrypted** messages between the PharmaApp shop computer and the linked phones.
It cannot read shop data: every message is encrypted on the device that sends it, and only the receiving
device can open it. Messages are deleted when collected, or after 30 days.

- `relay.py`: the server (Python standard library only)
- `install.sh`: installs or updates it on Ubuntu 24.04

## Install or update (on the server)
```
curl -fsSL https://raw.githubusercontent.com/adershfrancis-stark/pharmaapp-relay/main/install.sh | sudo bash
```
At the end it prints a one-time line to paste into PharmaApp on the shop computer (Admin > Server).
To print a new line later (this disconnects the old shop computer): `sudo pharmaapp-relay-code`

## Security
- HTTPS with a self-signed certificate. The shop computer and phones check the certificate's fingerprint,
  which is part of the connection line, so they only talk to this exact server.
- Each device has its own random token (only a hash is stored). The shop computer can remove a phone at any time.
- Phones can only send to the shop computer. Repeated failed logins from one address are blocked for 10 minutes.
- No secrets are kept in this repository.
