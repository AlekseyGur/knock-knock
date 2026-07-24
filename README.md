# Knock-Knock SPA Daemon

A lightweight **Single Packet Authorization** (SPA) daemon that hides your SSH port until you send a single, cryptographically signed UDP packet.  
Perfect for hardening a publicly reachable server while keeping SSH accessible only when you need it.

## Why?

- SSH is constantly scanned by bots. Even on non‑standard ports, brute‑force attempts are relentless.
- **SPA makes the TCP port invisible** – without a valid knock, the port appears closed.
- Unlike traditional port knocking, **a single UDP packet** carries the required authorization, so there’s no sequence to guess and no delay.
- The whole daemon is a **small, readable Python script** – easy to audit, understand, and modify.

## Disclaimer

**This project is a proof‑of‑concept intended for demonstration purposes.**  
It is not production‑ready without additional hardening. Please review the “Possible improvements” section below.

## How it works

1. The server runs `knock_knock.py`, listening on a UDP port (default `2222`).
2. The client sends a UDP packet containing three parameters:
   - `ip` – the IP address that should be allowed to connect,
   - `t` – a Unix timestamp (to prevent replay attacks),
   - `hash` – `HMAC-SHA512(shared_salt, ip + t + action)`.
3. If the hash is valid and the timestamp is within the allowed window, the daemon:
   - `action=open` – inserts an `iptables` rule granting temporary TCP access (default lifetime 1 hour),
   - `action=flush_one` – removes the rule for a specific IP,
   - `action=flush_all` – removes **all** rules created by the daemon.
4. When the rule expires (or on manual flush), the port is closed again.

The shared salt is known only to you. Without it, an attacker cannot forge a valid packet, and because the port stays closed otherwise, scanners see nothing.

### How the daemon interacts with UFW

The daemon inserts its temporary `iptables` rule **at the very top** of the INPUT chain (`-I INPUT`). Since `iptables` processes rules in order, this temporary ACCEPT rule is evaluated **before** any UFW rules, including the default deny policy. UFW never modifies or overwrites rules it didn't create itself, so the global deny for the TCP port remains in place – but it is simply bypassed while the temporary rule exists. Once the daemon removes the rule, UFW's restrictions take full effect again automatically.

## Features

- **Single Packet Authorization** – one packet, no multi‑step sequences.
- **HMAC-SHA512** with time‑limited replay protection.
- **Three management actions**: open, flush one IP, flush all.
- **Automatic cleanup** – rules are removed after a configurable timeout.
- **Startup resilience** – leftover rules from a previous run are purged on launch.
- **Compact, auditable code** – under 150 lines of straightforward Python.

## Requirements

- Python 3 (tested with 3.8+)
- `iptables` (the daemon must run as root)
- A Unix‑like system with systemd (the provided unit file is optional)
- `ufw` or any firewall that respects the INPUT chain (used in examples)

## Installation

### 1. Deploy the daemon

Copy `knock_knock.py` to `/opt/knock_knock.py`:

```bash
sudo cp knock_knock.py /opt/knock_knock.py
sudo chmod +x /opt/knock_knock.py
```

Edit the script and set your **salt** and desired **ports**:

```python
SALT = b'your-very-long-secret-salt-please-change'
UDP_PORT = 2222        # port for SPA packets
SSH_PORT = 22          # the TCP port to open (e.g., SSH)
```

### 2. Create the systemd unit

```bash
sudo tee /etc/systemd/system/knock-knock.service > /dev/null <<EOF
[Unit]
Description=Knock-Knock SPA Daemon
After=network.target

[Service]
Type=simple
ExecStart=/opt/knock_knock.py
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
EOF
```

### 3. Start the service

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now knock-knock.service
```

### 4. Configure your firewall (UFW example)

Allow the UDP knock port and keep the TCP port closed by default:

```bash
sudo ufw allow 2222/udp
sudo ufw deny 22/tcp            # or whatever SSH port you protect
```

*(The daemon inserts temporary `iptables` rules that bypass UFW, as explained above – so the global deny remains safe.)*

## Client usage

An interactive bash client that helps you choose an action, builds the signed request, prints the command for copying, and optionally sends it immediately.

Replace the placeholder values at the top of the script with your server’s address, port, and the secret salt (must match the server).

```bash
#!/bin/bash
# ========== CONFIGURE THESE ==========
SERVER_IP="YOUR_SERVER_IP"           # IP or hostname where knock_knock.py is running
SPA_PORT="2222"                      # UDP port used for SPA packets
SALT="your-secret-salt-same-as-on-server"
# =====================================

echo "Knock-Knock SPA client"
echo "Target: ${SERVER_IP}:${SPA_PORT}"
echo ""

TS=$(date +%s)

echo "What would you like to do with ${SERVER_IP}:${SPA_PORT}?"
echo "  1) Open port for an IP (add temporary access)"
echo "  2) Close port for a single IP (flush_one)"
echo "  3) Close port for ALL IPs (flush_all)"
read -p "Enter choice [1-3]: " choice

case $choice in
    1)
        read -p "Enter IP to allow (leave blank to auto‑detect your public IP): " IP_TO_ALLOW
        if [ -z "$IP_TO_ALLOW" ]; then
            IP_TO_ALLOW=$(curl -s ifconfig.me)
            echo "Detected public IP: $IP_TO_ALLOW"
        fi
        ACTION="open"
        ;;
    2)
        read -p "Enter IP to flush: " IP_TO_ALLOW
        ACTION="flush_one"
        ;;
    3)
        IP_TO_ALLOW="0.0.0.0"
        ACTION="flush_all"
        ;;
    *)
        echo "Invalid choice"; exit 1
        ;;
esac

echo ""
echo ">>> Preparing request: ${ACTION} for ${IP_TO_ALLOW} <<<"
MSG="${IP_TO_ALLOW}${TS}${ACTION}"
HASH=$(echo -n "$MSG" | openssl dgst -sha512 -hmac "$SALT" | awk '{print $2}')
REQUEST="hash=$HASH&ip=$IP_TO_ALLOW&t=$TS&action=$ACTION"

echo ""
echo "Copy and run this command in any terminal with netcat:"
echo "echo -n \"$REQUEST\" | nc -u -w1 $SERVER_IP $SPA_PORT"
echo ""

read -p "Do you want to execute it now? (y/n): " yn
if [[ "$yn" =~ ^[Yy]$ ]]; then
    echo -n "$REQUEST" | nc -u -w1 "$SERVER_IP" "$SPA_PORT"
    echo "Request sent."
else
    echo "Command not executed. You can copy the line above and run it manually."
fi
```

After sending the `open` packet, connect to your server within the configured time window:

```bash
ssh -p 22 user@YOUR_SERVER_IP
```

## Monitoring & debugging

- View real‑time logs:  
  `journalctl -u knock-knock.service -f`
- List successful knocks:  
  `journalctl -u knock-knock.service | grep "Valid SPA"`
- See currently active rules:  
  `sudo iptables -L INPUT -n -v | grep "spa_"`
- Manually delete all spa rules:  
  `sudo iptables -L INPUT --line-numbers -n | grep 'spa_' | awk '{print $1}' | sort -rn | while read num; do sudo iptables -D INPUT "$num"; done`

## Security considerations & possible improvements

- **Salt secrecy**: if the salt leaks, the whole scheme collapses. Store it with tight permissions and consider using a separate, restricted config file.
- **Replay window**: the default ±10 minutes could be narrowed (e.g., ±60 s) if NTP is configured on both ends.
- **Rate limiting**: add an `iptables` rule to cap UDP packets on the knock port, mitigating DoS attempts.
- **Logging**: invalid attempts are silently dropped; optionally log them for intrusion detection.
- **IPv6 support**: the daemon listens on IPv4 only; extend to dual‑stack if needed.
- **Multiple services**: the code is tied to a single TCP port; it could be extended to open different ports based on the request.
- **Persistence**: rules are in‑memory only – after a reboot, the daemon starts clean. That’s a design choice; if you need persistence, adapt the logic.

## License

This project is provided as open‑source under the [MIT License](LICENSE). Feel free to use, modify, and share.