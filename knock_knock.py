#!/usr/bin/env python3
"""
Knock-Knock SPA Daemon — Single Packet Authorization for SSH
Supports actions:
  open      – open a TCP port for a given IP (default, 1 hour lifetime)
  flush_one – immediately remove the rule for a specific IP
  flush_all – remove all rules created by this daemon (any IP)

Hash is always computed as HMAC-SHA512(salt, ip + timestamp + action_suffix).
"""
import socket
import hmac
import hashlib
import time
import subprocess
import threading
import logging
import traceback

# ---------- CONFIGURATION ----------
UDP_PORT = 2222                   # UDP port to listen for SPA packets
SSH_PORT = 22                     # TCP port to open (e.g., SSH)
SALT = b'your-secret-salt-change-me'   # CHANGE THIS – use a long random string
TIMEOUT = 3600                    # rule lifetime (seconds)
ALLOWED_DELTA = 600               # allowed clock skew (seconds)
MAX_IP_LEN = 45
MAX_HASH_LEN = 128                # SHA-512 hex digest length
MAX_T_LEN = 16
# -----------------------------------

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(message)s'
)

def delete_rule(ip: str) -> None:
    """Remove the iptables rule for a given IP after TIMEOUT seconds."""
    time.sleep(TIMEOUT)
    subprocess.run(
        ['iptables', '-D', 'INPUT',
         '-p', 'tcp', '--dport', str(SSH_PORT),
         '-s', ip, '-j', 'ACCEPT',
         '-m', 'comment', '--comment', f'spa_{ip}'],
        stderr=subprocess.DEVNULL,
        check=False
    )
    logging.info(f"Removed access for {ip}")

def flush_one_rule(ip: str) -> None:
    """Immediately remove the rule for a specific IP, if present."""
    subprocess.run(
        ['iptables', '-D', 'INPUT',
         '-p', 'tcp', '--dport', str(SSH_PORT),
         '-s', ip, '-j', 'ACCEPT',
         '-m', 'comment', '--comment', f'spa_{ip}'],
        stderr=subprocess.DEVNULL,
        check=False
    )
    logging.info(f"Flushed rule for {ip}")

def flush_all_spa_rules() -> None:
    """Remove all iptables rules that have a 'spa_' comment (created by this daemon)."""
    cmd = (
        "iptables -L INPUT --line-numbers -n | "
        "grep 'spa_' | awk '{print $1}' | sort -rn | "
        "while read num; do iptables -D INPUT \"$num\"; done"
    )
    subprocess.run(cmd, shell=True, stderr=subprocess.DEVNULL, check=False)
    logging.info("All spa rules flushed")

def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('0.0.0.0', UDP_PORT))
    logging.info(f"Listening on UDP/{UDP_PORT} (HMAC-SHA512)")

    # Clean up any leftover rules from a previous run
    flush_all_spa_rules()

    while True:
        data, addr = sock.recvfrom(1024)
        try:
            params = {}
            for part in data.decode().split('&'):
                if '=' in part:
                    k, v = part.split('=', 1)
                    params[k] = v

            ip = params.get('ip')
            ts = params.get('t')
            h = params.get('hash')
            action = params.get('action', 'open')

            if not (ip and ts and h):
                continue
            if len(ip) > MAX_IP_LEN or len(ts) > MAX_T_LEN or len(h) != MAX_HASH_LEN:
                continue
            if action not in ('open', 'flush_one', 'flush_all'):
                continue

            t = int(ts)
            if abs(time.time() - t) > ALLOWED_DELTA:
                continue

            # HMAC-SHA512(salt, ip + timestamp + action)
            msg = f"{ip}{ts}{action}".encode()
            correct = hmac.new(SALT, msg, hashlib.sha512).hexdigest()
            if not hmac.compare_digest(h, correct):
                continue

            # Execute the requested action
            if action == 'flush_all':
                logging.info(f"Flush all requested from {addr[0]}")
                flush_all_spa_rules()
            elif action == 'flush_one':
                logging.info(f"Flush {ip} requested from {addr[0]}")
                flush_one_rule(ip)
            else:   # open
                logging.info(f"Valid SPA for {ip}")
                # Remove existing rule for this IP (if any)
                subprocess.run(
                    ['iptables', '-D', 'INPUT',
                     '-p', 'tcp', '--dport', str(SSH_PORT),
                     '-s', ip, '-j', 'ACCEPT',
                     '-m', 'comment', '--comment', f'spa_{ip}'],
                    stderr=subprocess.DEVNULL,
                    check=False
                )
                # Insert new rule at the top of INPUT chain
                subprocess.run(
                    ['iptables', '-I', 'INPUT',
                     '-p', 'tcp', '--dport', str(SSH_PORT),
                     '-s', ip, '-j', 'ACCEPT',
                     '-m', 'comment', '--comment', f'spa_{ip}'],
                    check=True
                )
                # Schedule automatic removal
                threading.Thread(target=delete_rule, args=(ip,), daemon=True).start()

        except Exception:
            logging.error(f"Unhandled exception:\n{traceback.format_exc()}")

if __name__ == '__main__':
    main()