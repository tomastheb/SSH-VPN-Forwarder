[USER_GUIDE.md](https://github.com/user-attachments/files/25163341/USER_GUIDE.md)[README.md](https://github.com/user-attachments/files/25163336/README.md)
# 🧩 SSH-VPN Gateway with Web GUI, MFA, and ACL Management

## Overview

This project provides a **Docker-based SSH forwarding gateway** with a secure **Web GUI** for user management, MFA login, SSH key-based admin connection, and fine-grained **access control (ACL)** enforcement via **nftables**.

It consists of two containers:
1. **ssh-server** — the actual SSH forwarding server.
2. **web-gui** — an HTTPS Flask application for administration.

>[!WARNING]
>MAKE SURE THAT DIRECTORY "keys" already exist, if not run command bellow:

***mkdir keys && cd keys && ssh-keygen -t rsa -b 3072 -f web-gui-key -N "" && chmod 600 web-gui-key && chmod 644 web-gui-key.pub***

[ADMIN_GUIDE.md](https://github.com/user-attachments/files/25163339/ADMIN_GUIDE.md)

# ADMIN GUIDE – SSH VPN Gateway

## Responsibilities
- Manage SSH users
- Enforce ACL rules
- Maintain security

## Admin Login
Default credentials:
Admin / Admin123

Change password immediately after first login.

## MFA
Enable MFA from dashboard for additional security.

## User Management
- Create users (no 'root' or 'admin' allowed)
- Reset passwords
- Update SSH keys
- Delete users

## ACL Management
Rules format:
<destination> <port or range>

Example:
172.16.10.10 8006

ACLs are enforced via nftables per UID.

## Diagnostics
Check ACLs:
docker exec ssh-server nft list ruleset


[Uploading USER_GUIDE
# USER GUIDE – SSH VPN Gateway

## Connecting
ssh username@server -p 2222

## Restrictions
Your network access is limited by admin-defined ACLs.

## MOTD
On login you will see:
- Connection duration
- Your public IPv4/IPv6
- Gateway notice

## Disconnecting
CTRL+C disconnects you.
Other keys are ignored.

## Troubleshooting
If connection fails, contact administrator.


.md…]()



