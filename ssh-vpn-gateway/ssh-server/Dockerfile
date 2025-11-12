# syntax=docker/dockerfile:1.7
FROM ubuntu:22.04

ARG DEBIAN_FRONTEND=noninteractive
ENV TZ=Europe/Prague

RUN --mount=type=cache,target=/var/cache/apt \
    --mount=type=cache,target=/var/lib/apt \
    set -eux; \
    printf 'Acquire::Retries "5";\nAcquire::Languages "none";\n' > /etc/apt/apt.conf.d/99speed; \
    apt-get update -o Acquire::CompressionTypes::Order::=gz; \
    apt-get install -y --no-install-recommends openssh-server sudo tzdata iproute2 passwd ca-certificates openssh-server sudo tzdata iproute2 passwd ca-certificates nftables gawk; \
    ln -fs /usr/share/zoneinfo/$TZ /etc/localtime; \
    echo "$TZ" > /etc/timezone; \
    dpkg-reconfigure -f noninteractive tzdata; \
    mkdir -p /var/run/sshd /root/.ssh; \
    echo 'root:root' | chpasswd; \
    sed -i 's/#Port 22/Port 22/' /etc/ssh/sshd_config; \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config; \
    echo "PubkeyAuthentication yes" >> /etc/ssh/sshd_config; \
    echo "PasswordAuthentication yes" >> /etc/ssh/sshd_config; \
    echo "AllowTcpForwarding yes" >> /etc/ssh/sshd_config; \
    echo "GatewayPorts clientspecified" >> /etc/ssh/sshd_config; \
    echo "%sudo ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers; \
    echo 'You are connected to SSH VPN Gateway' > /etc/motd; \
    sed -i 's|#PrintMotd yes|PrintMotd yes|' /etc/ssh/sshd_config || true; \
    sed -i 's|#PrintLastLog yes|PrintLastLog yes|' /etc/ssh/sshd_config || true

COPY ssh-server/session-info.sh /etc/profile.d/session-info.sh
RUN chmod +x /etc/profile.d/session-info.sh

# Authorize the Web GUI's public key for root
COPY keys/web-gui-key.pub /tmp/web-gui-key.pub
RUN set -eux; \
    install -d -m 700 /root/.ssh; \
    touch /root/.ssh/authorized_keys; \
    chmod 600 /root/.ssh/authorized_keys; \
    cat /tmp/web-gui-key.pub >> /root/.ssh/authorized_keys; \
    rm -f /tmp/web-gui-key.pub

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
