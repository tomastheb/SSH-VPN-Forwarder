FROM python:3.11-bookworm

ARG DEBIAN_FRONTEND=noninteractive
ENV TZ=Europe/Prague
WORKDIR /app

# Fast, non-interactive apt without BuildKit
RUN set -eux; \
    printf 'Acquire::Retries "5";\nAcquire::Languages "none";\n' > /etc/apt/apt.conf.d/99speed; \
    apt-get update; \
    apt-get install -y --no-install-recommends openssl tzdata ca-certificates; \
    ln -sf /usr/share/zoneinfo/$TZ /etc/localtime; \
    echo "$TZ" > /etc/timezone; \
    dpkg-reconfigure -f noninteractive tzdata; \
    rm -rf /var/lib/apt/lists/*

# Python deps
COPY web-gui/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Self-signed certs
RUN mkdir -p /certs && \
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
      -keyout /certs/key.pem -out /certs/cert.pem \
      -subj "/CN=localhost"

# App
COPY web-gui/app /app

# Seed key material (copied into the mounted volume at runtime)
COPY keys/web-gui-key /opt/seed/web-gui-key
COPY keys/web-gui-key.pub /opt/seed/web-gui-key.pub
RUN chmod 600 /opt/seed/web-gui-key && chmod 644 /opt/seed/web-gui-key.pub

# Entrypoint copies key into /home/root/.ssh (named volume) on first run
COPY web-gui/docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

EXPOSE 443
ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["python", "main.py"]
