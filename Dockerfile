# INTENTIONALLY VULNERABLE CTF target. Build and run only on an isolated
# network you control. Do not expose to the internet.
FROM python:3.11-slim

# iputils-ping: the command-injection sink (A03). sudo: the privesc (misconfig).
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping sudo \
    && rm -rf /var/lib/apt/lists/*

# Low-privilege runtime user. Gunicorn runs as this account; the flag is
# root-owned, forcing a local privesc after any RCE.
RUN useradd -m -s /bin/bash webapp

WORKDIR /app
COPY app/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY app/ /app/
RUN python /app/init_db.py \
    && chown -R webapp:webapp /app

# The flag: root-owned, unreadable by webapp. RCE alone is not enough.
RUN printf 'FLAG{r00t_0f_th3_h0rd3_9f3a1c7d2b}\n' > /root/flag.txt \
    && chmod 600 /root/flag.txt \
    && chown root:root /root/flag.txt

# Privesc (A05 misconfiguration): webapp may run awk as root without a
# password -> GTFOBins shell escape -> root -> /root/flag.txt.
RUN echo 'webapp ALL=(root) NOPASSWD: /usr/bin/awk' > /etc/sudoers.d/webapp \
    && chmod 440 /etc/sudoers.d/webapp

USER webapp
EXPOSE 8080

# 2 workers, synchronous. No access logging to stdout for auth events (A09).
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", \
     "--chdir", "/app", "app:app"]
