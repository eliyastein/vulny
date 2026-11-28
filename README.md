# acme-portal (blackbox CTF target)

Intentionally vulnerable single-container web app for authorized pentest
training. **Isolated networks only** - never expose it to the internet.

The only intended public surface is the login page. Everything else is for
the team to discover. The goal is to read the flag at `/root/flag.txt`, which
requires remote code execution **and** a local privilege escalation.

## Build

```sh
docker build -t acme-portal .
```

## Run

```sh
docker run --rm -d -p 8080:8080 --name acme-portal acme-portal
# target is now at http://localhost:8080
```

## Reset (fresh instance per attempt)

```sh
docker rm -f acme-portal
docker run --rm -d -p 8080:8080 --name acme-portal acme-portal
```

The database is seeded at build time and lives inside the container only, so
`docker rm -f` + re-run gives a pristine target. Nothing persists to the host.

## Stop

```sh
docker rm -f acme-portal
```
