# Client-Cert-Auth

HTTPS service that verifies DoD Common Access Card (CAC) certificates and issues opaque login tokens backed by Redis.

## Endpoints

| Request | Response |
| --- | --- |
| `GET /verify` | On success, redirects with HTTP 303 to `FRONTEND_URL/user.html#token=<token>`. A missing certificate redirects to `FRONTEND_URL/?authError=1`. A rejected certificate or identity redirects to `FRONTEND_URL/?authError=2`. |
| `POST /logout` | Accepts `Authorization: Bearer <token>`, deletes the matching session, and returns 204 even if the session has expired. A missing or malformed bearer header returns 401. |
| `GET /uptime` | Returns 200 and a JSON object with `uptime_seconds`, `authenticated_users`, `successful_auths`, and `failed_auths` for this server run. |

Users are counted once per verified DoD ID. Each `/verify` attempt counts as a success when it creates a session, or a failure otherwise. Login and logout return 503 on a Redis error. The uptime endpoint requires no credentials or Redis query.

## Certificates and sessions

Verification checks the certificate chain, client authentication usage, and DoD PIV authentication policy. The session identifies the CAC holder by all 16 digits of the certificate's PIV authentication user principal name (`<16 digits>@mil`). The first ten digits are the person's DoD ID. The remaining six distinguish the affiliation. Two CACs with different affiliations have separate NAVFIT access. Certificate revocation is unchecked. [DoD certificate profiles](https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/pdf/unclass-dod_pki_nipr_cert_profiles.pdf)

Each login creates a 12-hour Redis entry named `session:v2:<digest>`, where the digest is the standard Base64 encoding of the token’s SHA-256 hash. Its value holds the verified `pivId` and `commonName` encrypted with AES-GCM. The Java API opens it with a key derived from the browser’s bearer token. Earlier sessions require a fresh CAC login.

## Configuration

| Variable | Setting |
| --- | --- |
| `REDIS_URL` | Required Redis connection URL. Use `rediss://` for TLS. |
| `FRONTEND_URL` | HTTPS redirect base. Defaults to `https://navfit99.github.io`. |
| `PORT` | HTTPS listener. Defaults to `443` in the binary and `8443` in the image. |
| `AUTH_HOSTNAME`, `ACME_CACHE_DIR` | For automatic TLS, set the public hostname and persist the certificate cache (default `server-certs`). |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | For mounted TLS credentials, set both PEM paths. Restart after replacing the files. |
| `CA_ROOT_DIR`, `CA_INTERMEDIATE_DIR` | Default to `ca-roots` and `ca-intermediates`. The loader accepts DER and PEM, skips unusable entries, and requires at least one usable root. [DISA CA bundles](https://www.cyber.mil/pki-pke/tools-configuration-files/) · [Root fingerprints](https://usgovpki.apps.deas.ecs.mil/dod/cas-root/index.html) |

The CAC TLS handshake, HTTP reads and writes, and idle HTTPS and Redis connections each allow 10 minutes. Redis connect, TLS handshake, read, and write operations each allow 60 seconds.

## Run

Build with `go build -o client-cert-auth .` or use the included Dockerfile. The service handles TLS directly to receive the client certificate.

On Coolify, set `PORT=8443` and use a Traefik TCP router with TLS passthrough. Replace `AUTH_HOSTNAME_HERE` with the public hostname. For automatic TLS, forward port 443 and persist `/app/server-certs` with write access for container UID 10001.

```text
traefik.enable=true
traefik.docker.network=coolify
traefik.tcp.routers.navfit99-auth.entrypoints=https
traefik.tcp.routers.navfit99-auth.rule=HostSNI(`AUTH_HOSTNAME_HERE`)
traefik.tcp.routers.navfit99-auth.tls.passthrough=true
traefik.tcp.routers.navfit99-auth.service=navfit99-auth
traefik.tcp.services.navfit99-auth.loadbalancer.server.port=8443
```
