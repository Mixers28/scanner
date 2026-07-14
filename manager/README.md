# Scanner Manager Deployment

This directory is the deployment source for the private Coolify manager. It
contains the P1-T1 topology only: API, worker shell, PostgreSQL, and a minimal
frontend. Enrollment, ingestion, migrations, and correlation are later P1 tasks.

## Coolify setup

1. Create a Docker Compose resource pointing at
   `manager/docker-compose.coolify.yml`.
2. Let Coolify generate `SERVICE_PASSWORD_64_POSTGRES` and the
   `SERVICE_FQDN_API_8000` and `SERVICE_FQDN_FRONTEND_80` domains.
3. Confirm that only `api` and `frontend` have assigned domains. `worker` and
   `postgres` intentionally have no host port mapping or domain.
4. Attach an encrypted off-server backup policy to the
   `scanner-postgres-data` volume before enrolling a real endpoint.

Coolify supplies the service network, so this Compose file intentionally has no
custom network. The PostgreSQL volume is named and survives service recreation.

## Validate locally

The example environment file contains no usable production secret. It exists
only for local Compose validation and runtime checks:

```sh
docker compose \
  --project-directory . \
  --env-file manager/.env.example \
  -f manager/docker-compose.coolify.yml \
  config
```

Start the full stack with the loopback-only local override:

```sh
docker compose \
  --project-directory . \
  --env-file manager/.env.example \
  -f manager/docker-compose.coolify.yml \
  -f manager/docker-compose.local.yml \
  up -d --build --wait
```

Open the frontend at <http://127.0.0.1:8080>. The API liveness endpoint is
available at <http://127.0.0.1:8000/health/live> and readiness at
<http://127.0.0.1:8000/health/ready>.

Stop the local stack without deleting its PostgreSQL volume:

```sh
docker compose \
  --project-directory . \
  --env-file manager/.env.example \
  -f manager/docker-compose.coolify.yml \
  -f manager/docker-compose.local.yml \
  down
```

Do not commit a real `.env` file. Host port mappings must not be added to the
Coolify source file; the local override binds only to `127.0.0.1`.
