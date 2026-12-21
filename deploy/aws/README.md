# AWS EC2 deployment

Step-by-step instructions are in the main README, section **AWS EC2 deployment**.

- `ec2-setup.sh`: installs Docker and the Compose plugin, adds swap, clones the repo, writes `.env`
  for the instance's public IP and runs `docker compose up -d --build`. Use it as EC2 *User data* or run it over SSH.
- Continuous deployment: after you add the `EC2_HOST`, `EC2_USER` and `EC2_SSH_KEY` repository secrets,
  the `deploy` job in `.github/workflows/integration-e2e.yml` redeploys after every green push to `main`.

## Security group (inbound rules)
| Type | Port | Source | Why |
|---|---|---|---|
| SSH | 22 | My IP only | Administration |
| HTTP | 80 | 0.0.0.0/0 | Next.js frontend |
| HTTPS | 443 | 0.0.0.0/0 | Reserved for TLS |
| Custom TCP | 8080 | 0.0.0.0/0 | PHP REST API (called by the browser) |

Port 5000 (ML service) is **not** opened: it is only reachable inside the Docker network.
Note: opening SSH to "My IP only" means the GitHub Actions deploy job can't connect. Either use
0.0.0.0/0 for port 22 (key-only login) or deploy manually with `git pull && docker compose up -d --build`.
