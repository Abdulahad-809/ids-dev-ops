# Ansible: container configuration management

| File | Purpose |
|---|---|
| `inventory.ini` | The three running containers (`sentinel-frontend`, `sentinel-backend`, `sentinel-ml`), reached with the `community.docker.docker` connection plugin (`docker exec`) |
| `install_monitoring.yml` | Idempotent playbook: installs `htop`, `curl` and `net-tools` in every container (apt on Debian images, apk on Alpine), then runs each tool to verify it |
| `run.sh` | Runs the playbook from a temporary `docker:27-cli` controller container, so Ansible doesn't need to be installed |

## Run it (stack must be up: `docker compose up -d`)
```bash
bash ansible/run.sh
```
Run it a second time to show idempotency: the recap should show `changed=0` for every container.

### With a local Ansible install instead (Linux / WSL / EC2)
```bash
ansible-galaxy collection install community.docker community.general
ansible-playbook -i ansible/inventory.ini ansible/install_monitoring.yml
```

The same playbook runs in CI as the last step of `.github/workflows/integration-e2e.yml`.
