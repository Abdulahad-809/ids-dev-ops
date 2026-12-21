#!/usr/bin/env bash
# Run the playbook from a throwaway controller container, so no local Ansible
# install is needed (works on Windows/Docker Desktop, macOS, Linux and EC2).
# The controller uses the Docker CLI over the mounted socket to reach the
# app containers.
#
#   bash ansible/run.sh            # install + verify
#   bash ansible/run.sh --check    # dry run
set -euo pipefail
cd "$(dirname "$0")"
MSYS_NO_PATHCONV=1 docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd -W 2>/dev/null || pwd):/ansible" -w /ansible \
  -e ANSIBLE_FORCE_COLOR=1 -e ANSIBLE_HOST_KEY_CHECKING=False \
  docker:27-cli sh -c "apk add --no-cache ansible >/dev/null && ansible-playbook -i inventory.ini install_monitoring.yml $*"
