# Sentinel IDS: Multi-Technology DevOps Capstone

Machine-learning network intrusion detection on **CICIDS 2017**, delivered as a three-tier containerised
system: **Next.js** frontend → **PHP 8.3** REST API → **Python/Flask** ML inference service. It ships with
decoupled CI pipelines, a combined E2E quality gate, Docker Compose, AWS EC2 deployment and Ansible
configuration management.

[![Backend CI (PHP)](https://github.com/Abdulahad-809/ids-dev-ops/actions/workflows/backend-ci.yml/badge.svg)](https://github.com/Abdulahad-809/ids-dev-ops/actions/workflows/backend-ci.yml)
[![Frontend CI (Next.js)](https://github.com/Abdulahad-809/ids-dev-ops/actions/workflows/frontend-ci.yml/badge.svg)](https://github.com/Abdulahad-809/ids-dev-ops/actions/workflows/frontend-ci.yml)
[![Integration & E2E](https://github.com/Abdulahad-809/ids-dev-ops/actions/workflows/integration-e2e.yml/badge.svg)](https://github.com/Abdulahad-809/ids-dev-ops/actions/workflows/integration-e2e.yml)

---

## 1. Research contribution & dataset

**Problem.** Signature-based intrusion detection misses new attack variants. This project learns to tell
benign from malicious network flows using statistical flow features, then serves that model in a
production-style web system.

**Baseline paper.** I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion
Detection Dataset and Intrusion Traffic Characterization," *ICISSP 2018*, pp. 108–116 (Canadian Institute for Cybersecurity).

**Contribution.** Binary attack detection (all 9 attack classes merged into *ATTACK*). `Destination Port` is
removed as a shortcut feature, and a deliberately shallow Random Forest (20 trees, depth 4) is chosen for
fast, explainable inference, then deployed behind a PHP API with per-user detection records and CSV batch evaluation.

**Dataset.** CICIDS 2017: 2,212,030 cleaned flows, 77 model features, 75.6% benign / 24.4% attack.
See [dataset/README.md](dataset/README.md) for the source, class distribution, preprocessing and data dictionary.
The full data is >100 MB, so the repo holds a documented sample (`dataset/sample_flows.csv`) and a script for a real stratified subset (`dataset/make_subset.py`).

**Results** (test set: 442,406 flows, 80/20 stratified split, `random_state=42`; from [the notebook](notebooks/Intrusion_Detection_System.ipynb)):

| Model | Accuracy | Precision | Recall | F1-score |
|---|---|---|---|---|
| Logistic Regression (baseline) | 0.9230 | 0.8429 | 0.8417 | 0.8423 |
| **Random Forest (deployed)** | **0.9566** | **0.9918** | **0.8292** | **0.9033** |

---

## 2. Multi-technology architecture

```
                         ┌──────────────── Docker bridge network: sentinel-net ────────────────┐
 Browser ──HTTP :80────► │ frontend      Next.js 14 static build on nginx                       │
    │                    │                                                                     │
    └──REST+CORS :8080─► │ backend-php   PHP 8.3 + Apache (Composer, PHPUnit, PHPStan)          │
                         │   • users, login, bearer-token sessions                             │
                         │   • detection records (SQLite volume): list / details / delete      │
                         │   • CSV parsing & validation, metrics, risk levels, orchestration   │
                         │        │ HTTP JSON (internal only)                                  │
                         │        ▼                                                            │
                         │ ml-service    Python 3.12 Flask + gunicorn, scikit-learn RF (.pkl)  │
                         │   • /predict /model /features /samples  (port 5000, NOT published)  │
                         └─────────────────────────────────────────────────────────────────────┘
```

| Tier | Folder | Responsibility |
|---|---|---|
| Frontend | [frontend/](frontend/) | Next.js + TypeScript UI: sign-in/registration, single-flow analysis, CSV batch upload, records history with details, model info. Calls the PHP API from the browser (cross-origin → CORS). |
| **Core backend** | [backend-php/](backend-php/) | All application logic: user accounts, token sessions, detection records (CRUD), CSV validation (trimmed headers, `inf`/missing → invalid, `Destination Port` ignored), accuracy/precision/recall/F1/confusion matrix, risk levels, CORS, and orchestration of the ML service. |
| Research engine | [ml-service/](ml-service/) | Loads the trained Random Forest and returns attack probabilities. No users, no storage. |

### PHP REST API
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/api/health` | – | PHP status + ML service reachability |
| POST | `/api/auth/register` | – | `{name, email, password}` → `{token, user}` |
| POST | `/api/auth/login` | – | `{email, password}` → `{token, user}` |
| GET | `/api/auth/me` | ✔ | Current user |
| POST | `/api/auth/logout` | ✔ | Revoke the token |
| GET | `/api/model` · `/api/features` · `/api/samples` | – | Model info, the 77 features, example flows |
| POST | `/api/detections` | ✔ | `{features: {...}, label}`: analyse one flow, store a record |
| POST | `/api/detections/batch` | ✔ | multipart `file` (CSV): analyse every flow, store a record with summary + metrics |
| GET | `/api/detections?page=&per_page=&prediction=` | ✔ | List the user's records |
| GET / DELETE | `/api/detections/{id}` | ✔ | Record details / delete |
| GET | `/api/stats` | ✔ | User totals (flows, attacks, attack rate) |

Auth uses `Authorization: Bearer <token>`. Tokens are random 256-bit values stored as SHA-256 hashes, and passwords are stored with `password_hash`.

---

## 3. Running it

### Option A: Docker Compose (whole stack, one command)
Requires Docker Desktop (Windows/macOS) or Docker Engine + Compose plugin (Linux).
```bash
cp .env.example .env
docker compose up -d --build
docker compose ps
```
- Frontend: <http://localhost>
- PHP API: <http://localhost:8080/api/health>
- Create an account on the sign-in page, then use the dashboard.

Stop it with `docker compose down` (add `-v` to also delete the SQLite volume).

Images get semantic tags from `APP_VERSION` and `:latest`: `sentinel-ids/frontend:1.0.0`, `sentinel-ids/backend-php:1.0.0`, `sentinel-ids/ml-service:1.0.0`.

| `.env` variable | Default | Meaning |
|---|---|---|
| `APP_VERSION` | `1.0.0` | Image tag |
| `FRONTEND_PORT` / `BACKEND_PORT` | `80` / `8080` | Host ports |
| `CORS_ALLOWED_ORIGINS` | `http://localhost,http://127.0.0.1` | Origins allowed to call the API (`*` = any) |
| `NEXT_PUBLIC_API_URL` | empty | Fixed API URL baked into the UI. Leave it empty to use *same host*:8080 |
| `TOKEN_TTL_HOURS` | `24` | Session length |
| `ML_WORKERS` | `2` | gunicorn workers |

### Option B: run each service locally (development)
```bash
# 1. ML service (Python 3.12)       -> http://127.0.0.1:5000
cd ml-service && python -m venv .venv && .venv\Scripts\activate && pip install -r requirements.txt && python app.py
# 2. PHP API (PHP 8.3 + Composer)   -> http://127.0.0.1:8080
cd backend-php && composer install && set ML_SERVICE_URL=http://127.0.0.1:5000 && set DB_PATH=data/dev.sqlite && php -S 127.0.0.1:8080 -t public public/index.php
# 3. Frontend (Node 20)             -> http://localhost:3000
cd frontend && npm install && npm run dev
```
(On macOS/Linux use `source .venv/bin/activate` and `export VAR=value`.) For local dev, add `http://localhost:3000` to `CORS_ALLOWED_ORIGINS`.

### Tests
```bash
cd backend-php && composer lint && composer analyse && composer test     # PHP: php -l, PHPStan, PHPUnit
cd frontend && npm run lint && npm run typecheck && npm test && npm run build
cd ml-service && python -m unittest discover -s tests -v
docker compose up -d --build && bash tests/e2e/run.sh                     # full-stack E2E
```

### Pushing changes
`push.ps1` commits everything and pushes the current branch in one step:
```powershell
.\push.ps1 "Describe your change"
```

---

## 4. CI/CD pipelines

| # | Workflow | Triggers | What it does |
|---|---|---|---|
| 1 | [backend-ci.yml](.github/workflows/backend-ci.yml) | changes in `backend-php/**` only | PHP 8.3 → `composer validate` → `composer install` → `php -l` → PHPStan (level 6) → PHPUnit → archives the production tarball and JUnit report |
| 2 | [frontend-ci.yml](.github/workflows/frontend-ci.yml) | changes in `frontend/**` only | Node 20 → `npm ci` → ESLint → TypeScript → Vitest → `next build` → archives the bundle |
| 3 | [integration-e2e.yml](.github/workflows/integration-e2e.yml) | every push / PR to `main`, `develop` | ML unit tests → `docker compose up --build --wait` (all 3 services) → [E2E suite](tests/e2e/run.sh) → Ansible playbook twice (second run must report `changed=0`) → **deploy to EC2 only if all passed** (push to `main`) |

**Failure isolation.** Pipelines 1 and 2 are path-filtered and independent: a broken PHP test fails only
*Backend CI*, and *Frontend CI* is neither triggered nor marked failed. Pipeline 3 is the combined gate, so
deployment needs a green E2E run.

**E2E coverage** (`tests/e2e/run.sh`, curl + jq against the real containers): health of PHP and ML, CORS preflight,
frontend pages, registration / duplicate / wrong password / login / session, the real model classifying 5 known
flows (via PHP → Flask), CSV batch with an invalid row and label-based metrics, record listing / filter / details /
stats, cross-user isolation, delete, logout and token revocation.

**Branching:** `main` (deployed), `develop` (integration), `feature/*` (work branches → PR into `develop` / `main`).

> 📸 Add green-check screenshots of all three workflows here.

---

## 5. AWS EC2 deployment & Ansible

### AWS EC2 deployment
1. **Launch an instance.** EC2 → *Launch instance* → **Ubuntu Server 24.04 LTS**, type **t3.small**
   (t2.micro/t3.micro free tier also works; the setup script adds swap), 20 GB disk. Create a key pair
   (`.pem`) and download it.
2. **Security group (inbound rules).**

   | Type | Port | Source |
   |---|---|---|
   | SSH | 22 | My IP |
   | HTTP | 80 | 0.0.0.0/0 |
   | HTTPS | 443 | 0.0.0.0/0 |
   | Custom TCP | 8080 | 0.0.0.0/0 (PHP API) |

   Port 5000 stays closed: the ML service is internal to the Docker network.
3. **Install and start.** Either paste [deploy/aws/ec2-setup.sh](deploy/aws/ec2-setup.sh) into *Advanced details → User data*
   at launch, or after launch:
   ```bash
   ssh -i your-key.pem ubuntu@<EC2_PUBLIC_IP>
   curl -fsSL https://raw.githubusercontent.com/Abdulahad-809/ids-dev-ops/main/deploy/aws/ec2-setup.sh | sudo bash
   ```
   It installs Docker + Compose, clones this repo, sets `CORS_ALLOWED_ORIGINS` to the public IP and runs
   `docker compose up -d --build`.
4. **Verify.** Open `http://<EC2_PUBLIC_IP>/` and `http://<EC2_PUBLIC_IP>:8080/api/health`.
5. **Continuous deployment (optional).** In the repository's *Settings → Secrets and variables → Actions*, add
   `EC2_HOST` (public IP), `EC2_USER` (`ubuntu`) and `EC2_SSH_KEY` (contents of the `.pem`). Every green push
   to `main` then redeploys. Until these secrets exist, the deploy job is skipped.

**Current deployment** (Ubuntu 24.04 LTS, region `ap-southeast-2`; all 34 E2E checks passed against it on 21 Dec 2026):

- Frontend: http://13.236.188.132/
- API health: http://13.236.188.132:8080/api/health

The public IP changes if the instance is stopped and started, unless an Elastic IP is attached. Update these links
and `CORS_ALLOWED_ORIGINS` in the server's `.env` if that happens.

> 📸 Add: instance details, security-group inbound rules, the live site in a browser.

### Ansible (container configuration management)
[ansible/inventory.ini](ansible/inventory.ini) targets all three running containers through the
`community.docker.docker` connection plugin. [ansible/install_monitoring.yml](ansible/install_monitoring.yml)
idempotently installs and verifies **htop, curl and net-tools** in each one (apt on Debian images, apk on Alpine).
```bash
bash ansible/run.sh        # works on Windows (Git Bash + Docker Desktop), Linux and EC2
```
Run it twice: the second recap shows `changed=0` for every container. See [ansible/README.md](ansible/README.md).

> 📸 Add the playbook's terminal output (or the `ansible-logs` artifact from the Integration & E2E run).

---

## 6. Research manuscript
The LaTeX source and compiled PDF go in [`paper/`](paper/) (to be added).

---

## Repository layout
```
ids-dev-ops/
├── backend-php/            PHP 8.3 API: Composer, PHPUnit, PHPStan, Dockerfile, .dockerignore
├── ml-service/             Python Flask inference service + trained model (.pkl), Dockerfile
├── frontend/               Next.js + TypeScript UI: ESLint, Vitest, Dockerfile (nginx)
├── dataset/                Sample data, subset script, data dictionary
├── notebooks/              Training notebook (Colab)
├── output/                 Recorded model metrics
├── ansible/                inventory.ini + install_monitoring.yml
├── deploy/aws/             EC2 setup script and notes
├── tests/e2e/              Full-stack E2E test script
├── .github/workflows/      backend-ci.yml · frontend-ci.yml · integration-e2e.yml
├── compose.yaml            3 services on a custom bridge network
├── .env.example            Environment template
└── push.ps1                Commit + push helper
```

## Limitations
- Binary detection only (attack vs benign), not the attack type.
- Recall 0.83: about 1 in 6 attack flows in the test set are missed.
- The dashboard's example flows are synthetic, shaped after CICIDS traffic patterns.
- SQLite suits a single EC2 instance. Several backend replicas would need a shared database.
