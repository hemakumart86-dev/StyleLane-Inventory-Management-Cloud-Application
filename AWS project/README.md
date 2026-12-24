# StyleLane Inventory Management Cloud Application

A cloud-ready, multi-store retail inventory management web application built with **Python (Flask)**, **Boto3**, **HTML5/CSS3/JavaScript**, **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM Roles**, and **Amazon EC2**.

---

## 1. Project Overview

StyleLane is a multi-store fashion and apparel retail chain operating a central distribution warehouse (`SL-HUB`) alongside flagship and retail boutiques (`SL-NYC`, `SL-ATX`, `SL-CHI`, `SL-LAX`). This application gives retail operations teams real-time shelf visibility across locations, automated restock alerts via Amazon SNS, end-to-end shipment tracking with automatic stock reconciliation, and centralized role-based access control (RBAC).

It supports two cleanly separated runtime modes:

- **AWS Cloud Mode (`STYLELANE_MODE=aws`)**: Uses Amazon DynamoDB for persistent storage and Amazon SNS for real-time notifications, authenticating exclusively through Boto3's default credential provider chain (IAM Role / EC2 Instance Profile).
- **Local Demo Mode (`STYLELANE_MODE=demo`, or automatic fallback under `auto`)**: Uses persistent atomic JSON storage inside `instance/demo_data.json` and simulates Amazon SNS deliveries with persisted notification logs so the full workflow works offline with zero AWS keys.

---

## 2. Problem Statement

Traditional retail inventory management systems often suffer from delayed restock alerts, poor visibility into multi-store product levels, and insecure role administration. Store managers frequently struggle to track shipments and maintain continuous shelf availability without automated notification channels. The goal is to deliver a secure, scalable cloud-based retail inventory application using AWS and Flask that automates stock alerts via SNS and centralizes role-based management.

---

## 3. Key Features

- **Executive Inventory Overview (`/`)**: Live KPIs (total units, retail value, low/out-of-stock SKUs, active shipments), multi-store stock health table with capacity utilization bars, category breakdown, shipment pipeline counts, restock priority queue, and recent SNS alert feed.
- **Multi-Store Inventory & Catalog (`/inventory`)**: Full CRUD with search, store/category/status filters, composite key `(store_id, sku)` model, CSV export (with formula-injection protection), and instant stock adjustments (`sale`, `restock`, `damage`, `return`, `cycle_count`) that automatically emit SNS alerts on threshold crossings and auto-resolve alerts when replenished.
- **Shipment & Inter-Store Transfer Tracking (`/shipments`)**: Multi-item shipment builder with enforced workflow transitions (`pending → packed → in_transit → delivered` / `cancelled`). Dispatching deducts origin inventory; delivering auto-increments destination inventory, resolves open restock alerts, and publishes SNS milestone notifications.
- **Store Network & Central Hub (`/stores`)**: Manage warehouses, flagship boutiques, and retail stores with live unit counts, inventory value, utilization gauges, and alert counts (Admin CRUD).
- **Automated Stock Alerts & Amazon SNS (`/alerts`)**: Filterable alert & SNS delivery log showing `topic_arn`, `sns_message_id`, delivery status (`PUBLISHED` / `SIMULATED` / `FAILED`), one-click "Scan All Stores", custom SNS broadcast publisher, alert acknowledge/resolve actions, and direct "Restock" shortcut linking straight into shipment creation.
- **Centralized Role Administration & Security (`/admin`)**: Server-enforced RBAC across 4 roles (`admin`, `store_manager`, `warehouse_lead`, `associate`), full user provisioning CRUD, interactive RBAC capability matrix, SNS security notifications on role/status changes, immutable audit trail, and AWS runtime diagnostics.

---

## 4. Technology Stack

- **Backend**: Python 3.12, Flask 3.1, Werkzeug (password hashing & security)
- **AWS SDK**: Boto3 / Botocore (default credential provider chain)
- **Frontend**: HTML5 (Jinja2), CSS3 (responsive design system), Vanilla JavaScript
- **Database**: Amazon DynamoDB (AWS mode) / `instance/demo_data.json` (Local Demo mode)
- **Notifications**: Amazon SNS (AWS mode) / persistent local simulation (Local Demo mode)
- **Access Management**: AWS IAM Roles & EC2 Instance Profiles (least privilege)
- **Hosting**: Amazon EC2 (Gunicorn WSGI + optional Nginx reverse proxy)

---

## 5. Project Folder Structure

```text
stylelane-inventory-cloud/
├── app.py                     # Complete single-file Flask backend, DynamoDB/SNS layer & APIs
├── requirements.txt           # Python dependencies
├── README.md                  # Full setup, AWS deployment & testing guide
├── .gitignore                 # Git ignore rules
├── .env.example               # Non-secret environment variable template
│
├── aws/
│   ├── iam-policy.json        # Least-privilege IAM policy for DynamoDB & SNS
│   └── ec2-trust-policy.json  # Trust policy allowing EC2 to assume the IAM role
│
├── templates/
│   ├── base.html              # Shared sidebar, topbar & toast layout
│   ├── index.html             # Executive overview dashboard
│   ├── login.html             # Split-panel authentication & demo role quick-fill
│   ├── inventory.html         # Multi-store SKU CRUD & stock adjustment console
│   ├── shipments.html         # Shipment pipeline & inter-store transfer tracker
│   ├── stores.html            # Store network & central warehouse cards
│   ├── alerts.html            # Automated stock alerts & SNS delivery center
│   └── admin.html             # Centralized RBAC, audit logs & AWS diagnostics
│
├── static/
│   ├── css/
│   │   └── style.css          # Responsive editorial retail design system
│   ├── js/
│   │   └── script.js          # Shared API client, modals, toasts & formatters
│   └── images/
│       ├── logo.svg           # StyleLane brand mark
│       └── stylelane-hero.jpg # Boutique editorial hero photograph
│
└── instance/
    └── demo_data.json         # Persistent local demo dataset (auto-created on startup)
```

---

## 6. Application Architecture

```text
Browser (HTML5 / CSS3 / JS)
        │  HTTPS / HTTP + HttpOnly Session Cookie
        ▼
Amazon EC2 (Gunicorn + Flask single-file app.py)
        │  IAM Instance Profile (Boto3 default credential chain — NO static keys)
        ├──────────────────────────────┐
        ▼                              ▼
Amazon DynamoDB (6 Tables)      Amazon SNS Topic
 - stylelane_users               - stylelane-stock-alerts
 - stylelane_stores                • Low Stock & Out-of-Stock
 - stylelane_inventory             • Shipment Dispatch & Delivery
 - stylelane_shipments             • Role / Status Security Events
 - stylelane_alerts                • Manual Operational Broadcasts
 - stylelane_audit_logs
```

In **Local Demo Mode**, the `StyleLaneStore` abstraction swaps DynamoDB for thread-safe atomic reads/writes to `instance/demo_data.json` and records simulated SNS messages in the alerts log so every UI workflow and API endpoint behaves consistently.

---

## 7. DynamoDB Table Design

| Table Name (Env Var) | Partition Key | Sort Key | Key Attributes |
| --- | --- | --- | --- |
| `stylelane_users` (`STYLELANE_USERS_TABLE`) | `user_id` (S) | — | `username`, `email`, `password_hash`, `full_name`, `role`, `assigned_store_id`, `status`, `created_at`, `last_login` |
| `stylelane_stores` (`STYLELANE_STORES_TABLE`) | `store_id` (S) | — | `name`, `code`, `city`, `state`, `type`, `manager_name`, `contact_email`, `capacity_units`, `status`, `created_at` |
| `stylelane_inventory` (`STYLELANE_INVENTORY_TABLE`) | `store_id` (S) | `sku` (S) | `product_name`, `category`, `brand`, `size`, `color`, `unit_price`, `cost_price`, `quantity`, `reorder_threshold`, `max_capacity`, `supplier`, `last_restocked_at`, `updated_at` |
| `stylelane_shipments` (`STYLELANE_SHIPMENTS_TABLE`) | `shipment_id` (S) | — | `tracking_number`, `origin_store_id`, `destination_store_id`, `carrier`, `status`, `priority`, `items`, `expected_date`, `dispatched_at`, `delivered_at`, `notes`, `created_by`, `created_at`, `updated_at` |
| `stylelane_alerts` (`STYLELANE_ALERTS_TABLE`) | `alert_id` (S) | — | `store_id`, `sku`, `product_name`, `alert_type`, `severity`, `message`, `current_qty`, `threshold`, `status`, `sns_status`, `sns_message_id`, `topic_arn`, `created_at`, `resolved_at`, `acknowledged_by` |
| `stylelane_audit_logs` (`STYLELANE_AUDIT_TABLE`) | `log_id` (S) | — | `actor_user_id`, `actor_name`, `actor_role`, `action`, `resource_type`, `resource_id`, `details`, `ip_address`, `created_at` |

### AWS CLI Commands to Create the DynamoDB Tables

Replace `us-east-1` with your target region:

```bash
REGION=us-east-1

aws dynamodb create-table --region $REGION --table-name stylelane_users \
  --attribute-definitions AttributeName=user_id,AttributeType=S \
  --key-schema AttributeName=user_id,KeyType=HASH --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name stylelane_stores \
  --attribute-definitions AttributeName=store_id,AttributeType=S \
  --key-schema AttributeName=store_id,KeyType=HASH --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name stylelane_inventory \
  --attribute-definitions AttributeName=store_id,AttributeType=S AttributeName=sku,AttributeType=S \
  --key-schema AttributeName=store_id,KeyType=HASH AttributeName=sku,KeyType=RANGE --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name stylelane_shipments \
  --attribute-definitions AttributeName=shipment_id,AttributeType=S \
  --key-schema AttributeName=shipment_id,KeyType=HASH --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name stylelane_alerts \
  --attribute-definitions AttributeName=alert_id,AttributeType=S \
  --key-schema AttributeName=alert_id,KeyType=HASH --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name stylelane_audit_logs \
  --attribute-definitions AttributeName=log_id,AttributeType=S \
  --key-schema AttributeName=log_id,KeyType=HASH --billing-mode PAY_PER_REQUEST
```

---

## 8. IAM Role and Permission Requirements

No hardcoded AWS access keys are used anywhere in the application. Attach a least-privilege IAM Role to your EC2 instance via an **Instance Profile**.

Policy files are included in `aws/`:
- `aws/ec2-trust-policy.json` — allows `ec2.amazonaws.com` to assume the role.
- `aws/iam-policy.json` — grants only required DynamoDB CRUD actions on the 6 `stylelane_*` tables and `sns:Publish` / `sns:GetTopicAttributes` on the `stylelane-stock-alerts` topic.

Replace `<REGION>` and `<ACCOUNT_ID>` inside `aws/iam-policy.json`, then run:

```bash
aws iam create-role \
  --role-name StyleLaneEC2InventoryRole \
  --assume-role-policy-document file://aws/ec2-trust-policy.json

aws iam put-role-policy \
  --role-name StyleLaneEC2InventoryRole \
  --policy-name StyleLaneLeastPrivilegePolicy \
  --policy-document file://aws/iam-policy.json

aws iam create-instance-profile --instance-profile-name StyleLaneEC2Profile
aws iam add-role-to-instance-profile \
  --instance-profile-name StyleLaneEC2Profile \
  --role-name StyleLaneEC2InventoryRole
```

Attach `StyleLaneEC2Profile` to your EC2 instance in **EC2 Console → Actions → Security → Modify IAM role**.

---

## 9. Amazon SNS Topic Configuration

```bash
aws sns create-topic --region us-east-1 --name stylelane-stock-alerts

# Subscribe an operations email address (confirm the email link after running)
aws sns subscribe --region us-east-1 \
  --topic-arn arn:aws:sns:us-east-1:<ACCOUNT_ID>:stylelane-stock-alerts \
  --protocol email \
  --notification-endpoint ops-alerts@yourdomain.com
```

Set the returned Topic ARN in your environment as `SNS_TOPIC_ARN`.

---

## 10. Local Installation Instructions

### Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 11. How to Run the Application

```powershell
# Local Demo Mode (default when AWS credentials are unavailable)
.\.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** in your browser.

### Local Demo Accounts (for RBAC testing)

| Role | Username | Password | Scope |
| --- | --- | --- | --- |
| Administrator | `admin` | `StyleAdmin@2025` | All Stores |
| Store Manager | `manager.nyc` | `StoreMgr@2025` | SoHo Flagship (`SL-NYC`) |
| Warehouse Lead | `warehouse.hub` | `Warehouse@2025` | Central Hub (`SL-HUB`) |
| Sales Associate | `associate.atx` | `Associate@2025` | South Congress (`SL-ATX`) |

> **Security Note:** Change/delete seeded accounts immediately before using this application in a production AWS environment. Demo quick-fill buttons are automatically hidden when running in AWS mode.

---

## 12. AWS EC2 Deployment Steps

1. Launch an **Amazon Linux 2023** or **Ubuntu 22.04/24.04** EC2 instance (e.g., `t3.micro` or `t3.small`).
2. Attach the `StyleLaneEC2Profile` IAM Instance Profile to the instance.
3. Configure Security Group inbound rules: allow **SSH (22)** from your IP and **HTTP (80)** / **HTTPS (443)** (or **5000** temporarily for testing).
4. SSH into the instance, clone/copy the project files, and install dependencies:
   ```bash
   sudo dnf install -y python3 python3-pip git   # Amazon Linux 2023
   cd /opt && sudo mkdir -p stylelane && sudo chown $USER:$USER stylelane
   # copy project files into /opt/stylelane
   cd /opt/stylelane
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
5. Create `/opt/stylelane/.env` with **non-secret** configuration only:
   ```env
   STYLELANE_MODE=aws
   AWS_REGION=us-east-1
   SNS_TOPIC_ARN=arn:aws:sns:us-east-1:<ACCOUNT_ID>:stylelane-stock-alerts
   SECRET_KEY=<generate-via-python-secrets-token-hex-32>
   STYLELANE_USERS_TABLE=stylelane_users
   STYLELANE_STORES_TABLE=stylelane_stores
   STYLELANE_INVENTORY_TABLE=stylelane_inventory
   STYLELANE_SHIPMENTS_TABLE=stylelane_shipments
   STYLELANE_ALERTS_TABLE=stylelane_alerts
   STYLELANE_AUDIT_TABLE=stylelane_audit_logs
   ```
6. Run with **Gunicorn**:
   ```bash
   gunicorn --workers 3 --bind 0.0.0.0:5000 app:app
   ```
7. Optionally configure a `systemd` service (`/etc/systemd/system/stylelane.service`) and an **Nginx** reverse proxy with TLS (Let's Encrypt / ACM) for production reliability.

---

## 13. Environment Variable Configuration

See `.env.example`. All variables are strictly non-secret AWS metadata or Flask runtime config:

| Variable | Default | Purpose |
| --- | --- | --- |
| `STYLELANE_MODE` | `auto` | `auto`, `demo`, or `aws` |
| `AWS_REGION` | `us-east-1` | Region for DynamoDB & SNS clients |
| `SNS_TOPIC_ARN` | *(empty)* | Target Amazon SNS topic ARN |
| `STYLELANE_USERS_TABLE` | `stylelane_users` | DynamoDB table for RBAC users |
| `STYLELANE_STORES_TABLE` | `stylelane_stores` | DynamoDB table for stores/hubs |
| `STYLELANE_INVENTORY_TABLE` | `stylelane_inventory` | DynamoDB table for `(store_id, sku)` stock |
| `STYLELANE_SHIPMENTS_TABLE` | `stylelane_shipments` | DynamoDB table for shipments |
| `STYLELANE_ALERTS_TABLE` | `stylelane_alerts` | DynamoDB table for stock alerts & SNS logs |
| `STYLELANE_AUDIT_TABLE` | `stylelane_audit_logs` | DynamoDB table for audit trail |
| `FLASK_HOST` | `127.0.0.1` | Bind host for local dev server |
| `FLASK_PORT` | `5000` | Bind port for local dev server |
| `SECRET_KEY` | *(auto-generated locally)* | Flask session signing key |

---

## 14. Testing Instructions

1. Start the server and check `GET /api/health` returns `{"status": "ok"}`.
2. Open `/` and confirm the Executive Overview, KPIs, store health table, category chart, restock queue, and SNS alert feed load with HTTP 200.
3. Sign in as `admin`, test adding/editing/deleting a SKU in `/inventory`, and adjust stock below its reorder threshold to confirm a **LOW STOCK / OUT OF STOCK** alert is logged in `/alerts` with a simulated SNS message ID.
4. Create a shipment in `/shipments`, transition it to `in_transit` (verifying origin deduction), and mark it `delivered` (verifying destination replenishment and auto-resolved alerts).
5. Sign in as `associate.atx` and verify `/admin` returns HTTP 403 and restricted actions (deleting SKUs, provisioning users) are blocked by the backend API.
6. Restart the Flask server and confirm all created/edited records remain persisted in `instance/demo_data.json`.
