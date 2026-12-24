# 👗 StyleLane – Inventory Management Cloud Application

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9+-blue?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Flask-Web%20Framework-black?style=for-the-badge&logo=flask" />
  <img src="https://img.shields.io/badge/AWS-Cloud-orange?style=for-the-badge&logo=amazonaws" />
  <img src="https://img.shields.io/badge/DynamoDB-Database-4053D6?style=for-the-badge&logo=amazondynamodb" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
</p>

<p align="center">
  <b>A Smart, Scalable & Cloud-Integrated Inventory Management Solution for Modern Retail Businesses.</b>
</p>

---

## 🌟 About the Project

**StyleLane Inventory Management Cloud Application** is a modern inventory management solution developed using Python Flask and Amazon Web Services (AWS).

It is designed to simplify retail inventory operations by providing centralized inventory tracking, multi-store management, shipment monitoring, automated stock alerts, and secure user access control.

The application supports both **Local Demo Mode** and **AWS Cloud Mode**, making it suitable for local development, testing, and cloud-based deployment.

## 🚀 Key Features

- 📊 **Interactive Dashboard** – Monitor inventory statistics, stock levels, and shipment activities.
- 📦 **Inventory Management** – Manage products, SKUs, quantities, categories, and stock adjustments.
- 🏬 **Multi-Store Management** – Manage inventory across multiple retail stores and warehouses.
- 🚚 **Shipment Tracking** – Create, manage, and monitor stock transfers between locations.
- 🔔 **Automated Stock Alerts** – Identify low-stock and out-of-stock products.
- ☁️ **AWS Cloud Integration** – Store application data using Amazon DynamoDB.
- 📩 **Notification System** – Send notifications using Amazon Simple Notification Service (SNS).
- 🔐 **Role-Based Access Control** – Manage permissions for different user roles.
- 👤 **User Management** – Manage user accounts, roles, and account status.
- 📝 **Audit Logs** – Track important system activities and administrative operations.
- 📁 **CSV Support** – Support inventory-related CSV operations.
- 💾 **Local Demo Mode** – Persistent JSON-based storage without requiring AWS credentials.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| Amazon DynamoDB | Cloud database |
| Amazon SNS | Notification service |
| AWS IAM | Cloud access management |
| Boto3 | AWS SDK for Python |
| SQLite / JSON | Not used as the primary database; local demo data uses JSON |
| HTML, CSS, JavaScript | Frontend technologies |
| Werkzeug | Password hashing and security |
| Python Dotenv | Environment configuration |

## 👥 User Roles

The application supports four different user roles:

| Role | Access |
|---|---|
| Administrator | Complete system and user management |
| Store Manager | Store inventory and operational management |
| Warehouse Lead | Stock adjustments and shipment operations |
| Sales Associate | Inventory viewing and sales recording |

Each role has different permissions to ensure controlled access to application features.

## ☁️ Cloud Architecture

StyleLane uses AWS services to support cloud-based inventory operations.

```text
             STYLELANE APPLICATION
                      |
                 Python Flask
                      |
             Application Backend
                      |
          +-----------+-----------+
          |           |           |
       AWS IAM    DynamoDB      AWS SNS
          |           |           |
       Access     Data Storage  Notifications
          |
      Secure AWS
     Authentication
```

The application also supports local JSON persistence when AWS services are unavailable or demo mode is selected.

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/StyleLane-Inventory.git
```

### 2. Navigate to the Project Directory

```bash
cd StyleLane-Inventory
```

### 3. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate it:

**Windows:**
```bash
.venv\Scripts\activate
```

**Linux / macOS:**
```bash
source .venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install Flask boto3 python-dotenv
```

### 5. Configure Environment Variables

Create a `.env` file in the project root:

```env
STYLELANE_MODE=demo
AWS_REGION=us-east-1
FLASK_HOST=127.0.0.1
FLASK_PORT=5000
FLASK_DEBUG=false
LOG_LEVEL=INFO
```

For local testing, use `demo` mode.

For AWS integration, configure your AWS credentials securely and set:

```env
STYLELANE_MODE=aws
AWS_REGION=us-east-1
SNS_TOPIC_ARN=your-sns-topic-arn
```

Configure the required DynamoDB tables and their permissions before starting AWS mode.

### 6. Run the Application

```bash
python app.py
```

### 7. Open in Your Browser

```text
http://127.0.0.1:5000
```

🎉 Your StyleLane application is now running!

## 🔐 Security Features

- Password hashing using Werkzeug.
- Role-based authorization.
- Session-based authentication.
- HTTP-only session cookies.
- Secure AWS credential provider chain.
- Environment-based configuration.
- Audit logging for important operations.

**Security Reminder:** Never upload AWS access keys, secret keys, private environment files, or production credentials to GitHub. Use least-privilege IAM roles for cloud deployments.

## 📂 Project Structure

```text
StyleLane-Inventory/
│
├── app.py
├── requirements.txt
├── .env
├── .gitignore
│
├── instance/
│   ├── demo_data.json
│   └── .secret_key
│
├── templates/
│   ├── index.html
│   ├── login.html
│   ├── inventory.html
│   ├── shipments.html
│   ├── stores.html
│   ├── alerts.html
│   └── admin.html
│
└── static/
    ├── css/
    ├── js/
    └── images/
```

*The structure above illustrates the expected application organization; include only files and folders present in your repository.*

## 📡 API Health Check

The application provides a health-check endpoint:

```http
GET /api/health
```

Example response:

```json
{
  "status": "ok",
  "application": "StyleLane Inventory Management Cloud Application",
  "mode": "demo"
}
```

## 🎯 Project Objectives

- Simplify inventory management for retail businesses.
- Improve stock visibility across multiple stores.
- Reduce manual inventory tracking.
- Provide timely stock notifications.
- Improve shipment management.
- Demonstrate practical cloud integration using AWS.

## 🔮 Future Enhancements

- Advanced inventory analytics.
- Barcode and QR code integration.
- Predictive stock management.
- Mobile-friendly application experience.
- Advanced sales and revenue reports.
- Cloud deployment automation.

## 👨‍💻 Author

**Project:** StyleLane Inventory Management Cloud Application

**Developed By:** [Your Name]

**GitHub:** [Your GitHub Profile](https://github.com/YOUR-USERNAME)

## ⭐ Support

If you find this project useful, consider giving this repository a ⭐ on GitHub!

---

<p align="center">
  <b>StyleLane – Smarter Inventory. Better Management. Stronger Business.</b>
</p>
