"""
StyleLane Inventory Management Cloud Application
------------------------------------------------
Single-file Flask backend integrating Amazon DynamoDB, Amazon SNS, and AWS IAM
(via Boto3's default credential provider chain) with a persistent local JSON
demo mode inside instance/demo_data.json for offline development and testing.

SECURITY NOTE:
Never hardcode AWS access keys or secret keys in this file or in environment
variables used in production. On Amazon EC2, attach a least-privilege IAM Role
via an Instance Profile.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from pathlib import Path
from typing import Any

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError, NoCredentialsError
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Bootstrap & Configuration (Non-secret environment variables only)
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)

load_dotenv(BASE_DIR / ".env")

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("stylelane")

APP_MODE_REQUESTED = os.environ.get("STYLELANE_MODE", "auto").strip().lower()
if APP_MODE_REQUESTED not in {"auto", "demo", "aws"}:
    APP_MODE_REQUESTED = "auto"

AWS_REGION = os.environ.get("AWS_REGION", "us-east-1").strip()
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()

TABLE_NAMES = {
    "users": os.environ.get("STYLELANE_USERS_TABLE", "stylelane_users").strip(),
    "stores": os.environ.get("STYLELANE_STORES_TABLE", "stylelane_stores").strip(),
    "inventory": os.environ.get("STYLELANE_INVENTORY_TABLE", "stylelane_inventory").strip(),
    "shipments": os.environ.get("STYLELANE_SHIPMENTS_TABLE", "stylelane_shipments").strip(),
    "alerts": os.environ.get("STYLELANE_ALERTS_TABLE", "stylelane_alerts").strip(),
    "audit": os.environ.get("STYLELANE_AUDIT_TABLE", "stylelane_audit_logs").strip(),
}

DEMO_DATA_PATH = INSTANCE_DIR / "demo_data.json"
SECRET_KEY_PATH = INSTANCE_DIR / ".secret_key"

CATEGORIES = ["Outerwear", "Dresses", "Knitwear", "Denim", "Footwear", "Accessories"]
STORE_TYPES = ["warehouse", "flagship", "retail"]
SHIPMENT_STATUSES = ["pending", "packed", "in_transit", "delivered", "cancelled"]
SHIPMENT_PRIORITIES = ["standard", "express", "urgent"]
ADJUST_REASONS = ["sale", "restock", "damage", "return", "cycle_count"]

SHIPMENT_TRANSITIONS = {
    "pending": {"packed", "in_transit", "cancelled"},
    "packed": {"in_transit", "cancelled"},
    "in_transit": {"delivered", "cancelled"},
    "delivered": set(),
    "cancelled": set(),
}

ROLES = ["admin", "store_manager", "warehouse_lead", "associate"]
ROLE_LABELS = {
    "admin": "Administrator",
    "store_manager": "Store Manager",
    "warehouse_lead": "Warehouse Lead",
    "associate": "Sales Associate",
}

ROLE_MATRIX: list[dict[str, Any]] = [
    {
        "capability": "View Multi-Store Inventory & Dashboards",
        "key": "view_inventory",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": True,
        "associate": True,
    },
    {
        "capability": "Record POS Sales / Report Damaged Stock",
        "key": "inventory_sale",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": False,
        "associate": True,
    },
    {
        "capability": "Adjust Stock & Edit Reorder Thresholds",
        "key": "inventory_adjust",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": True,
        "associate": False,
    },
    {
        "capability": "Create / Edit / Delete Product SKUs",
        "key": "inventory_crud",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": False,
        "associate": False,
    },
    {
        "capability": "Create Restock & Transfer Shipments",
        "key": "shipment_create",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": True,
        "associate": False,
    },
    {
        "capability": "Dispatch Shipments (Packed / In Transit)",
        "key": "shipment_dispatch",
        "admin": True,
        "store_manager": False,
        "warehouse_lead": True,
        "associate": False,
    },
    {
        "capability": "Receive Delivered Shipments",
        "key": "shipment_receive",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": True,
        "associate": False,
    },
    {
        "capability": "Acknowledge Low-Stock Alerts",
        "key": "alert_acknowledge",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": True,
        "associate": True,
    },
    {
        "capability": "Resolve Alerts & Send SNS Broadcasts",
        "key": "alert_broadcast",
        "admin": True,
        "store_manager": True,
        "warehouse_lead": False,
        "associate": False,
    },
    {
        "capability": "Manage Store Network (Add / Edit / Delete)",
        "key": "store_manage",
        "admin": True,
        "store_manager": False,
        "warehouse_lead": False,
        "associate": False,
    },
    {
        "capability": "Manage Users, Roles & View Audit Logs",
        "key": "admin_manage",
        "admin": True,
        "store_manager": False,
        "warehouse_lead": False,
        "associate": False,
    },
]

ROLE_PERMISSIONS = {
    role: {row["key"] for row in ROLE_MATRIX if row.get(role)}
    for role in ROLES
}

DEMO_ACCOUNTS_HINT = [
    {"username": "admin", "password": "StyleAdmin@2025", "role": "Administrator", "store": "All Stores"},
    {"username": "manager.nyc", "password": "StoreMgr@2025", "role": "Store Manager", "store": "SoHo Flagship (SL-NYC)"},
    {"username": "warehouse.hub", "password": "Warehouse@2025", "role": "Warehouse Lead", "store": "Central Hub (SL-HUB)"},
    {"username": "associate.atx", "password": "Associate@2025", "role": "Sales Associate", "store": "South Congress (SL-ATX)"},
]


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    try:
        if SECRET_KEY_PATH.exists():
            existing = SECRET_KEY_PATH.read_text(encoding="utf-8").strip()
            if len(existing) >= 32:
                return existing
        generated = secrets.token_hex(32)
        SECRET_KEY_PATH.write_text(generated, encoding="utf-8")
        return generated
    except OSError:
        return secrets.token_hex(32)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _days_ago(days: int, hours: int = 0) -> str:
    dt = datetime.now(timezone.utc) - timedelta(days=days, hours=hours)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _days_from_now(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


def _to_decimal_safe(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        return Decimal(str(round(value, 2)))
    if isinstance(value, list):
        return [_to_decimal_safe(v) for v in value]
    if isinstance(value, dict):
        return {k: _to_decimal_safe(v) for k, v in value.items()}
    return value


def _from_decimal(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value % 1 == 0 else float(value)
    if isinstance(value, list):
        return [_from_decimal(v) for v in value]
    if isinstance(value, dict):
        return {k: _from_decimal(v) for k, v in value.items()}
    return value


def _csv_safe(value: Any) -> str:
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _stock_status(quantity: int, threshold: int) -> str:
    if quantity <= 0:
        return "out_of_stock"
    if quantity <= threshold:
        return "low_stock"
    return "in_stock"


def _public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "user_id": user.get("user_id"),
        "username": user.get("username"),
        "email": user.get("email"),
        "full_name": user.get("full_name"),
        "role": user.get("role"),
        "role_label": ROLE_LABELS.get(user.get("role", ""), user.get("role", "")),
        "assigned_store_id": user.get("assigned_store_id") or "",
        "status": user.get("status", "active"),
        "created_at": user.get("created_at"),
        "last_login": user.get("last_login"),
    }


def _validate_sku(sku: str) -> bool:
    return bool(re.match(r"^[A-Z0-9][A-Z0-9\-_]{2,29}$", sku))


def _validate_store_id(store_id: str) -> bool:
    return bool(re.match(r"^[A-Z0-9][A-Z0-9\-]{2,19}$", store_id))


def _validate_email(email: str) -> bool:
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email))


# ---------------------------------------------------------------------------
# Realistic Domain Seed Data (StyleLane Multi-Store Apparel Retail)
# ---------------------------------------------------------------------------

def build_seed_data() -> dict[str, list[dict[str, Any]]]:
    stores = [
        {
            "store_id": "SL-HUB",
            "name": "StyleLane Central Hub",
            "code": "HUB-01",
            "city": "Newark",
            "state": "NJ",
            "type": "warehouse",
            "manager_name": "Priya Nair",
            "contact_email": "hub-ops@stylelane.example",
            "capacity_units": 12000,
            "status": "active",
            "created_at": _days_ago(180),
        },
        {
            "store_id": "SL-NYC",
            "name": "SoHo Flagship",
            "code": "NYC-01",
            "city": "New York",
            "state": "NY",
            "type": "flagship",
            "manager_name": "Marcus Chen",
            "contact_email": "soho@stylelane.example",
            "capacity_units": 2400,
            "status": "active",
            "created_at": _days_ago(170),
        },
        {
            "store_id": "SL-ATX",
            "name": "South Congress Studio",
            "code": "ATX-02",
            "city": "Austin",
            "state": "TX",
            "type": "retail",
            "manager_name": "Camila Ortega",
            "contact_email": "austin@stylelane.example",
            "capacity_units": 1400,
            "status": "active",
            "created_at": _days_ago(150),
        },
        {
            "store_id": "SL-CHI",
            "name": "Magnificent Mile Loft",
            "code": "CHI-03",
            "city": "Chicago",
            "state": "IL",
            "type": "retail",
            "manager_name": "Devon Patel",
            "contact_email": "chicago@stylelane.example",
            "capacity_units": 1800,
            "status": "active",
            "created_at": _days_ago(135),
        },
        {
            "store_id": "SL-LAX",
            "name": "Melrose Boutique",
            "code": "LAX-04",
            "city": "Los Angeles",
            "state": "CA",
            "type": "flagship",
            "manager_name": "Sora Takahashi",
            "contact_email": "melrose@stylelane.example",
            "capacity_units": 2100,
            "status": "active",
            "created_at": _days_ago(120),
        },
    ]

    users = [
        {
            "user_id": "USR-ADMIN01",
            "username": "admin",
            "email": "elena.vance@stylelane.example",
            "password_hash": generate_password_hash("StyleAdmin@2025"),
            "full_name": "Elena Vance",
            "role": "admin",
            "assigned_store_id": "ALL",
            "status": "active",
            "created_at": _days_ago(180),
            "last_login": _days_ago(0, 2),
        },
        {
            "user_id": "USR-MGRNYC1",
            "username": "manager.nyc",
            "email": "marcus.chen@stylelane.example",
            "password_hash": generate_password_hash("StoreMgr@2025"),
            "full_name": "Marcus Chen",
            "role": "store_manager",
            "assigned_store_id": "SL-NYC",
            "status": "active",
            "created_at": _days_ago(165),
            "last_login": _days_ago(0, 5),
        },
        {
            "user_id": "USR-WHHUB01",
            "username": "warehouse.hub",
            "email": "priya.nair@stylelane.example",
            "password_hash": generate_password_hash("Warehouse@2025"),
            "full_name": "Priya Nair",
            "role": "warehouse_lead",
            "assigned_store_id": "SL-HUB",
            "status": "active",
            "created_at": _days_ago(160),
            "last_login": _days_ago(1, 1),
        },
        {
            "user_id": "USR-ASCATX1",
            "username": "associate.atx",
            "email": "jordan.brooks@stylelane.example",
            "password_hash": generate_password_hash("Associate@2025"),
            "full_name": "Jordan Brooks",
            "role": "associate",
            "assigned_store_id": "SL-ATX",
            "status": "active",
            "created_at": _days_ago(95),
            "last_login": _days_ago(1, 6),
        },
        {
            "user_id": "USR-MGRCHI1",
            "username": "manager.chi",
            "email": "devon.patel@stylelane.example",
            "password_hash": generate_password_hash("StoreMgr@2025"),
            "full_name": "Devon Patel",
            "role": "store_manager",
            "assigned_store_id": "SL-CHI",
            "status": "active",
            "created_at": _days_ago(130),
            "last_login": _days_ago(2, 3),
        },
    ]

    catalog = [
        ("SL-OUT-101", "Belted Wool Trench Coat", "Outerwear", "StyleLane Atelier", "M", "Camel", 289.0, 118.0, "NorthStar Mills"),
        ("SL-OUT-104", "Quilted Studio Puffer", "Outerwear", "Lane Active", "L", "Obsidian", 198.0, 82.0, "NordicTex Supply"),
        ("SL-DRS-202", "Bias-Cut Silk Midi Dress", "Dresses", "StyleLane Atelier", "S", "Terracotta", 215.0, 86.0, "LoomCraft Italy"),
        ("SL-DRS-209", "Pleated Linen Wrap Dress", "Dresses", "Sunward Co.", "M", "Ivory", 148.0, 58.0, "Coastal Weave"),
        ("SL-KNT-301", "Merino Rib Crewneck", "Knitwear", "KnitHouse", "M", "Heather Gray", 128.0, 49.0, "Highland Knits"),
        ("SL-KNT-305", "Cashmere Relaxed Cardigan", "Knitwear", "StyleLane Atelier", "S", "Oatmeal", 245.0, 102.0, "Highland Knits"),
        ("SL-DEN-401", "High-Rise Straight Jean", "Denim", "Lane Denim", "28", "Vintage Indigo", 118.0, 44.0, "Pacific Denim Co."),
        ("SL-DEN-408", "Selvedge Relaxed Taper", "Denim", "Lane Denim", "32", "Washed Black", 142.0, 54.0, "Pacific Denim Co."),
        ("SL-FTW-502", "Suede Chelsea Ankle Boot", "Footwear", "Verona Studio", "9", "Espresso", 225.0, 96.0, "Verona Leatherworks"),
        ("SL-FTW-511", "Minimalist Court Sneaker", "Footwear", "Lane Active", "8", "Chalk White", 136.0, 52.0, "MetroSole Group"),
        ("SL-ACC-601", "Structured Leather Tote", "Accessories", "StyleLane Atelier", "OS", "Cognac", 260.0, 108.0, "Verona Leatherworks"),
        ("SL-ACC-607", "Brushed Wool Fringe Scarf", "Accessories", "KnitHouse", "OS", "Forest Sage", 78.0, 26.0, "NorthStar Mills"),
    ]

    # (store_id, sku, qty, threshold, max_cap, restocked_days_ago)
    stock_plan = [
        # Central Hub (SL-HUB)
        ("SL-HUB", "SL-OUT-101", 210, 40, 400, 5),
        ("SL-HUB", "SL-OUT-104", 185, 40, 350, 8),
        ("SL-HUB", "SL-DRS-202", 95, 35, 300, 11),
        ("SL-HUB", "SL-DRS-209", 160, 35, 300, 4),
        ("SL-HUB", "SL-KNT-301", 240, 50, 450, 3),
        ("SL-HUB", "SL-KNT-305", 64, 35, 220, 12),
        ("SL-HUB", "SL-DEN-401", 310, 60, 500, 2),
        ("SL-HUB", "SL-DEN-408", 225, 50, 400, 6),
        ("SL-HUB", "SL-FTW-502", 78, 30, 220, 9),
        ("SL-HUB", "SL-FTW-511", 190, 45, 350, 4),
        ("SL-HUB", "SL-ACC-601", 52, 25, 180, 14),
        ("SL-HUB", "SL-ACC-607", 145, 30, 300, 7),
        # SoHo Flagship (SL-NYC)
        ("SL-NYC", "SL-OUT-101", 22, 10, 60, 4),
        ("SL-NYC", "SL-OUT-104", 6, 10, 50, 16),   # low
        ("SL-NYC", "SL-DRS-202", 0, 8, 45, 24),    # out of stock
        ("SL-NYC", "SL-DRS-209", 19, 8, 45, 6),
        ("SL-NYC", "SL-KNT-301", 31, 12, 75, 5),
        ("SL-NYC", "SL-KNT-305", 5, 8, 35, 18),    # low
        ("SL-NYC", "SL-DEN-401", 28, 12, 70, 3),
        ("SL-NYC", "SL-FTW-502", 14, 6, 35, 7),
        ("SL-NYC", "SL-ACC-601", 4, 6, 25, 19),    # low
        # South Congress Studio (SL-ATX)
        ("SL-ATX", "SL-DRS-202", 14, 6, 35, 5),
        ("SL-ATX", "SL-DRS-209", 3, 8, 40, 20),    # low
        ("SL-ATX", "SL-KNT-301", 18, 8, 45, 8),
        ("SL-ATX", "SL-DEN-401", 24, 10, 55, 6),
        ("SL-ATX", "SL-DEN-408", 0, 8, 40, 25),    # out of stock
        ("SL-ATX", "SL-FTW-511", 16, 8, 40, 9),
        ("SL-ATX", "SL-ACC-607", 21, 8, 50, 4),
        # Magnificent Mile Loft (SL-CHI)
        ("SL-CHI", "SL-OUT-101", 7, 10, 50, 15),   # low
        ("SL-CHI", "SL-OUT-104", 26, 10, 55, 3),
        ("SL-CHI", "SL-KNT-301", 27, 12, 60, 5),
        ("SL-CHI", "SL-KNT-305", 0, 8, 35, 21),    # out of stock
        ("SL-CHI", "SL-DEN-408", 18, 8, 45, 7),
        ("SL-CHI", "SL-FTW-502", 5, 8, 30, 17),    # low
        ("SL-CHI", "SL-ACC-607", 29, 10, 60, 4),
        # Melrose Boutique (SL-LAX)
        ("SL-LAX", "SL-DRS-202", 17, 8, 45, 5),
        ("SL-LAX", "SL-DRS-209", 24, 8, 50, 3),
        ("SL-LAX", "SL-KNT-305", 11, 6, 35, 9),
        ("SL-LAX", "SL-DEN-401", 20, 10, 60, 6),
        ("SL-LAX", "SL-FTW-511", 6, 10, 45, 16),   # low
        ("SL-LAX", "SL-ACC-601", 13, 6, 30, 7),
    ]

    catalog_map = {item[0]: item for item in catalog}
    inventory = []
    for store_id, sku, qty, thresh, max_cap, restocked_days in stock_plan:
        _, name, category, brand, size, color, price, cost, supplier = catalog_map[sku]
        inventory.append(
            {
                "store_id": store_id,
                "sku": sku,
                "product_name": name,
                "category": category,
                "brand": brand,
                "size": size,
                "color": color,
                "unit_price": price,
                "cost_price": cost,
                "quantity": qty,
                "reorder_threshold": thresh,
                "max_capacity": max_cap,
                "supplier": supplier,
                "last_restocked_at": _days_ago(restocked_days),
                "updated_at": _days_ago(max(0, restocked_days - 2), 3),
            }
        )

    shipments = [
        {
            "shipment_id": "SHP-202501",
            "tracking_number": "1ZSL90014420",
            "origin_store_id": "SL-HUB",
            "destination_store_id": "SL-NYC",
            "carrier": "UPS Priority",
            "status": "in_transit",
            "priority": "urgent",
            "items": [
                {"sku": "SL-DRS-202", "product_name": "Bias-Cut Silk Midi Dress", "quantity": 24},
                {"sku": "SL-OUT-104", "product_name": "Quilted Studio Puffer", "quantity": 18},
            ],
            "expected_date": _days_from_now(1),
            "dispatched_at": _days_ago(1, 4),
            "delivered_at": None,
            "notes": "Urgent weekend replenish for SoHo flagship stockout.",
            "created_by": "Marcus Chen",
            "created_at": _days_ago(2),
            "updated_at": _days_ago(1, 4),
        },
        {
            "shipment_id": "SHP-202502",
            "tracking_number": "FDX77310984",
            "origin_store_id": "SL-HUB",
            "destination_store_id": "SL-CHI",
            "carrier": "FedEx Ground",
            "status": "packed",
            "priority": "express",
            "items": [
                {"sku": "SL-KNT-305", "product_name": "Cashmere Relaxed Cardigan", "quantity": 20},
                {"sku": "SL-OUT-101", "product_name": "Belted Wool Trench Coat", "quantity": 16},
            ],
            "expected_date": _days_from_now(2),
            "dispatched_at": None,
            "delivered_at": None,
            "notes": "Cold-front outerwear & knitwear replenish.",
            "created_by": "Priya Nair",
            "created_at": _days_ago(1, 6),
            "updated_at": _days_ago(0, 8),
        },
        {
            "shipment_id": "SHP-202503",
            "tracking_number": "FDX88102315",
            "origin_store_id": "SL-HUB",
            "destination_store_id": "SL-ATX",
            "carrier": "FedEx Ground",
            "status": "pending",
            "priority": "standard",
            "items": [
                {"sku": "SL-DEN-408", "product_name": "Selvedge Relaxed Taper", "quantity": 25},
                {"sku": "SL-DRS-209", "product_name": "Pleated Linen Wrap Dress", "quantity": 15},
            ],
            "expected_date": _days_from_now(4),
            "dispatched_at": None,
            "delivered_at": None,
            "notes": "Austin restock queued for morning wave pick.",
            "created_by": "Elena Vance",
            "created_at": _days_ago(0, 5),
            "updated_at": _days_ago(0, 5),
        },
        {
            "shipment_id": "SHP-202504",
            "tracking_number": "DHL44190822",
            "origin_store_id": "SL-HUB",
            "destination_store_id": "SL-LAX",
            "carrier": "DHL Express",
            "status": "delivered",
            "priority": "express",
            "items": [
                {"sku": "SL-DRS-202", "product_name": "Bias-Cut Silk Midi Dress", "quantity": 15},
                {"sku": "SL-ACC-601", "product_name": "Structured Leather Tote", "quantity": 10},
            ],
            "expected_date": _days_ago(2)[:10],
            "dispatched_at": _days_ago(4),
            "delivered_at": _days_ago(2, 2),
            "notes": "Signed at Melrose receiving dock.",
            "created_by": "Priya Nair",
            "created_at": _days_ago(5),
            "updated_at": _days_ago(2, 2),
        },
        {
            "shipment_id": "SHP-202505",
            "tracking_number": "1ZSL90014511",
            "origin_store_id": "SL-LAX",
            "destination_store_id": "SL-NYC",
            "carrier": "UPS Air",
            "status": "in_transit",
            "priority": "express",
            "items": [
                {"sku": "SL-ACC-601", "product_name": "Structured Leather Tote", "quantity": 5},
            ],
            "expected_date": _days_from_now(1),
            "dispatched_at": _days_ago(0, 14),
            "delivered_at": None,
            "notes": "Inter-store transfer to balance flagship display.",
            "created_by": "Elena Vance",
            "created_at": _days_ago(1),
            "updated_at": _days_ago(0, 14),
        },
    ]

    alerts = []
    # Seed matching alerts for every out-of-stock / low-stock SKU
    seed_alert_items = [item for item in inventory if item["quantity"] <= item["reorder_threshold"]]
    for idx, item in enumerate(seed_alert_items, start=1):
        is_oos = item["quantity"] == 0
        alerts.append(
            {
                "alert_id": f"ALT-SEED{idx:03d}",
                "store_id": item["store_id"],
                "sku": item["sku"],
                "product_name": item["product_name"],
                "alert_type": "out_of_stock" if is_oos else "low_stock",
                "severity": "critical" if is_oos else "warning",
                "message": (
                    f"CRITICAL: {item['product_name']} ({item['sku']}) is OUT OF STOCK at {item['store_id']}."
                    if is_oos
                    else f"Low stock warning: {item['product_name']} ({item['sku']}) at {item['store_id']} has {item['quantity']} units (threshold: {item['reorder_threshold']})."
                ),
                "current_qty": item["quantity"],
                "threshold": item["reorder_threshold"],
                "status": "acknowledged" if idx == 4 else "open",
                "sns_status": "simulated",
                "sns_message_id": f"sim-sns-{uuid.uuid4().hex[:12]}",
                "topic_arn": SNS_TOPIC_ARN or "arn:aws:sns:us-east-1:000000000000:stylelane-stock-alerts-demo",
                "created_at": _days_ago(0, idx * 2),
                "resolved_at": None,
                "acknowledged_by": "Marcus Chen" if idx == 4 else None,
            }
        )

    # Also add a shipment notification entry so SNS log reflects multi-event coverage
    alerts.append(
        {
            "alert_id": "ALT-SHP001",
            "store_id": "SL-NYC",
            "sku": "MULTI-SKU",
            "product_name": "Shipment SHP-202501",
            "alert_type": "shipment_update",
            "severity": "info",
            "message": "Shipment SHP-202501 (SL-HUB → SL-NYC, UPS Priority) dispatched and is now IN TRANSIT. ETA: "
            + _days_from_now(1),
            "current_qty": 42,
            "threshold": 0,
            "status": "resolved",
            "sns_status": "simulated",
            "sns_message_id": f"sim-sns-{uuid.uuid4().hex[:12]}",
            "topic_arn": SNS_TOPIC_ARN or "arn:aws:sns:us-east-1:000000000000:stylelane-stock-alerts-demo",
            "created_at": _days_ago(1, 4),
            "resolved_at": _days_ago(1, 4),
            "acknowledged_by": "Priya Nair",
        }
    )

    audit_logs = [
        {
            "log_id": "AUD-0001",
            "actor_user_id": "USR-ADMIN01",
            "actor_name": "Elena Vance",
            "actor_role": "admin",
            "action": "SYSTEM_INITIALIZED",
            "resource_type": "system",
            "resource_id": "STYLELANE",
            "details": "Seeded multi-store retail inventory, RBAC accounts, shipments, and simulated SNS alert pipeline.",
            "ip_address": "127.0.0.1",
            "created_at": _days_ago(5),
        },
        {
            "log_id": "AUD-0002",
            "actor_user_id": "USR-MGRNYC1",
            "actor_name": "Marcus Chen",
            "actor_role": "store_manager",
            "action": "SHIPMENT_CREATED",
            "resource_type": "shipment",
            "resource_id": "SHP-202501",
            "details": "Requested urgent replenishment from SL-HUB to SL-NYC (2 SKUs, 42 units).",
            "ip_address": "127.0.0.1",
            "created_at": _days_ago(2),
        },
        {
            "log_id": "AUD-0003",
            "actor_user_id": "USR-WHHUB01",
            "actor_name": "Priya Nair",
            "actor_role": "warehouse_lead",
            "action": "SHIPMENT_STATUS_UPDATED",
            "resource_type": "shipment",
            "resource_id": "SHP-202501",
            "details": "Transitioned SHP-202501 from packed to in_transit via UPS Priority.",
            "ip_address": "127.0.0.1",
            "created_at": _days_ago(1, 4),
        },
        {
            "log_id": "AUD-0004",
            "actor_user_id": "USR-WHHUB01",
            "actor_name": "Priya Nair",
            "actor_role": "warehouse_lead",
            "action": "SHIPMENT_DELIVERED",
            "resource_type": "shipment",
            "resource_id": "SHP-202504",
            "details": "Confirmed delivery of SHP-202504 at SL-LAX and incremented destination inventory.",
            "ip_address": "127.0.0.1",
            "created_at": _days_ago(2, 2),
        },
    ]

    return {
        "stores": stores,
        "users": users,
        "inventory": inventory,
        "shipments": shipments,
        "alerts": alerts,
        "audit": audit_logs,
    }


# ---------------------------------------------------------------------------
# Dual-Mode Persistence & Notification Layer (AWS DynamoDB/SNS vs Local JSON)
# ---------------------------------------------------------------------------

class StyleLaneStore:
    """Thread-safe abstraction over Amazon DynamoDB/SNS and local JSON demo mode."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.mode = "demo"
        self.mode_reason = "Local demo mode selected."
        self.dynamodb = None
        self.sns = None
        self.tables: dict[str, Any] = {}
        self.aws_table_status: dict[str, str] = {}
        self._initialize_backend()

    def _initialize_backend(self) -> None:
        if APP_MODE_REQUESTED == "demo":
            self.mode = "demo"
            self.mode_reason = "Configured explicitly with STYLELANE_MODE=demo."
            self._ensure_demo_file()
            return

        # Attempt AWS initialization using Boto3's default credential chain
        try:
            session_aws = boto3.Session(region_name=AWS_REGION)
            creds = session_aws.get_credentials()
            if creds is None:
                if APP_MODE_REQUESTED == "aws":
                    self.mode = "aws"
                    self.mode_reason = (
                        "STYLELANE_MODE=aws is set, but no IAM credentials or EC2 instance profile "
                        "were detected by Boto3's default credential provider chain."
                    )
                    logger.error(self.mode_reason)
                    return
                self.mode = "demo"
                self.mode_reason = (
                    "No AWS credentials / IAM instance profile detected; running in Local Demo Mode "
                    "with persistent storage at instance/demo_data.json."
                )
                logger.info(self.mode_reason)
                self._ensure_demo_file()
                return

            ddb_resource = session_aws.resource("dynamodb", region_name=AWS_REGION)
            ddb_client = session_aws.client("dynamodb", region_name=AWS_REGION)
            sns_client = session_aws.client("sns", region_name=AWS_REGION)

            # Verify access to configured DynamoDB tables
            missing_or_inaccessible = []
            status_map = {}
            for key, tname in TABLE_NAMES.items():
                try:
                    resp = ddb_client.describe_table(TableName=tname)
                    status_map[key] = resp["Table"]["TableStatus"]
                except ClientError as exc:
                    code = exc.response.get("Error", {}).get("Code", "Unknown")
                    status_map[key] = f"ERROR:{code}"
                    missing_or_inaccessible.append(f"{tname} ({code})")

            self.aws_table_status = status_map

            if missing_or_inaccessible and APP_MODE_REQUESTED == "auto":
                self.mode = "demo"
                self.mode_reason = (
                    "AWS credentials found, but DynamoDB tables are not ready: "
                    + ", ".join(missing_or_inaccessible)
                    + ". Running in Local Demo Mode."
                )
                logger.warning(self.mode_reason)
                self._ensure_demo_file()
                return

            self.mode = "aws"
            self.dynamodb = ddb_resource
            self.sns = sns_client
            self.tables = {k: ddb_resource.Table(v) for k, v in TABLE_NAMES.items()}
            self.mode_reason = (
                "Connected to Amazon DynamoDB and Amazon SNS using Boto3 IAM credential chain."
                if not missing_or_inaccessible
                else "AWS mode active with table warnings: " + ", ".join(missing_or_inaccessible)
            )
            logger.info("StyleLane AWS mode initialized in region %s.", AWS_REGION)
            if not missing_or_inaccessible:
                self._ensure_aws_seed_admin()

        except (NoCredentialsError, EndpointConnectionError, BotoCoreError, ClientError) as exc:
            if APP_MODE_REQUESTED == "aws":
                self.mode = "aws"
                self.mode_reason = f"AWS mode failed to initialize: {exc}"
                logger.error(self.mode_reason)
            else:
                self.mode = "demo"
                self.mode_reason = f"AWS unavailable ({type(exc).__name__}); running in Local Demo Mode."
                logger.warning(self.mode_reason)
                self._ensure_demo_file()

    def _ensure_aws_seed_admin(self) -> None:
        """Seed initial demo admin & baseline catalog only if users table is completely empty."""
        try:
            resp = self.tables["users"].scan(Limit=1)
            if resp.get("Items"):
                return
            seed = build_seed_data()
            for col in ("stores", "users", "inventory", "shipments", "alerts", "audit"):
                table = self.tables[col]
                for item in seed[col]:
                    table.put_item(Item=_to_decimal_safe(item))
            logger.info("Seeded initial StyleLane data into empty DynamoDB tables.")
        except Exception as exc:
            logger.warning("Skipping initial AWS seed: %s", exc)

    def _ensure_demo_file(self) -> None:
        with self._lock:
            if not DEMO_DATA_PATH.exists():
                self._write_demo(build_seed_data())
                logger.info("Created local demo database at %s", DEMO_DATA_PATH)
                return
            try:
                data = self._read_demo()
                required_keys = {"stores", "users", "inventory", "shipments", "alerts", "audit"}
                if not required_keys.issubset(data.keys()):
                    seed = build_seed_data()
                    for k in required_keys:
                        data.setdefault(k, seed[k])
                    self._write_demo(data)
            except (json.JSONDecodeError, OSError):
                logger.warning("Corrupted demo_data.json detected; recreating clean seed data.")
                self._write_demo(build_seed_data())

    def _read_demo(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            if not DEMO_DATA_PATH.exists():
                seed = build_seed_data()
                self._write_demo(seed)
                return seed
            with DEMO_DATA_PATH.open("r", encoding="utf-8") as f:
                return json.load(f)

    def _write_demo(self, data: dict[str, list[dict[str, Any]]]) -> None:
        with self._lock:
            tmp_path = DEMO_DATA_PATH.with_suffix(".json.tmp")
            with tmp_path.open("w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            os.replace(tmp_path, DEMO_DATA_PATH)

    def _assert_aws_ready(self) -> None:
        if self.mode == "aws" and not self.tables:
            raise RuntimeError(self.mode_reason)

    # --- Generic Collection Operations ---

    def _ddb_scan_all(self, table_key: str) -> list[dict[str, Any]]:
        self._assert_aws_ready()
        table = self.tables[table_key]
        items: list[dict[str, Any]] = []
        kwargs: dict[str, Any] = {}
        while True:
            resp = table.scan(**kwargs)
            items.extend(_from_decimal(resp.get("Items", [])))
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
            kwargs["ExclusiveStartKey"] = last_key
        return items

    def list_items(self, collection: str) -> list[dict[str, Any]]:
        if self.mode == "aws":
            return self._ddb_scan_all(collection)
        return list(self._read_demo().get(collection, []))

    # --- Users ---

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            self._assert_aws_ready()
            resp = self.tables["users"].get_item(Key={"user_id": user_id})
            item = resp.get("Item")
            return _from_decimal(item) if item else None
        for u in self._read_demo()["users"]:
            if u["user_id"] == user_id:
                return dict(u)
        return None

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        uname = username.strip().lower()
        for u in self.list_items("users"):
            if u.get("username", "").lower() == uname:
                return u
        return None

    def save_user(self, user: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["users"].put_item(Item=_to_decimal_safe(user))
            return user
        with self._lock:
            data = self._read_demo()
            users = data["users"]
            for idx, existing in enumerate(users):
                if existing["user_id"] == user["user_id"]:
                    users[idx] = user
                    break
            else:
                users.append(user)
            self._write_demo(data)
        return user

    def delete_user(self, user_id: str) -> bool:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["users"].delete_item(Key={"user_id": user_id})
            return True
        with self._lock:
            data = self._read_demo()
            before = len(data["users"])
            data["users"] = [u for u in data["users"] if u["user_id"] != user_id]
            if len(data["users"]) == before:
                return False
            self._write_demo(data)
            return True

    # --- Stores ---

    def get_store(self, store_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            self._assert_aws_ready()
            resp = self.tables["stores"].get_item(Key={"store_id": store_id})
            item = resp.get("Item")
            return _from_decimal(item) if item else None
        for s in self._read_demo()["stores"]:
            if s["store_id"] == store_id:
                return dict(s)
        return None

    def save_store(self, store: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["stores"].put_item(Item=_to_decimal_safe(store))
            return store
        with self._lock:
            data = self._read_demo()
            stores = data["stores"]
            for idx, existing in enumerate(stores):
                if existing["store_id"] == store["store_id"]:
                    stores[idx] = store
                    break
            else:
                stores.append(store)
            self._write_demo(data)
        return store

    def delete_store(self, store_id: str) -> bool:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["stores"].delete_item(Key={"store_id": store_id})
            return True
        with self._lock:
            data = self._read_demo()
            before = len(data["stores"])
            data["stores"] = [s for s in data["stores"] if s["store_id"] != store_id]
            if len(data["stores"]) == before:
                return False
            self._write_demo(data)
            return True

    # --- Inventory (Composite Key: store_id + sku) ---

    def get_inventory_item(self, store_id: str, sku: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            self._assert_aws_ready()
            resp = self.tables["inventory"].get_item(Key={"store_id": store_id, "sku": sku})
            item = resp.get("Item")
            return _from_decimal(item) if item else None
        for item in self._read_demo()["inventory"]:
            if item["store_id"] == store_id and item["sku"] == sku:
                return dict(item)
        return None

    def list_inventory_by_store(self, store_id: str) -> list[dict[str, Any]]:
        if self.mode == "aws":
            self._assert_aws_ready()
            resp = self.tables["inventory"].query(
                KeyConditionExpression=Key("store_id").eq(store_id)
            )
            return _from_decimal(resp.get("Items", []))
        return [dict(i) for i in self._read_demo()["inventory"] if i["store_id"] == store_id]

    def save_inventory_item(self, item: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["inventory"].put_item(Item=_to_decimal_safe(item))
            return item
        with self._lock:
            data = self._read_demo()
            inv = data["inventory"]
            for idx, existing in enumerate(inv):
                if existing["store_id"] == item["store_id"] and existing["sku"] == item["sku"]:
                    inv[idx] = item
                    break
            else:
                inv.append(item)
            self._write_demo(data)
        return item

    def delete_inventory_item(self, store_id: str, sku: str) -> bool:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["inventory"].delete_item(Key={"store_id": store_id, "sku": sku})
            return True
        with self._lock:
            data = self._read_demo()
            before = len(data["inventory"])
            data["inventory"] = [
                i for i in data["inventory"] if not (i["store_id"] == store_id and i["sku"] == sku)
            ]
            if len(data["inventory"]) == before:
                return False
            self._write_demo(data)
            return True

    # --- Shipments ---

    def get_shipment(self, shipment_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            self._assert_aws_ready()
            resp = self.tables["shipments"].get_item(Key={"shipment_id": shipment_id})
            item = resp.get("Item")
            return _from_decimal(item) if item else None
        for shp in self._read_demo()["shipments"]:
            if shp["shipment_id"] == shipment_id:
                return dict(shp)
        return None

    def save_shipment(self, shipment: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["shipments"].put_item(Item=_to_decimal_safe(shipment))
            return shipment
        with self._lock:
            data = self._read_demo()
            shipments = data["shipments"]
            for idx, existing in enumerate(shipments):
                if existing["shipment_id"] == shipment["shipment_id"]:
                    shipments[idx] = shipment
                    break
            else:
                shipments.insert(0, shipment)
            self._write_demo(data)
        return shipment

    def delete_shipment(self, shipment_id: str) -> bool:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["shipments"].delete_item(Key={"shipment_id": shipment_id})
            return True
        with self._lock:
            data = self._read_demo()
            before = len(data["shipments"])
            data["shipments"] = [s for s in data["shipments"] if s["shipment_id"] != shipment_id]
            if len(data["shipments"]) == before:
                return False
            self._write_demo(data)
            return True

    # --- Alerts & SNS Delivery Log ---

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            self._assert_aws_ready()
            resp = self.tables["alerts"].get_item(Key={"alert_id": alert_id})
            item = resp.get("Item")
            return _from_decimal(item) if item else None
        for a in self._read_demo()["alerts"]:
            if a["alert_id"] == alert_id:
                return dict(a)
        return None

    def save_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self._assert_aws_ready()
            self.tables["alerts"].put_item(Item=_to_decimal_safe(alert))
            return alert
        with self._lock:
            data = self._read_demo()
            alerts = data["alerts"]
            for idx, existing in enumerate(alerts):
                if existing["alert_id"] == alert["alert_id"]:
                    alerts[idx] = alert
                    break
            else:
                alerts.insert(0, alert)
            self._write_demo(data)
        return alert

    # --- Audit Log ---

    def append_audit(
        self,
        actor: dict[str, Any] | None,
        action: str,
        resource_type: str,
        resource_id: str,
        details: str,
    ) -> dict[str, Any]:
        entry = {
            "log_id": _new_id("AUD"),
            "actor_user_id": actor["user_id"] if actor else "SYSTEM",
            "actor_name": actor["full_name"] if actor else "System",
            "actor_role": actor["role"] if actor else "system",
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
            "ip_address": request.remote_addr if request else "127.0.0.1",
            "created_at": _utc_now(),
        }
        if self.mode == "aws":
            try:
                self._assert_aws_ready()
                self.tables["audit"].put_item(Item=entry)
            except Exception as exc:
                logger.warning("Failed to write audit log to DynamoDB: %s", exc)
            return entry
        with self._lock:
            data = self._read_demo()
            data["audit"].insert(0, entry)
            data["audit"] = data["audit"][:500]
            self._write_demo(data)
        return entry

    # --- Amazon SNS Publish / Local Simulation ---

    def publish_sns(
        self,
        subject: str,
        message: str,
        severity: str = "info",
        event_type: str = "STOCK_ALERT",
    ) -> dict[str, str]:
        safe_subject = (subject or "StyleLane Inventory Alert")[:95]
        topic_arn = SNS_TOPIC_ARN or f"arn:aws:sns:{AWS_REGION}:000000000000:stylelane-stock-alerts-demo"

        if self.mode == "aws" and self.sns and SNS_TOPIC_ARN:
            try:
                resp = self.sns.publish(
                    TopicArn=SNS_TOPIC_ARN,
                    Subject=safe_subject,
                    Message=message,
                    MessageAttributes={
                        "severity": {"DataType": "String", "StringValue": severity},
                        "event_type": {"DataType": "String", "StringValue": event_type},
                    },
                )
                msg_id = resp.get("MessageId", "")
                logger.info("Published SNS notification %s (%s)", msg_id, safe_subject)
                return {
                    "sns_status": "published",
                    "sns_message_id": msg_id,
                    "topic_arn": SNS_TOPIC_ARN,
                }
            except (ClientError, BotoCoreError) as exc:
                logger.error("SNS publish failed: %s", exc)
                return {
                    "sns_status": "failed",
                    "sns_message_id": f"err-{uuid.uuid4().hex[:8]}",
                    "topic_arn": SNS_TOPIC_ARN,
                    "error": str(exc),
                }

        # Local simulation (or AWS mode without SNS_TOPIC_ARN configured)
        sim_id = f"sim-sns-{uuid.uuid4().hex[:12]}"
        logger.info("[SNS SIMULATED] %s | %s | %s", safe_subject, event_type, message)
        return {
            "sns_status": "simulated",
            "sns_message_id": sim_id,
            "topic_arn": topic_arn,
        }

    # --- Diagnostics ---

    def system_diagnostics(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "requested_mode": APP_MODE_REQUESTED,
            "mode_reason": self.mode_reason,
            "aws_region": AWS_REGION,
            "sns_configured": bool(SNS_TOPIC_ARN),
            "sns_topic_arn": SNS_TOPIC_ARN or "(not configured — local simulation active)",
            "tables": TABLE_NAMES,
            "aws_table_status": self.aws_table_status,
            "demo_data_file": str(DEMO_DATA_PATH.relative_to(BASE_DIR)).replace("\\", "/"),
            "auth_provider": "IAM Role / Default Boto3 Credential Chain" if self.mode == "aws" else "Local Demo Mode (No AWS keys required)",
        }


# ---------------------------------------------------------------------------
# Flask Application Setup
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.config["SECRET_KEY"] = _load_or_create_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB request limit

store = StyleLaneStore()


# ---------------------------------------------------------------------------
# Auth & RBAC Helpers
# ---------------------------------------------------------------------------

def current_user() -> dict[str, Any] | None:
    if hasattr(g, "_current_user"):
        return g._current_user
    uid = session.get("user_id")
    if not uid:
        g._current_user = None
        return None
    user = store.get_user_by_id(uid)
    if not user or user.get("status") != "active":
        session.clear()
        g._current_user = None
        return None
    g._current_user = user
    return user


def has_permission(user: dict[str, Any] | None, permission: str) -> bool:
    if not user:
        return False
    return permission in ROLE_PERMISSIONS.get(user.get("role", ""), set())


def can_access_store_write(user: dict[str, Any], store_id: str) -> bool:
    role = user.get("role")
    if role == "admin":
        return True
    assigned = user.get("assigned_store_id", "")
    if assigned in ("", "ALL"):
        return True
    return assigned == store_id


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"error": "Authentication required. Please sign in."}), 401
        return fn(*args, **kwargs)
    return wrapper


def require_permission(permission: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify({"error": "Authentication required. Please sign in."}), 401
            if not has_permission(user, permission):
                return jsonify({
                    "error": f"Forbidden: '{ROLE_LABELS.get(user.get('role', ''), user.get('role'))}' role lacks permission '{permission}'."
                }), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def require_page_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login_page", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_template_globals():
    user = current_user()
    return {
        "current_user": _public_user(user) if user else None,
        "app_mode": store.mode,
        "aws_region": AWS_REGION,
        "role_labels": ROLE_LABELS,
        "categories": CATEGORIES,
        "user_permissions": sorted(ROLE_PERMISSIONS.get(user["role"], set())) if user else [],
    }


@app.after_request
def add_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# ---------------------------------------------------------------------------
# Alert Evaluation Helper
# ---------------------------------------------------------------------------

def evaluate_stock_alert(
    item: dict[str, Any],
    previous_qty: int | None,
    actor: dict[str, Any] | None = None,
    force_emit: bool = False,
) -> dict[str, Any] | None:
    """Create/resolve stock alerts and publish SNS notifications on threshold crossings."""
    store_id = item["store_id"]
    sku = item["sku"]
    product_name = item["product_name"]
    qty = int(item["quantity"])
    threshold = int(item["reorder_threshold"])
    alerts = store.list_items("alerts")

    open_stock_alerts = [
        a for a in alerts
        if a.get("store_id") == store_id
        and a.get("sku") == sku
        and a.get("alert_type") in ("low_stock", "out_of_stock")
        and a.get("status") in ("open", "acknowledged")
    ]

    # Auto-resolve when replenished above threshold
    if qty > threshold:
        for existing in open_stock_alerts:
            existing["status"] = "resolved"
            existing["resolved_at"] = _utc_now()
            existing["current_qty"] = qty
            store.save_alert(existing)
        return None

    alert_type = "out_of_stock" if qty <= 0 else "low_stock"
    severity = "critical" if qty <= 0 else "warning"

    # Avoid duplicate spam if identical open alert already exists (unless forced scan)
    same_open = [a for a in open_stock_alerts if a.get("alert_type") == alert_type]
    if same_open and not force_emit:
        existing = same_open[0]
        existing["current_qty"] = qty
        existing["threshold"] = threshold
        store.save_alert(existing)
        return existing

    # Close opposite severity alert (e.g., low_stock upgraded to out_of_stock)
    for existing in open_stock_alerts:
        if existing.get("alert_type") != alert_type:
            existing["status"] = "resolved"
            existing["resolved_at"] = _utc_now()
            store.save_alert(existing)

    store_obj = store.get_store(store_id)
    store_label = f"{store_obj['name']} ({store_id})" if store_obj else store_id

    if alert_type == "out_of_stock":
        subject = f"[CRITICAL] StyleLane Out of Stock: {sku} @ {store_id}"
        message = (
            f"CRITICAL STOCKOUT ALERT\n"
            f"Store: {store_label}\n"
            f"SKU: {sku} — {product_name}\n"
            f"Current Quantity: 0 units (Previous: {previous_qty if previous_qty is not None else 'N/A'})\n"
            f"Reorder Threshold: {threshold} units\n"
            f"Action Required: Dispatch immediate restock shipment from SL-HUB."
        )
    else:
        subject = f"[LOW STOCK] StyleLane Restock Alert: {sku} @ {store_id}"
        message = (
            f"LOW STOCK ALERT\n"
            f"Store: {store_label}\n"
            f"SKU: {sku} — {product_name}\n"
            f"Current Quantity: {qty} units (Threshold: {threshold} units)\n"
            f"Action Suggested: Schedule replenishment shipment before stockout."
        )

    sns_result = store.publish_sns(
        subject=subject,
        message=message,
        severity=severity,
        event_type=alert_type.upper(),
    )

    alert = {
        "alert_id": _new_id("ALT"),
        "store_id": store_id,
        "sku": sku,
        "product_name": product_name,
        "alert_type": alert_type,
        "severity": severity,
        "message": (
            f"CRITICAL: {product_name} ({sku}) is OUT OF STOCK at {store_id}."
            if alert_type == "out_of_stock"
            else f"Low stock warning: {product_name} ({sku}) at {store_id} has {qty} units (threshold: {threshold})."
        ),
        "current_qty": qty,
        "threshold": threshold,
        "status": "open",
        "sns_status": sns_result["sns_status"],
        "sns_message_id": sns_result["sns_message_id"],
        "topic_arn": sns_result["topic_arn"],
        "created_at": _utc_now(),
        "resolved_at": None,
        "acknowledged_by": None,
    }
    store.save_alert(alert)
    if actor:
        store.append_audit(
            actor,
            f"SNS_{alert_type.upper()}",
            "alert",
            alert["alert_id"],
            f"Dispatched {sns_result['sns_status']} SNS alert for {sku} @ {store_id} (qty={qty}).",
        )
    return alert


def build_dashboard_summary() -> dict[str, Any]:
    stores = store.list_items("stores")
    inventory = store.list_items("inventory")
    shipments = store.list_items("shipments")
    alerts = store.list_items("alerts")

    store_map = {s["store_id"]: s for s in stores}
    total_units = sum(int(i.get("quantity", 0)) for i in inventory)
    total_value = round(sum(float(i.get("quantity", 0)) * float(i.get("unit_price", 0)) for i in inventory), 2)
    low_stock_items = [i for i in inventory if 0 < int(i.get("quantity", 0)) <= int(i.get("reorder_threshold", 0))]
    out_of_stock_items = [i for i in inventory if int(i.get("quantity", 0)) <= 0]
    in_stock_items = [i for i in inventory if int(i.get("quantity", 0)) > int(i.get("reorder_threshold", 0))]
    active_shipments = [s for s in shipments if s.get("status") in ("pending", "packed", "in_transit")]
    open_alerts = [a for a in alerts if a.get("status") == "open"]

    # Per-store health aggregation
    store_health = []
    for s in sorted(stores, key=lambda x: (0 if x.get("type") == "warehouse" else 1, x["store_id"])):
        sid = s["store_id"]
        s_inv = [i for i in inventory if i["store_id"] == sid]
        s_units = sum(int(i.get("quantity", 0)) for i in s_inv)
        s_value = round(sum(float(i.get("quantity", 0)) * float(i.get("unit_price", 0)) for i in s_inv), 2)
        s_low = sum(1 for i in s_inv if 0 < int(i.get("quantity", 0)) <= int(i.get("reorder_threshold", 0)))
        s_oos = sum(1 for i in s_inv if int(i.get("quantity", 0)) <= 0)
        cap = max(1, int(s.get("capacity_units", 1000)))
        util = min(100, round((s_units / cap) * 100, 1))
        store_health.append(
            {
                "store_id": sid,
                "name": s["name"],
                "code": s.get("code", sid),
                "city": s.get("city", ""),
                "state": s.get("state", ""),
                "type": s.get("type", "retail"),
                "manager_name": s.get("manager_name", ""),
                "sku_count": len(s_inv),
                "total_units": s_units,
                "inventory_value": s_value,
                "low_stock_count": s_low,
                "out_of_stock_count": s_oos,
                "capacity_units": cap,
                "utilization_pct": util,
            }
        )

    # Category breakdown
    category_map: dict[str, dict[str, Any]] = {}
    for item in inventory:
        cat = item.get("category", "Other")
        bucket = category_map.setdefault(cat, {"category": cat, "units": 0, "value": 0.0, "skus": 0})
        qty = int(item.get("quantity", 0))
        bucket["units"] += qty
        bucket["value"] = round(bucket["value"] + qty * float(item.get("unit_price", 0)), 2)
        bucket["skus"] += 1

    # Shipment pipeline counts
    shipment_counts = {st: 0 for st in SHIPMENT_STATUSES}
    for s in shipments:
        st = s.get("status", "pending")
        shipment_counts[st] = shipment_counts.get(st, 0) + 1

    # Top restock attention items
    attention_items = sorted(
        out_of_stock_items + low_stock_items,
        key=lambda x: (int(x.get("quantity", 0)), -int(x.get("reorder_threshold", 0))),
    )[:8]
    for it in attention_items:
        it = dict(it)
    attention_enriched = [
        {
            "store_id": i["store_id"],
            "store_name": store_map.get(i["store_id"], {}).get("name", i["store_id"]),
            "sku": i["sku"],
            "product_name": i["product_name"],
            "category": i["category"],
            "quantity": int(i["quantity"]),
            "reorder_threshold": int(i["reorder_threshold"]),
            "status": _stock_status(int(i["quantity"]), int(i["reorder_threshold"])),
        }
        for i in attention_items
    ]

    recent_alerts = sorted(alerts, key=lambda a: a.get("created_at", ""), reverse=True)[:6]
    recent_shipments = sorted(shipments, key=lambda s: s.get("updated_at", ""), reverse=True)[:5]
    for sh in recent_shipments:
        sh["origin_name"] = store_map.get(sh["origin_store_id"], {}).get("name", sh["origin_store_id"])
        sh["destination_name"] = store_map.get(sh["destination_store_id"], {}).get("name", sh["destination_store_id"])

    return {
        "mode": store.mode,
        "kpis": {
            "total_stores": len(stores),
            "total_skus": len(inventory),
            "unique_skus": len({i["sku"] for i in inventory}),
            "total_units": total_units,
            "inventory_value": total_value,
            "in_stock_count": len(in_stock_items),
            "low_stock_count": len(low_stock_items),
            "out_of_stock_count": len(out_of_stock_items),
            "active_shipments": len(active_shipments),
            "open_alerts": len(open_alerts),
        },
        "store_health": store_health,
        "category_breakdown": sorted(category_map.values(), key=lambda c: c["units"], reverse=True),
        "shipment_pipeline": shipment_counts,
        "attention_items": attention_enriched,
        "recent_alerts": recent_alerts,
        "recent_shipments": recent_shipments,
    }


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(HTTPException)
def handle_http_exception(exc: HTTPException):
    if request.path.startswith("/api/"):
        return jsonify({"error": exc.description or exc.name}), exc.code
    return render_template("login.html", error_message=exc.description, show_demo_hints=(store.mode == "demo")), exc.code


@app.errorhandler(Exception)
def handle_unexpected_exception(exc: Exception):
    logger.exception("Unhandled error on %s: %s", request.path, exc)
    if request.path.startswith("/api/"):
        if isinstance(exc, (ClientError, BotoCoreError)):
            return jsonify({"error": f"AWS service error: {exc}"}), 502
        return jsonify({"error": "An internal server error occurred."}), 500
    return render_template("login.html", error_message="Unexpected server error.", show_demo_hints=(store.mode == "demo")), 500


# ---------------------------------------------------------------------------
# Frontend Page Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Homepage always returns HTTP 200 with live multi-store retail overview."""
    summary = build_dashboard_summary()
    return render_template("index.html", page="dashboard", summary=summary)


@app.route("/login")
def login_page():
    if current_user():
        return redirect(url_for("index"))
    return render_template("login.html", page="login", show_demo_hints=(store.mode == "demo"), demo_accounts=DEMO_ACCOUNTS_HINT)


@app.route("/inventory")
@require_page_auth
def inventory_page():
    return render_template("inventory.html", page="inventory")


@app.route("/shipments")
@require_page_auth
def shipments_page():
    return render_template("shipments.html", page="shipments")


@app.route("/stores")
@require_page_auth
def stores_page():
    return render_template("stores.html", page="stores")


@app.route("/alerts")
@require_page_auth
def alerts_page():
    return render_template("alerts.html", page="alerts")


@app.route("/admin")
@require_page_auth
def admin_page():
    user = current_user()
    if not has_permission(user, "admin_manage"):
        return render_template(
            "admin.html",
            page="admin",
            access_denied=True,
            diagnostics=store.system_diagnostics(),
            role_matrix=ROLE_MATRIX,
        ), 403
    return render_template(
        "admin.html",
        page="admin",
        access_denied=False,
        diagnostics=store.system_diagnostics(),
        role_matrix=ROLE_MATRIX,
    )


# ---------------------------------------------------------------------------
# REST API — Health, System & Auth
# ---------------------------------------------------------------------------

@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({
        "status": "ok",
        "application": "StyleLane Inventory Management Cloud Application",
        "mode": store.mode,
        "timestamp": _utc_now(),
    })


@app.route("/api/system/status", methods=["GET"])
def api_system_status():
    diag = store.system_diagnostics()
    # Redact internal paths for unauthenticated callers
    if not current_user():
        return jsonify({
            "mode": diag["mode"],
            "aws_region": diag["aws_region"],
            "sns_configured": diag["sns_configured"],
            "auth_provider": diag["auth_provider"],
        })
    return jsonify(diag)


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    user = store.get_user_by_username(username)
    if not user or not check_password_hash(user.get("password_hash", ""), password):
        return jsonify({"error": "Invalid username or password."}), 401

    if user.get("status") != "active":
        return jsonify({"error": "This account has been deactivated. Contact an administrator."}), 403

    session.clear()
    session["user_id"] = user["user_id"]
    user["last_login"] = _utc_now()
    store.save_user(user)
    store.append_audit(user, "USER_LOGIN", "user", user["user_id"], f"Signed in as {user['role']}.")

    return jsonify({
        "message": f"Welcome back, {user['full_name']}.",
        "user": _public_user(user),
        "permissions": sorted(ROLE_PERMISSIONS.get(user["role"], set())),
    })


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    user = current_user()
    if user:
        store.append_audit(user, "USER_LOGOUT", "user", user["user_id"], "Signed out.")
    session.clear()
    return jsonify({"message": "Signed out successfully."})


@app.route("/api/auth/me", methods=["GET"])
def api_me():
    user = current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None, "mode": store.mode}), 200
    return jsonify({
        "authenticated": True,
        "user": _public_user(user),
        "permissions": sorted(ROLE_PERMISSIONS.get(user["role"], set())),
        "mode": store.mode,
    })


@app.route("/api/dashboard/summary", methods=["GET"])
def api_dashboard_summary():
    return jsonify(build_dashboard_summary())


# ---------------------------------------------------------------------------
# REST API — Stores & Warehouses
# ---------------------------------------------------------------------------

@app.route("/api/stores", methods=["GET"])
@require_auth
def api_list_stores():
    stores = store.list_items("stores")
    inventory = store.list_items("inventory")
    enriched = []
    for s in sorted(stores, key=lambda x: (0 if x.get("type") == "warehouse" else 1, x["store_id"])):
        sid = s["store_id"]
        s_inv = [i for i in inventory if i["store_id"] == sid]
        total_units = sum(int(i.get("quantity", 0)) for i in s_inv)
        value = round(sum(float(i.get("quantity", 0)) * float(i.get("unit_price", 0)) for i in s_inv), 2)
        low_count = sum(1 for i in s_inv if 0 < int(i.get("quantity", 0)) <= int(i.get("reorder_threshold", 0)))
        oos_count = sum(1 for i in s_inv if int(i.get("quantity", 0)) <= 0)
        cap = max(1, int(s.get("capacity_units", 1000)))
        item = dict(s)
        item.update({
            "sku_count": len(s_inv),
            "total_units": total_units,
            "inventory_value": value,
            "low_stock_count": low_count,
            "out_of_stock_count": oos_count,
            "utilization_pct": min(100, round((total_units / cap) * 100, 1)),
        })
        enriched.append(item)
    return jsonify({"stores": enriched})


@app.route("/api/stores/<store_id>", methods=["GET"])
@require_auth
def api_get_store(store_id: str):
    s = store.get_store(store_id.upper())
    if not s:
        return jsonify({"error": f"Store '{store_id}' not found."}), 404
    items = store.list_inventory_by_store(store_id.upper())
    return jsonify({"store": s, "inventory_count": len(items)})


@app.route("/api/stores", methods=["POST"])
@require_permission("store_manage")
def api_create_store():
    payload = request.get_json(silent=True) or {}
    store_id = str(payload.get("store_id", "")).strip().upper()
    name = str(payload.get("name", "")).strip()
    city = str(payload.get("city", "")).strip()
    state = str(payload.get("state", "")).strip().upper()
    store_type = str(payload.get("type", "retail")).strip().lower()
    manager_name = str(payload.get("manager_name", "")).strip()
    contact_email = str(payload.get("contact_email", "")).strip()
    code = str(payload.get("code", "")).strip().upper() or store_id

    if not _validate_store_id(store_id):
        return jsonify({"error": "Store ID must be 3-20 characters (uppercase letters, digits, hyphens)."}), 400
    if not name or not city or not state:
        return jsonify({"error": "Name, city, and state are required."}), 400
    if store_type not in STORE_TYPES:
        return jsonify({"error": f"Store type must be one of: {', '.join(STORE_TYPES)}."}), 400
    if contact_email and not _validate_email(contact_email):
        return jsonify({"error": "Please provide a valid contact email."}), 400
    try:
        capacity = int(payload.get("capacity_units", 1500))
        if capacity <= 0 or capacity > 500000:
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"error": "Capacity units must be a positive integer."}), 400

    if store.get_store(store_id):
        return jsonify({"error": f"Store '{store_id}' already exists."}), 409

    record = {
        "store_id": store_id,
        "name": name,
        "code": code,
        "city": city,
        "state": state,
        "type": store_type,
        "manager_name": manager_name or "Unassigned",
        "contact_email": contact_email,
        "capacity_units": capacity,
        "status": "active",
        "created_at": _utc_now(),
    }
    store.save_store(record)
    store.append_audit(current_user(), "STORE_CREATED", "store", store_id, f"Created {store_type} location '{name}' in {city}, {state}.")
    return jsonify({"message": "Store created successfully.", "store": record}), 201


@app.route("/api/stores/<store_id>", methods=["PUT"])
@require_permission("store_manage")
def api_update_store(store_id: str):
    sid = store_id.upper()
    existing = store.get_store(sid)
    if not existing:
        return jsonify({"error": f"Store '{sid}' not found."}), 404

    payload = request.get_json(silent=True) or {}
    if "name" in payload:
        name = str(payload["name"]).strip()
        if not name:
            return jsonify({"error": "Store name cannot be empty."}), 400
        existing["name"] = name
    for field in ("city", "manager_name", "code"):
        if field in payload:
            existing[field] = str(payload[field]).strip()
    if "state" in payload:
        existing["state"] = str(payload["state"]).strip().upper()
    if "type" in payload:
        st = str(payload["type"]).strip().lower()
        if st not in STORE_TYPES:
            return jsonify({"error": f"Invalid store type: {st}"}), 400
        existing["type"] = st
    if "contact_email" in payload:
        email = str(payload["contact_email"]).strip()
        if email and not _validate_email(email):
            return jsonify({"error": "Invalid contact email."}), 400
        existing["contact_email"] = email
    if "capacity_units" in payload:
        try:
            cap = int(payload["capacity_units"])
            if cap <= 0:
                raise ValueError()
            existing["capacity_units"] = cap
        except (TypeError, ValueError):
            return jsonify({"error": "Capacity must be a positive integer."}), 400
    if "status" in payload and payload["status"] in ("active", "inactive"):
        existing["status"] = payload["status"]

    store.save_store(existing)
    store.append_audit(current_user(), "STORE_UPDATED", "store", sid, f"Updated store details for {existing['name']}.")
    return jsonify({"message": "Store updated successfully.", "store": existing})


@app.route("/api/stores/<store_id>", methods=["DELETE"])
@require_permission("store_manage")
def api_delete_store(store_id: str):
    sid = store_id.upper()
    existing = store.get_store(sid)
    if not existing:
        return jsonify({"error": f"Store '{sid}' not found."}), 404
    inv = store.list_inventory_by_store(sid)
    if inv:
        return jsonify({"error": f"Cannot delete store '{sid}' while {len(inv)} SKU record(s) still exist there. Remove or transfer inventory first."}), 409
    store.delete_store(sid)
    store.append_audit(current_user(), "STORE_DELETED", "store", sid, f"Removed store '{existing['name']}'.")
    return jsonify({"message": f"Store '{sid}' deleted."})


# ---------------------------------------------------------------------------
# REST API — Multi-Store Inventory & Catalog
# ---------------------------------------------------------------------------

@app.route("/api/inventory", methods=["GET"])
@require_auth
def api_list_inventory():
    store_filter = request.args.get("store_id", "").strip().upper()
    category_filter = request.args.get("category", "").strip()
    status_filter = request.args.get("status", "").strip().lower()
    search_q = request.args.get("q", "").strip().lower()

    stores = {s["store_id"]: s for s in store.list_items("stores")}
    items = store.list_inventory_by_store(store_filter) if store_filter else store.list_items("inventory")

    results = []
    for raw in items:
        item = dict(raw)
        qty = int(item.get("quantity", 0))
        thresh = int(item.get("reorder_threshold", 0))
        item["quantity"] = qty
        item["reorder_threshold"] = thresh
        item["stock_status"] = _stock_status(qty, thresh)
        item["store_name"] = stores.get(item["store_id"], {}).get("name", item["store_id"])
        item["stock_value"] = round(qty * float(item.get("unit_price", 0)), 2)

        if category_filter and item.get("category", "").lower() != category_filter.lower():
            continue
        if status_filter and item["stock_status"] != status_filter:
            continue
        if search_q:
            haystack = " ".join([
                item.get("sku", ""),
                item.get("product_name", ""),
                item.get("brand", ""),
                item.get("color", ""),
                item.get("store_id", ""),
                item.get("supplier", ""),
            ]).lower()
            if search_q not in haystack:
                continue
        results.append(item)

    results.sort(key=lambda x: (
        0 if x["stock_status"] == "out_of_stock" else 1 if x["stock_status"] == "low_stock" else 2,
        x["store_id"],
        x["sku"],
    ))
    return jsonify({"items": results, "count": len(results)})


@app.route("/api/inventory/export", methods=["GET"])
@require_auth
def api_export_inventory_csv():
    store_filter = request.args.get("store_id", "").strip().upper()
    items = store.list_inventory_by_store(store_filter) if store_filter else store.list_items("inventory")

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "store_id", "sku", "product_name", "category", "brand", "size", "color",
        "quantity", "reorder_threshold", "status", "unit_price", "cost_price", "supplier", "updated_at",
    ])
    for item in sorted(items, key=lambda x: (x["store_id"], x["sku"])):
        qty = int(item.get("quantity", 0))
        thresh = int(item.get("reorder_threshold", 0))
        writer.writerow([
            _csv_safe(item.get("store_id")),
            _csv_safe(item.get("sku")),
            _csv_safe(item.get("product_name")),
            _csv_safe(item.get("category")),
            _csv_safe(item.get("brand")),
            _csv_safe(item.get("size")),
            _csv_safe(item.get("color")),
            qty,
            thresh,
            _stock_status(qty, thresh),
            item.get("unit_price", 0),
            item.get("cost_price", 0),
            _csv_safe(item.get("supplier")),
            _csv_safe(item.get("updated_at")),
        ])

    store.append_audit(current_user(), "INVENTORY_EXPORTED", "inventory", store_filter or "ALL", f"Exported {len(items)} SKU records to CSV.")
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=stylelane_inventory_export.csv"},
    )


@app.route("/api/inventory/<store_id>/<sku>", methods=["GET"])
@require_auth
def api_get_inventory_item(store_id: str, sku: str):
    item = store.get_inventory_item(store_id.upper(), sku.upper())
    if not item:
        return jsonify({"error": f"SKU '{sku}' at store '{store_id}' not found."}), 404
    item["stock_status"] = _stock_status(int(item["quantity"]), int(item["reorder_threshold"]))
    return jsonify({"item": item})


@app.route("/api/inventory", methods=["POST"])
@require_permission("inventory_crud")
def api_create_inventory_item():
    user = current_user()
    payload = request.get_json(silent=True) or {}
    store_id = str(payload.get("store_id", "")).strip().upper()
    sku = str(payload.get("sku", "")).strip().upper()
    product_name = str(payload.get("product_name", "")).strip()
    category = str(payload.get("category", "")).strip()
    brand = str(payload.get("brand", "StyleLane Atelier")).strip()
    size = str(payload.get("size", "OS")).strip().upper()
    color = str(payload.get("color", "Neutral")).strip()
    supplier = str(payload.get("supplier", "Internal Supply")).strip()

    if not store.get_store(store_id):
        return jsonify({"error": f"Store '{store_id}' does not exist."}), 400
    if not can_access_store_write(user, store_id):
        return jsonify({"error": f"Forbidden: your account is scoped to store '{user['assigned_store_id']}'."}), 403
    if not _validate_sku(sku):
        return jsonify({"error": "SKU must be 3-30 characters (uppercase letters, numbers, hyphens, underscores)."}), 400
    if not product_name:
        return jsonify({"error": "Product name is required."}), 400
    if category not in CATEGORIES:
        return jsonify({"error": f"Category must be one of: {', '.join(CATEGORIES)}."}), 400
    if store.get_inventory_item(store_id, sku):
        return jsonify({"error": f"SKU '{sku}' already exists in store '{store_id}'."}), 409

    try:
        quantity = int(payload.get("quantity", 0))
        reorder_threshold = int(payload.get("reorder_threshold", 10))
        max_capacity = int(payload.get("max_capacity", 100))
        unit_price = round(float(payload.get("unit_price", 0)), 2)
        cost_price = round(float(payload.get("cost_price", 0)), 2)
        if quantity < 0 or reorder_threshold < 0 or max_capacity <= 0 or unit_price < 0 or cost_price < 0:
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"error": "Numeric fields (quantity, threshold, max capacity, price, cost) must be valid non-negative numbers."}), 400

    now = _utc_now()
    item = {
        "store_id": store_id,
        "sku": sku,
        "product_name": product_name,
        "category": category,
        "brand": brand,
        "size": size,
        "color": color,
        "unit_price": unit_price,
        "cost_price": cost_price,
        "quantity": quantity,
        "reorder_threshold": reorder_threshold,
        "max_capacity": max_capacity,
        "supplier": supplier,
        "last_restocked_at": now if quantity > 0 else None,
        "updated_at": now,
    }
    store.save_inventory_item(item)
    store.append_audit(user, "SKU_CREATED", "inventory", f"{store_id}:{sku}", f"Added '{product_name}' ({quantity} units) to {store_id}.")
    alert = evaluate_stock_alert(item, previous_qty=None, actor=user)
    item["stock_status"] = _stock_status(quantity, reorder_threshold)
    return jsonify({"message": "SKU added to inventory.", "item": item, "alert_triggered": alert}), 201


@app.route("/api/inventory/<store_id>/<sku>", methods=["PUT"])
@require_permission("inventory_adjust")
def api_update_inventory_item(store_id: str, sku: str):
    user = current_user()
    sid, sk = store_id.upper(), sku.upper()
    if not can_access_store_write(user, sid):
        return jsonify({"error": f"Forbidden: your account is scoped to store '{user['assigned_store_id']}'."}), 403
    item = store.get_inventory_item(sid, sk)
    if not item:
        return jsonify({"error": f"SKU '{sk}' not found in '{sid}'."}), 404

    payload = request.get_json(silent=True) or {}
    prev_qty = int(item["quantity"])

    if "product_name" in payload and has_permission(user, "inventory_crud"):
        name = str(payload["product_name"]).strip()
        if not name:
            return jsonify({"error": "Product name cannot be empty."}), 400
        item["product_name"] = name
    if "category" in payload and has_permission(user, "inventory_crud"):
        cat = str(payload["category"]).strip()
        if cat not in CATEGORIES:
            return jsonify({"error": f"Invalid category: {cat}"}), 400
        item["category"] = cat
    for field in ("brand", "size", "color", "supplier"):
        if field in payload and has_permission(user, "inventory_crud"):
            item[field] = str(payload[field]).strip()
    try:
        if "unit_price" in payload and has_permission(user, "inventory_crud"):
            v = round(float(payload["unit_price"]), 2)
            if v < 0:
                raise ValueError()
            item["unit_price"] = v
        if "cost_price" in payload and has_permission(user, "inventory_crud"):
            v = round(float(payload["cost_price"]), 2)
            if v < 0:
                raise ValueError()
            item["cost_price"] = v
        if "reorder_threshold" in payload:
            v = int(payload["reorder_threshold"])
            if v < 0:
                raise ValueError()
            item["reorder_threshold"] = v
        if "max_capacity" in payload:
            v = int(payload["max_capacity"])
            if v <= 0:
                raise ValueError()
            item["max_capacity"] = v
        if "quantity" in payload:
            v = int(payload["quantity"])
            if v < 0:
                raise ValueError()
            item["quantity"] = v
            if v > prev_qty:
                item["last_restocked_at"] = _utc_now()
    except (TypeError, ValueError):
        return jsonify({"error": "Numeric fields must be valid non-negative values."}), 400

    item["updated_at"] = _utc_now()
    store.save_inventory_item(item)
    alert = evaluate_stock_alert(item, previous_qty=prev_qty, actor=user)
    store.append_audit(
        user,
        "SKU_UPDATED",
        "inventory",
        f"{sid}:{sk}",
        f"Updated {sk} at {sid} (qty: {prev_qty} → {item['quantity']}, threshold: {item['reorder_threshold']}).",
    )
    item["stock_status"] = _stock_status(int(item["quantity"]), int(item["reorder_threshold"]))
    return jsonify({"message": "Inventory record updated.", "item": item, "alert_triggered": alert})


@app.route("/api/inventory/<store_id>/<sku>/adjust", methods=["POST"])
@require_auth
def api_adjust_inventory(store_id: str, sku: str):
    """Adjust stock by delta. Associates can only record sales or report damage at their assigned store."""
    user = current_user()
    sid, sk = store_id.upper(), sku.upper()
    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason", "sale")).strip().lower()
    note = str(payload.get("note", "")).strip()

    if reason not in ADJUST_REASONS:
        return jsonify({"error": f"Reason must be one of: {', '.join(ADJUST_REASONS)}."}), 400

    # Enforce granular RBAC
    if reason in ("sale", "damage"):
        if not (has_permission(user, "inventory_sale") or has_permission(user, "inventory_adjust")):
            return jsonify({"error": "Forbidden: you cannot record stock adjustments."}), 403
    else:
        if not has_permission(user, "inventory_adjust"):
            return jsonify({"error": "Forbidden: only Managers, Warehouse Leads, or Admins can perform restocks or cycle counts."}), 403

    if not can_access_store_write(user, sid):
        return jsonify({"error": f"Forbidden: your account is scoped to store '{user['assigned_store_id']}'."}), 403

    item = store.get_inventory_item(sid, sk)
    if not item:
        return jsonify({"error": f"SKU '{sk}' not found at '{sid}'."}), 404

    try:
        delta = int(payload.get("delta", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "Adjustment quantity (delta) must be an integer."}), 400

    if delta == 0:
        return jsonify({"error": "Adjustment delta cannot be zero."}), 400

    # Normalize direction for convenience if user passed positive magnitude for sale/damage
    if reason in ("sale", "damage") and delta > 0:
        delta = -delta
    if reason in ("restock", "return") and delta < 0:
        delta = abs(delta)

    prev_qty = int(item["quantity"])
    new_qty = prev_qty + delta
    if new_qty < 0:
        return jsonify({"error": f"Insufficient stock: only {prev_qty} unit(s) available for {sk} at {sid}."}), 400

    item["quantity"] = new_qty
    item["updated_at"] = _utc_now()
    if delta > 0:
        item["last_restocked_at"] = _utc_now()
    store.save_inventory_item(item)

    alert = evaluate_stock_alert(item, previous_qty=prev_qty, actor=user)
    store.append_audit(
        user,
        f"STOCK_{reason.upper()}",
        "inventory",
        f"{sid}:{sk}",
        f"{reason.title()} ({delta:+d}): {prev_qty} → {new_qty} units. {note}".strip(),
    )

    item["stock_status"] = _stock_status(new_qty, int(item["reorder_threshold"]))
    msg = f"Stock updated ({prev_qty} → {new_qty} units)."
    if alert and alert.get("status") == "open":
        msg += f" SNS {alert['alert_type'].replace('_', ' ')} alert dispatched ({alert['sns_status']})."
    return jsonify({"message": msg, "item": item, "alert_triggered": alert})


@app.route("/api/inventory/<store_id>/<sku>", methods=["DELETE"])
@require_permission("inventory_crud")
def api_delete_inventory_item(store_id: str, sku: str):
    user = current_user()
    sid, sk = store_id.upper(), sku.upper()
    if not can_access_store_write(user, sid):
        return jsonify({"error": f"Forbidden: your account is scoped to store '{user['assigned_store_id']}'."}), 403
    item = store.get_inventory_item(sid, sk)
    if not item:
        return jsonify({"error": f"SKU '{sk}' not found at '{sid}'."}), 404
    store.delete_inventory_item(sid, sk)
    store.append_audit(user, "SKU_DELETED", "inventory", f"{sid}:{sk}", f"Removed '{item['product_name']}' from {sid}.")
    return jsonify({"message": f"SKU '{sk}' removed from {sid}."})


# ---------------------------------------------------------------------------
# REST API — Shipments & Inter-Store Transfers
# ---------------------------------------------------------------------------

@app.route("/api/shipments", methods=["GET"])
@require_auth
def api_list_shipments():
    status_filter = request.args.get("status", "").strip().lower()
    store_filter = request.args.get("store_id", "").strip().upper()
    stores = {s["store_id"]: s for s in store.list_items("stores")}
    shipments = store.list_items("shipments")

    results = []
    for raw in shipments:
        s = dict(raw)
        if status_filter and s.get("status") != status_filter:
            continue
        if store_filter and store_filter not in (s.get("origin_store_id"), s.get("destination_store_id")):
            continue
        s["origin_name"] = stores.get(s["origin_store_id"], {}).get("name", s["origin_store_id"])
        s["destination_name"] = stores.get(s["destination_store_id"], {}).get("name", s["destination_store_id"])
        s["total_units"] = sum(int(it.get("quantity", 0)) for it in s.get("items", []))
        results.append(s)

    results.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
    return jsonify({"shipments": results, "count": len(results)})


@app.route("/api/shipments/<shipment_id>", methods=["GET"])
@require_auth
def api_get_shipment(shipment_id: str):
    shp = store.get_shipment(shipment_id.upper())
    if not shp:
        return jsonify({"error": f"Shipment '{shipment_id}' not found."}), 404
    return jsonify({"shipment": shp})


@app.route("/api/shipments", methods=["POST"])
@require_permission("shipment_create")
def api_create_shipment():
    user = current_user()
    payload = request.get_json(silent=True) or {}
    origin = str(payload.get("origin_store_id", "SL-HUB")).strip().upper()
    destination = str(payload.get("destination_store_id", "")).strip().upper()
    carrier = str(payload.get("carrier", "UPS Priority")).strip()
    priority = str(payload.get("priority", "standard")).strip().lower()
    expected_date = str(payload.get("expected_date", _days_from_now(3))).strip()
    notes = str(payload.get("notes", "")).strip()
    raw_items = payload.get("items", [])

    if not store.get_store(origin):
        return jsonify({"error": f"Origin store '{origin}' not found."}), 400
    if not store.get_store(destination):
        return jsonify({"error": f"Destination store '{destination}' not found."}), 400
    if origin == destination:
        return jsonify({"error": "Origin and destination stores must be different."}), 400
    if priority not in SHIPMENT_PRIORITIES:
        return jsonify({"error": f"Priority must be one of: {', '.join(SHIPMENT_PRIORITIES)}."}), 400
    if not isinstance(raw_items, list) or not raw_items:
        return jsonify({"error": "At least one line item (SKU and quantity) is required."}), 400

    clean_items = []
    for entry in raw_items:
        sku = str(entry.get("sku", "")).strip().upper()
        try:
            qty = int(entry.get("quantity", 0))
        except (TypeError, ValueError):
            return jsonify({"error": f"Invalid quantity for SKU '{sku}'."}), 400
        if not sku or qty <= 0:
            return jsonify({"error": "Each shipment item needs a valid SKU and positive quantity."}), 400
        origin_item = store.get_inventory_item(origin, sku)
        dest_item = store.get_inventory_item(destination, sku)
        product_name = (
            entry.get("product_name")
            or (origin_item["product_name"] if origin_item else None)
            or (dest_item["product_name"] if dest_item else sku)
        )
        clean_items.append({"sku": sku, "product_name": product_name, "quantity": qty})

    now = _utc_now()
    shipment_id = _new_id("SHP")
    tracking = f"SL{uuid.uuid4().hex[:10].upper()}"
    shipment = {
        "shipment_id": shipment_id,
        "tracking_number": tracking,
        "origin_store_id": origin,
        "destination_store_id": destination,
        "carrier": carrier or "UPS Ground",
        "status": "pending",
        "priority": priority,
        "items": clean_items,
        "expected_date": expected_date,
        "dispatched_at": None,
        "delivered_at": None,
        "notes": notes,
        "created_by": user["full_name"],
        "created_at": now,
        "updated_at": now,
    }
    store.save_shipment(shipment)
    total_units = sum(i["quantity"] for i in clean_items)
    store.append_audit(
        user,
        "SHIPMENT_CREATED",
        "shipment",
        shipment_id,
        f"Created {priority} shipment {origin} → {destination} ({len(clean_items)} SKU(s), {total_units} units).",
    )
    return jsonify({"message": f"Shipment {shipment_id} created.", "shipment": shipment}), 201


@app.route("/api/shipments/<shipment_id>/status", methods=["POST"])
@require_auth
def api_update_shipment_status(shipment_id: str):
    user = current_user()
    sid = shipment_id.upper()
    shp = store.get_shipment(sid)
    if not shp:
        return jsonify({"error": f"Shipment '{sid}' not found."}), 404

    payload = request.get_json(silent=True) or {}
    new_status = str(payload.get("status", "")).strip().lower()
    old_status = shp["status"]

    if new_status not in SHIPMENT_STATUSES:
        return jsonify({"error": f"Invalid status '{new_status}'."}), 400
    if new_status not in SHIPMENT_TRANSITIONS.get(old_status, set()):
        return jsonify({"error": f"Cannot transition shipment from '{old_status}' to '{new_status}'."}), 400

    # Role-specific workflow permissions
    if new_status in ("packed", "in_transit") and not has_permission(user, "shipment_dispatch"):
        return jsonify({"error": "Forbidden: only Warehouse Leads or Admins can pack/dispatch shipments."}), 403
    if new_status == "delivered" and not has_permission(user, "shipment_receive"):
        return jsonify({"error": "Forbidden: only Store Managers, Warehouse Leads, or Admins can mark shipments delivered."}), 403
    if new_status == "cancelled" and user["role"] not in ("admin", "warehouse_lead", "store_manager"):
        return jsonify({"error": "Forbidden: you cannot cancel shipments."}), 403

    now = _utc_now()
    stock_notes = []

    # On dispatch (in_transit): deduct from origin store if SKU is tracked there
    if new_status == "in_transit" and not shp.get("dispatched_at"):
        origin_id = shp["origin_store_id"]
        # Validate first so partial deductions don't happen
        for entry in shp.get("items", []):
            origin_item = store.get_inventory_item(origin_id, entry["sku"])
            if origin_item and int(origin_item["quantity"]) < int(entry["quantity"]):
                return jsonify({
                    "error": f"Insufficient origin stock at {origin_id} for {entry['sku']}: have {origin_item['quantity']}, need {entry['quantity']}."
                }), 400
        for entry in shp.get("items", []):
            origin_item = store.get_inventory_item(origin_id, entry["sku"])
            if origin_item:
                prev = int(origin_item["quantity"])
                origin_item["quantity"] = prev - int(entry["quantity"])
                origin_item["updated_at"] = now
                store.save_inventory_item(origin_item)
                evaluate_stock_alert(origin_item, previous_qty=prev, actor=user)
                stock_notes.append(f"{origin_id}:{entry['sku']} -{entry['quantity']}")
        shp["dispatched_at"] = now

    # On delivery: auto-increment destination store inventory (creating SKU if absent)
    if new_status == "delivered":
        dest_id = shp["destination_store_id"]
        origin_id = shp["origin_store_id"]
        for entry in shp.get("items", []):
            dest_item = store.get_inventory_item(dest_id, entry["sku"])
            qty_add = int(entry["quantity"])
            if dest_item:
                prev = int(dest_item["quantity"])
                dest_item["quantity"] = prev + qty_add
                dest_item["last_restocked_at"] = now
                dest_item["updated_at"] = now
                store.save_inventory_item(dest_item)
                evaluate_stock_alert(dest_item, previous_qty=prev, actor=user)
                stock_notes.append(f"{dest_id}:{entry['sku']} +{qty_add}")
            else:
                origin_item = store.get_inventory_item(origin_id, entry["sku"]) or {}
                new_item = {
                    "store_id": dest_id,
                    "sku": entry["sku"],
                    "product_name": origin_item.get("product_name", entry.get("product_name", entry["sku"])),
                    "category": origin_item.get("category", "Accessories"),
                    "brand": origin_item.get("brand", "StyleLane Atelier"),
                    "size": origin_item.get("size", "OS"),
                    "color": origin_item.get("color", "Neutral"),
                    "unit_price": origin_item.get("unit_price", 0.0),
                    "cost_price": origin_item.get("cost_price", 0.0),
                    "quantity": qty_add,
                    "reorder_threshold": 8,
                    "max_capacity": 60,
                    "supplier": origin_item.get("supplier", "Internal Supply"),
                    "last_restocked_at": now,
                    "updated_at": now,
                }
                store.save_inventory_item(new_item)
                stock_notes.append(f"{dest_id}:{entry['sku']} +{qty_add} (new)")
        shp["delivered_at"] = now

    shp["status"] = new_status
    shp["updated_at"] = now
    store.save_shipment(shp)

    # Publish SNS notification on key shipment milestones
    sns_result = None
    if new_status in ("in_transit", "delivered"):
        subject = f"StyleLane Shipment {sid}: {new_status.replace('_', ' ').upper()}"
        body = (
            f"Shipment {sid} ({shp['origin_store_id']} → {shp['destination_store_id']})\n"
            f"Carrier: {shp['carrier']} | Tracking: {shp['tracking_number']}\n"
            f"Status: {new_status.replace('_', ' ').upper()}\n"
            f"Updated By: {user['full_name']} ({ROLE_LABELS.get(user['role'], user['role'])})\n"
            + (f"Inventory Updates: {', '.join(stock_notes)}" if stock_notes else "")
        )
        sns_result = store.publish_sns(subject=subject, message=body, severity="info", event_type=f"SHIPMENT_{new_status.upper()}")
        store.save_alert({
            "alert_id": _new_id("ALT"),
            "store_id": shp["destination_store_id"],
            "sku": shp["items"][0]["sku"] if len(shp["items"]) == 1 else "MULTI-SKU",
            "product_name": f"Shipment {sid}",
            "alert_type": "shipment_update",
            "severity": "info",
            "message": f"Shipment {sid} ({shp['origin_store_id']} → {shp['destination_store_id']}) is now {new_status.replace('_', ' ').upper()}."
            + (f" Stock updated: {', '.join(stock_notes)}." if stock_notes else ""),
            "current_qty": sum(int(i["quantity"]) for i in shp["items"]),
            "threshold": 0,
            "status": "resolved",
            "sns_status": sns_result["sns_status"],
            "sns_message_id": sns_result["sns_message_id"],
            "topic_arn": sns_result["topic_arn"],
            "created_at": now,
            "resolved_at": now,
            "acknowledged_by": user["full_name"],
        })

    store.append_audit(
        user,
        f"SHIPMENT_{new_status.upper()}",
        "shipment",
        sid,
        f"Transitioned {sid} from {old_status} to {new_status}. " + (", ".join(stock_notes) if stock_notes else ""),
    )
    return jsonify({
        "message": f"Shipment {sid} updated to {new_status.replace('_', ' ')}.",
        "shipment": shp,
        "stock_updates": stock_notes,
        "sns": sns_result,
    })


@app.route("/api/shipments/<shipment_id>", methods=["DELETE"])
@require_permission("admin_manage")
def api_delete_shipment(shipment_id: str):
    sid = shipment_id.upper()
    shp = store.get_shipment(sid)
    if not shp:
        return jsonify({"error": f"Shipment '{sid}' not found."}), 404
    if shp["status"] == "in_transit":
        return jsonify({"error": "Cannot delete an in-transit shipment. Cancel or deliver it first."}), 409
    store.delete_shipment(sid)
    store.append_audit(current_user(), "SHIPMENT_DELETED", "shipment", sid, f"Deleted shipment {sid}.")
    return jsonify({"message": f"Shipment {sid} deleted."})


# ---------------------------------------------------------------------------
# REST API — Alerts & Amazon SNS Notifications
# ---------------------------------------------------------------------------

@app.route("/api/alerts", methods=["GET"])
@require_auth
def api_list_alerts():
    status_filter = request.args.get("status", "").strip().lower()
    severity_filter = request.args.get("severity", "").strip().lower()
    type_filter = request.args.get("type", "").strip().lower()

    alerts = store.list_items("alerts")
    results = []
    for a in alerts:
        if status_filter and a.get("status") != status_filter:
            continue
        if severity_filter and a.get("severity") != severity_filter:
            continue
        if type_filter and a.get("alert_type") != type_filter:
            continue
        results.append(a)
    results.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return jsonify({"alerts": results, "count": len(results), "mode": store.mode})


@app.route("/api/alerts/<alert_id>/acknowledge", methods=["POST"])
@require_permission("alert_acknowledge")
def api_acknowledge_alert(alert_id: str):
    user = current_user()
    alert = store.get_alert(alert_id)
    if not alert:
        return jsonify({"error": f"Alert '{alert_id}' not found."}), 404
    if alert.get("status") == "resolved":
        return jsonify({"error": "Alert is already resolved."}), 400
    alert["status"] = "acknowledged"
    alert["acknowledged_by"] = user["full_name"]
    store.save_alert(alert)
    store.append_audit(user, "ALERT_ACKNOWLEDGED", "alert", alert_id, f"Acknowledged alert for {alert.get('sku')} @ {alert.get('store_id')}.")
    return jsonify({"message": "Alert acknowledged.", "alert": alert})


@app.route("/api/alerts/<alert_id>/resolve", methods=["POST"])
@require_permission("alert_broadcast")
def api_resolve_alert(alert_id: str):
    user = current_user()
    alert = store.get_alert(alert_id)
    if not alert:
        return jsonify({"error": f"Alert '{alert_id}' not found."}), 404
    alert["status"] = "resolved"
    alert["resolved_at"] = _utc_now()
    alert["acknowledged_by"] = alert.get("acknowledged_by") or user["full_name"]
    store.save_alert(alert)
    store.append_audit(user, "ALERT_RESOLVED", "alert", alert_id, f"Resolved alert for {alert.get('sku')} @ {alert.get('store_id')}.")
    return jsonify({"message": "Alert resolved.", "alert": alert})


@app.route("/api/alerts/broadcast", methods=["POST"])
@require_permission("alert_broadcast")
def api_broadcast_alert():
    user = current_user()
    payload = request.get_json(silent=True) or {}
    subject = str(payload.get("subject", "")).strip()
    message = str(payload.get("message", "")).strip()
    severity = str(payload.get("severity", "info")).strip().lower()
    store_id = str(payload.get("store_id", "ALL")).strip().upper() or "ALL"

    if not subject or not message:
        return jsonify({"error": "Subject and message are required."}), 400
    if severity not in ("info", "warning", "critical"):
        return jsonify({"error": "Severity must be info, warning, or critical."}), 400

    full_body = f"{message}\n\n— Sent by {user['full_name']} ({ROLE_LABELS.get(user['role'], user['role'])})\nTarget Store: {store_id}"
    sns_result = store.publish_sns(subject=f"StyleLane: {subject}", message=full_body, severity=severity, event_type="MANUAL_BROADCAST")

    alert = {
        "alert_id": _new_id("ALT"),
        "store_id": store_id,
        "sku": "BROADCAST",
        "product_name": subject,
        "alert_type": "system_broadcast",
        "severity": severity,
        "message": message,
        "current_qty": 0,
        "threshold": 0,
        "status": "open" if severity != "info" else "resolved",
        "sns_status": sns_result["sns_status"],
        "sns_message_id": sns_result["sns_message_id"],
        "topic_arn": sns_result["topic_arn"],
        "created_at": _utc_now(),
        "resolved_at": _utc_now() if severity == "info" else None,
        "acknowledged_by": user["full_name"],
    }
    store.save_alert(alert)
    store.append_audit(user, "SNS_BROADCAST", "alert", alert["alert_id"], f"Published {sns_result['sns_status']} SNS broadcast: '{subject}'.")
    return jsonify({
        "message": f"Notification dispatched ({sns_result['sns_status'].upper()}).",
        "alert": alert,
        "sns": sns_result,
    }), 201


@app.route("/api/alerts/scan", methods=["POST"])
@require_permission("alert_broadcast")
def api_scan_low_stock():
    """Scan all stores for low/out-of-stock SKUs and dispatch SNS notifications."""
    user = current_user()
    inventory = store.list_items("inventory")
    flagged = [i for i in inventory if int(i.get("quantity", 0)) <= int(i.get("reorder_threshold", 0))]
    created = []
    for item in flagged:
        a = evaluate_stock_alert(item, previous_qty=int(item["quantity"]), actor=user, force_emit=True)
        if a:
            created.append(a)
    store.append_audit(
        user,
        "STOCK_SCAN_TRIGGERED",
        "alert",
        "ALL",
        f"Ran automated stock scan: {len(flagged)} SKU(s) below threshold, {len(created)} SNS notification(s) dispatched.",
    )
    return jsonify({
        "message": f"Scan complete: {len(flagged)} low/out-of-stock SKU(s) found; {len(created)} SNS alert(s) dispatched.",
        "alerts_dispatched": len(created),
    })


# ---------------------------------------------------------------------------
# REST API — Centralized Role Administration & Audit Logs
# ---------------------------------------------------------------------------

@app.route("/api/admin/role-matrix", methods=["GET"])
@require_auth
def api_role_matrix():
    return jsonify({"roles": ROLES, "role_labels": ROLE_LABELS, "matrix": ROLE_MATRIX})


@app.route("/api/admin/users", methods=["GET"])
@require_permission("admin_manage")
def api_list_users():
    users = [_public_user(u) for u in store.list_items("users")]
    users.sort(key=lambda u: (ROLES.index(u["role"]) if u["role"] in ROLES else 99, u["username"]))
    return jsonify({"users": users, "count": len(users)})


@app.route("/api/admin/users", methods=["POST"])
@require_permission("admin_manage")
def api_create_user():
    actor = current_user()
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip().lower()
    full_name = str(payload.get("full_name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    role = str(payload.get("role", "associate")).strip().lower()
    assigned_store = str(payload.get("assigned_store_id", "ALL")).strip().upper() or "ALL"

    if not re.match(r"^[a-z0-9._-]{3,32}$", username):
        return jsonify({"error": "Username must be 3-32 characters (lowercase letters, digits, ., _, -)."}), 400
    if not full_name:
        return jsonify({"error": "Full name is required."}), 400
    if not _validate_email(email):
        return jsonify({"error": "Valid email address is required."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400
    if role not in ROLES:
        return jsonify({"error": f"Role must be one of: {', '.join(ROLES)}."}), 400
    if assigned_store != "ALL" and not store.get_store(assigned_store):
        return jsonify({"error": f"Assigned store '{assigned_store}' does not exist."}), 400
    if store.get_user_by_username(username):
        return jsonify({"error": f"Username '{username}' is already taken."}), 409

    user = {
        "user_id": _new_id("USR"),
        "username": username,
        "email": email,
        "password_hash": generate_password_hash(password),
        "full_name": full_name,
        "role": role,
        "assigned_store_id": "ALL" if role == "admin" else assigned_store,
        "status": "active",
        "created_at": _utc_now(),
        "last_login": None,
    }
    store.save_user(user)
    store.append_audit(actor, "USER_CREATED", "user", user["user_id"], f"Provisioned user '{username}' with role '{role}' ({user['assigned_store_id']}).")

    sns_res = store.publish_sns(
        subject=f"StyleLane IAM Audit: New {ROLE_LABELS[role]} Provisioned",
        message=f"User {full_name} ({username}) was created with role {ROLE_LABELS[role]} scoped to {user['assigned_store_id']} by {actor['full_name']}.",
        severity="info",
        event_type="ROLE_ADMIN_EVENT",
    )
    store.save_alert({
        "alert_id": _new_id("ALT"),
        "store_id": user["assigned_store_id"],
        "sku": "RBAC-EVENT",
        "product_name": f"User {username}",
        "alert_type": "role_change",
        "severity": "info",
        "message": f"Admin {actor['full_name']} created user '{username}' with role {ROLE_LABELS[role]}.",
        "current_qty": 0,
        "threshold": 0,
        "status": "resolved",
        "sns_status": sns_res["sns_status"],
        "sns_message_id": sns_res["sns_message_id"],
        "topic_arn": sns_res["topic_arn"],
        "created_at": _utc_now(),
        "resolved_at": _utc_now(),
        "acknowledged_by": actor["full_name"],
    })
    return jsonify({"message": f"User '{username}' created.", "user": _public_user(user)}), 201


@app.route("/api/admin/users/<user_id>", methods=["PUT"])
@require_permission("admin_manage")
def api_update_user(user_id: str):
    actor = current_user()
    target = store.get_user_by_id(user_id)
    if not target:
        return jsonify({"error": f"User '{user_id}' not found."}), 404

    payload = request.get_json(silent=True) or {}
    changes = []

    if "full_name" in payload:
        name = str(payload["full_name"]).strip()
        if not name:
            return jsonify({"error": "Full name cannot be empty."}), 400
        target["full_name"] = name
    if "email" in payload:
        email = str(payload["email"]).strip().lower()
        if not _validate_email(email):
            return jsonify({"error": "Invalid email address."}), 400
        target["email"] = email
    if "role" in payload:
        new_role = str(payload["role"]).strip().lower()
        if new_role not in ROLES:
            return jsonify({"error": f"Invalid role: {new_role}"}), 400
        if target["user_id"] == actor["user_id"] and new_role != "admin":
            return jsonify({"error": "Administrators cannot demote their own active account."}), 400
        if new_role != target["role"]:
            changes.append(f"role: {target['role']} → {new_role}")
            target["role"] = new_role
    if "assigned_store_id" in payload:
        sid = str(payload["assigned_store_id"]).strip().upper() or "ALL"
        if sid != "ALL" and not store.get_store(sid):
            return jsonify({"error": f"Store '{sid}' does not exist."}), 400
        if target["role"] == "admin":
            sid = "ALL"
        if sid != target.get("assigned_store_id"):
            changes.append(f"store: {target.get('assigned_store_id')} → {sid}")
            target["assigned_store_id"] = sid
    if "status" in payload:
        st = str(payload["status"]).strip().lower()
        if st not in ("active", "inactive"):
            return jsonify({"error": "Status must be active or inactive."}), 400
        if target["user_id"] == actor["user_id"] and st == "inactive":
            return jsonify({"error": "You cannot deactivate your own account."}), 400
        if st != target["status"]:
            changes.append(f"status: {target['status']} → {st}")
            target["status"] = st
    if payload.get("password"):
        pw = str(payload["password"])
        if len(pw) < 8:
            return jsonify({"error": "New password must be at least 8 characters."}), 400
        target["password_hash"] = generate_password_hash(pw)
        changes.append("password reset")

    store.save_user(target)
    detail = f"Updated '{target['username']}': " + (", ".join(changes) if changes else "profile details.")
    store.append_audit(actor, "USER_UPDATED", "user", user_id, detail)

    if any("role:" in c or "status:" in c for c in changes):
        sns_res = store.publish_sns(
            subject=f"StyleLane IAM Audit: Access Modified for {target['username']}",
            message=f"{detail} Performed by {actor['full_name']}.",
            severity="warning",
            event_type="ROLE_ADMIN_EVENT",
        )
        store.save_alert({
            "alert_id": _new_id("ALT"),
            "store_id": target.get("assigned_store_id", "ALL"),
            "sku": "RBAC-EVENT",
            "product_name": f"User {target['username']}",
            "alert_type": "role_change",
            "severity": "warning",
            "message": detail,
            "current_qty": 0,
            "threshold": 0,
            "status": "resolved",
            "sns_status": sns_res["sns_status"],
            "sns_message_id": sns_res["sns_message_id"],
            "topic_arn": sns_res["topic_arn"],
            "created_at": _utc_now(),
            "resolved_at": _utc_now(),
            "acknowledged_by": actor["full_name"],
        })

    return jsonify({"message": f"User '{target['username']}' updated.", "user": _public_user(target)})


@app.route("/api/admin/users/<user_id>", methods=["DELETE"])
@require_permission("admin_manage")
def api_delete_user(user_id: str):
    actor = current_user()
    if user_id == actor["user_id"]:
        return jsonify({"error": "You cannot delete your own active admin account."}), 400
    target = store.get_user_by_id(user_id)
    if not target:
        return jsonify({"error": f"User '{user_id}' not found."}), 404
    store.delete_user(user_id)
    store.append_audit(actor, "USER_DELETED", "user", user_id, f"Deleted user '{target['username']}' ({target['role']}).")
    return jsonify({"message": f"User '{target['username']}' deleted."})


@app.route("/api/admin/audit-logs", methods=["GET"])
@require_permission("admin_manage")
def api_audit_logs():
    limit = min(200, max(1, request.args.get("limit", default=80, type=int)))
    logs = store.list_items("audit")
    logs.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return jsonify({"logs": logs[:limit], "count": len(logs)})


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() in ("1", "true", "yes")
    logger.info("Starting StyleLane Inventory Cloud App in %s mode on http://%s:%s", store.mode.upper(), host, port)
    app.run(host=host, port=port, debug=debug, use_reloader=False)
