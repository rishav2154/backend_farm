-- The Real Farms — Shipment Tracking Management System
-- MySQL Schema

CREATE DATABASE IF NOT EXISTS real_farms
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE real_farms;

-- Admin users
CREATE TABLE IF NOT EXISTS admins (
  id INT AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(255) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  name VARCHAR(255) NOT NULL,
  role ENUM('super_admin', 'admin') NOT NULL DEFAULT 'admin',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- Shipment records
CREATE TABLE IF NOT EXISTS shipments (
  id INT AUTO_INCREMENT PRIMARY KEY,
  container_number VARCHAR(50) NOT NULL UNIQUE,
  buyer_name VARCHAR(255) NOT NULL,
  buyer_email VARCHAR(255),
  buyer_country VARCHAR(100),
  product_name VARCHAR(255) NOT NULL,
  product_category VARCHAR(100) NOT NULL,
  quantity VARCHAR(100) NOT NULL,
  destination_port VARCHAR(255),
  origin_port VARCHAR(255) DEFAULT 'Mundra Port, India',
  estimated_arrival DATE,
  status ENUM(
    'Order Confirmed',
    'Processing',
    'Packed',
    'Container Loaded',
    'Port Departure',
    'In Transit',
    'Customs Clearance',
    'Delivered'
  ) NOT NULL DEFAULT 'Order Confirmed',
  notes TEXT,
  created_by INT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (created_by) REFERENCES admins(id) ON DELETE SET NULL
);

-- Tracking status history (each status change creates a record)
CREATE TABLE IF NOT EXISTS tracking_updates (
  id INT AUTO_INCREMENT PRIMARY KEY,
  shipment_id INT NOT NULL,
  status ENUM(
    'Order Confirmed',
    'Processing',
    'Packed',
    'Container Loaded',
    'Port Departure',
    'In Transit',
    'Customs Clearance',
    'Delivered'
  ) NOT NULL,
  location VARCHAR(255),
  notes TEXT,
  updated_by INT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (shipment_id) REFERENCES shipments(id) ON DELETE CASCADE,
  FOREIGN KEY (updated_by) REFERENCES admins(id) ON DELETE SET NULL
);

-- Audit logs (every tracking update creates an entry here too)
CREATE TABLE IF NOT EXISTS audit_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  admin_id INT,
  action VARCHAR(100) NOT NULL,
  entity_type ENUM('shipment', 'tracking', 'admin') NOT NULL,
  entity_id INT,
  details JSON,
  ip_address VARCHAR(45),
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE SET NULL
);

-- Seed default super admin (password: "admin123" — change in production)
-- bcrypt hash for "admin123"
INSERT INTO admins (email, password_hash, name, role) VALUES (
  'admin@therealfarms.com',
  '$2b$10$rKv3eGyLlqO3mFb1xWvKke6QJ5Hn9vY4dC8wLpMzN2sT5xR8iU0Wy',
  'Super Admin',
  'super_admin'
) ON DUPLICATE KEY UPDATE email = email;
