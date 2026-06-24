import "dotenv/config";
import express from "express";
import cors from "cors";
import mysql from "mysql2/promise";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const app = express();
const PORT = process.env.PORT || 3001;

// ── Middleware ──
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

// ── MySQL pool ──
const pool = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT) || 3306,
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "Rishav@1122",
  database: process.env.DB_NAME || "real_farms",
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  timezone: "+00:00",
});

// ── JWT helpers ──
const JWT_SECRET = process.env.JWT_SECRET || "trf_jwt_secret";
const JWT_EXPIRES = process.env.JWT_EXPIRES_IN || "24h";

function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES });
}

// Middleware to contextually attach user or admin identity from Bearer token
function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing authorization token" });
  }
  try {
    const decoded = jwt.verify(header.slice(7), JWT_SECRET);
    req.user = decoded; 
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// Middleware to restrict operations to accounts with admin privileges
function adminOnly(req, res, next) {
  const adminRoles = ["admin", "super_admin", "developer", "buyer"];
  if (!req.user || !adminRoles.includes(req.user.role)) {
    return res.status(403).json({ error: "Access denied. Administrative rights required." });
  }
  next();
}

// ── Operational Audit Logs Helper ──
async function auditLog(userId, action, entityType, entityId, details, ip) {
  try {
    const validEntityTypes = ['shipment', 'tracking', 'admin'];
    const finalEntityType = validEntityTypes.includes(entityType) ? entityType : 'shipment';

    await pool.execute(
      `INSERT INTO audit_logs (admin_id, action, entity_type, entity_id, details, ip_address) VALUES (?, ?, ?, ?, ?, ?)`,
      [userId || null, action, finalEntityType, entityId || null, details ? JSON.stringify(details) : null, ip || null],
    );
  } catch (err) {
    console.error("Failed to compile transactional audit log:", err.message);
  }
}

// ══════════════════════════════════════════
//  AUTHENTICATION & IDENTITY MANAGEMENT
// ══════════════════════════════════════════

// POST /api/auth/register (Public Sign Up)
app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password, country } = req.body;
    const defaultRole = "client";

    if (!name || !email || !password) {
      return res.status(400).json({ error: "Name, email, and password are required fields" });
    }

    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    const [existingUser] = await pool.execute("SELECT id FROM users WHERE email = ?", [email]);
    if (existingUser.length > 0) {
      return res.status(409).json({ error: "An account with this email already exists" });
    }

    await pool.execute(
      "INSERT INTO users (name, email, password_hash, country, role) VALUES (?, ?, ?, ?, ?)",
      [name, email, hashedPassword, country || null, defaultRole]
    );

    return res.status(201).json({ success: true, message: "Account created successfully!" });
  } catch (err) {
    console.error("Registration endpoint processing exception:", err);
    res.status(500).json({ error: "Internal server error occurred during registration" });
  }
});

// POST /api/auth/login (Client Portal Entrance)
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const [rows] = await pool.execute("SELECT * FROM users WHERE email = ?", [email]);
    const user = rows[0];
    if (!user) return res.status(401).json({ error: "Invalid credentials" });

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) return res.status(401).json({ error: "Invalid credentials" });

    const token = signToken({ id: user.id, email: user.email, role: user.role, name: user.name });

    res.json({
      success: true, 
      token,
      user: { id: user.id, email: user.email, name: user.name, role: user.role }
    });
  } catch (err) {
    console.error("User login authorization exception:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/admin/login (Admin Controls Entrypoint)
app.post("/api/admin/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const [rows] = await pool.execute("SELECT * FROM users WHERE email = ?", [email]);
    const admin = rows[0];
    
    if (!admin) return res.status(401).json({ error: "Invalid credentials" });
    
    const adminRoles = ["admin", "super_admin", "developer", "buyer"];
    if (!adminRoles.includes(admin.role)) {
      return res.status(403).json({ error: "Access denied. Account is missing an administrative access tier role assignment." });
    }

    const match = await bcrypt.compare(password, admin.password_hash);
    if (!match) return res.status(401).json({ error: "Invalid credentials" });

    const token = signToken({ id: admin.id, email: admin.email, role: admin.role, name: admin.name });

    await auditLog(admin.id, "LOGIN", "admin", admin.id, { email }, req.ip);

    res.json({
      success: true,
      token,
      admin: { id: admin.id, email: admin.email, name: admin.name, role: admin.role },
    });
  } catch (err) {
    console.error("Admin dashboard login execution issue:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/dashboard
app.get("/api/dashboard", authMiddleware, adminOnly, async (req, res) => {
  try {
    const [shipCount] = await pool.execute("SELECT COUNT(*) as total FROM shipments");
    const [statusCounts] = await pool.execute(
      "SELECT status, COUNT(*) as count FROM shipments GROUP BY status",
    );
    const [recent] = await pool.execute(
      "SELECT id, container_number, buyer_name, product_name, status, created_at FROM shipments ORDER BY created_at DESC LIMIT 5",
    );
    const [auditCount] = await pool.execute("SELECT COUNT(*) as total FROM audit_logs");

    res.json({
      totalShipments: shipCount[0].total,
      totalAuditLogs: auditCount[0].total,
      statusCounts: Object.fromEntries(statusCounts.map((r) => [r.status, r.count])),
      recentShipments: recent,
    });
  } catch (err) {
    console.error("Dashboard metadata computation failure:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// ══════════════════════════════════════════
//  SHIPMENT LOGISTICS OPERATIONS
// ══════════════════════════════════════════

// POST /api/shipments -> Initialize & Track New Cargo
app.post("/api/shipments", authMiddleware, adminOnly, async (req, res) => {
  try {
    const { 
      container_number, 
      buyer_name, 
      buyer_email, 
      buyer_country,
      product_name, 
      product_category, 
      quantity,
      destination_port,
      origin_port,
      estimated_arrival,
      notes
    } = req.body;

    if (!container_number || !buyer_name || !product_name || !product_category || !quantity) {
      return res.status(400).json({ error: "Required core fields are missing" });
    }

    const [shipmentResult] = await pool.execute(
      `INSERT INTO shipments 
       (container_number, buyer_name, buyer_email, buyer_country, product_name, product_category, quantity, destination_port, origin_port, estimated_arrival, notes, created_by) 
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        container_number, buyer_name, buyer_email || null, buyer_country || null,
        product_name, product_category, quantity, destination_port || null, 
        origin_port || "Mundra Port, India", estimated_arrival || null, notes || null, req.user.id
      ]
    );

    const shipmentId = shipmentResult.insertId;

    await pool.execute(
      `INSERT INTO tracking_updates (shipment_id, status, notes, updated_by) 
       VALUES (?, 'Order Confirmed', 'Initial baseline shipment catalog entry created.', ?)`,
      [shipmentId, req.user.id]
    );

    await auditLog(req.user.id, "CREATE_SHIPMENT", "shipment", shipmentId, { container_number, buyer_name, product_name }, req.ip);

    res.status(201).json({ id: shipmentId, container_number, message: "Shipment created successfully" });
  } catch (err) {
    if (err.code === "ER_DUP_ENTRY") return res.status(409).json({ error: "Container number already exists" });
    console.error("Create shipment handling fault:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/tracking/update -> Update Progress State of Existing Cargo
app.post("/api/tracking/update", authMiddleware, adminOnly, async (req, res) => {
  try {
    const { shipment_id, status, location, notes } = req.body;
    if (!shipment_id || !status) return res.status(400).json({ error: "shipment_id and status required" });

    const validStatuses = [
      "Order Confirmed", "Processing", "Packed", "Container Loaded",
      "Port Departure", "In Transit", "Customs Clearance", "Delivered",
    ];
    if (!validStatuses.includes(status)) return res.status(400).json({ error: "Invalid status value" });

    const [rows] = await pool.execute("SELECT container_number FROM shipments WHERE id = ?", [shipment_id]);
    if (!rows[0]) return res.status(404).json({ error: "Shipment record target not found" });

    await pool.execute(
      `INSERT INTO tracking_updates (shipment_id, status, location, notes, updated_by) VALUES (?, ?, ?, ?, ?)`,
      [shipment_id, status, location || null, notes || null, req.user.id],
    );

    await pool.execute(
      "UPDATE shipments SET status = ?, current_location = ?, last_tracking_update = CURRENT_TIMESTAMP WHERE id = ?", 
      [status, location || null, shipment_id]
    );

    await auditLog(
      req.user.id, "TRACKING_UPDATE", "tracking", shipment_id,
      { container_number: rows[0].container_number, status, location, notes }, req.ip,
    );

    res.json({ message: "Tracking updated successfully" });
  } catch (err) {
    console.error("Tracking checkpoint tracking update exception:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/shipments (FIXED: Uses dynamically appended values for LIMIT/OFFSET to stop ER_WRONG_ARGUMENTS)
app.get("/api/shipments", authMiddleware, async (req, res) => {
  try {
    const { status, search, page, limit } = req.query;
    
    const limitNumber = parseInt(limit, 10) || 20;
    const pageNumber = parseInt(page, 10) || 1;
    const offsetNumber = (pageNumber - 1) * limitNumber;

    let where = [];
    let params = [];

    if (req.user.role === "client") {
      where.push("buyer_email = ?");
      params.push(req.user.email);
    }

    if (status && status !== "all") {
      where.push("status = ?");
      params.push(status);
    }
    if (search) {
      where.push("(container_number LIKE ? OR buyer_name LIKE ? OR product_name LIKE ?)");
      const term = `%${search}%`;
      params.push(term, term, term);
    }

    const whereClause = where.length ? `WHERE ${where.join(" AND ")}` : "";

    // Appending dynamic layout values cleanly to bypass binary protocol placeholder casting errors
    const [rows] = await pool.execute(
      `SELECT * FROM shipments ${whereClause} ORDER BY created_at DESC LIMIT ${limitNumber} OFFSET ${offsetNumber}`,
      params,
    );

    const [countResult] = await pool.execute(`SELECT COUNT(*) as total FROM shipments ${whereClause}`, params);

    res.json({ 
      shipments: rows, 
      total: countResult[0].total, 
      page: pageNumber, 
      limit: limitNumber 
    });
  } catch (err) {
    console.error("List shipments query engine error:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/shipments/:id
app.get("/api/shipments/:id", authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.execute("SELECT * FROM shipments WHERE id = ?", [req.params.id]);
    if (!rows[0]) return res.status(404).json({ error: "Shipment not found" });

    if (req.user.role === "client" && rows[0].buyer_email !== req.user.email) {
      return res.status(403).json({ error: "Access Denied to this shipment instance" });
    }

    const [updates] = await pool.execute(
      "SELECT * FROM tracking_updates WHERE shipment_id = ? ORDER BY created_at ASC",
      [req.params.id],
    );

    res.json({ ...rows[0], trackingUpdates: updates });
  } catch (err) {
    console.error("Get individual shipment data mapping issue:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// PUT /api/shipments/:id
app.put("/api/shipments/:id", authMiddleware, adminOnly, async (req, res) => {
  try {
    const fields = [];
    const values = [];

    const allowed = [
      "buyer_name", "buyer_email", "buyer_country", "product_name", "product_category",
      "quantity", "destination_port", "origin_port", "estimated_arrival", "notes",
    ];

    for (const key of allowed) {
      if (req.body[key] !== undefined) {
        fields.push(`${key} = ?`);
        values.push(req.body[key]);
      }
    }

    if (!fields.length) return res.status(400).json({ error: "No valid fields to update" });

    values.push(req.params.id);
    await pool.execute(`UPDATE shipments SET ${fields.join(", ")} WHERE id = ?`, values);

    await auditLog(req.user.id, "UPDATE_SHIPMENT", "shipment", Number(req.params.id), { fields: fields.map((f) => f.split("=")[0].trim()) }, req.ip);

    res.json({ message: "Shipment profile attributes altered successfully" });
  } catch (err) {
    console.error("Update shipment record database execution error:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/shipments/:id
app.delete("/api/shipments/:id", authMiddleware, adminOnly, async (req, res) => {
  try {
    const [rows] = await pool.execute("SELECT container_number FROM shipments WHERE id = ?", [req.params.id]);
    if (!rows[0]) return res.status(404).json({ error: "Shipment record target not found" });

    await pool.execute("DELETE FROM shipments WHERE id = ?", [req.params.id]);

    await auditLog(req.user.id, "DELETE_SHIPMENT", "shipment", Number(req.params.id), { container_number: rows[0].container_number }, req.ip);

    res.json({ message: "Shipment deleted successfully" });
  } catch (err) {
    console.error("Delete shipment database cascade handler issue:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/tracking/:containerNumber
app.get("/api/tracking/:containerNumber", async (req, res) => {
  try {
    const { containerNumber } = req.params;

    const [rows] = await pool.execute(
      `SELECT id, container_number, buyer_name, buyer_country, product_name, product_category,
              quantity, destination_port, origin_port, status, estimated_arrival, created_at
       FROM shipments WHERE container_number = ?`,
      [containerNumber],
    );

    if (!rows[0]) return res.status(404).json({ error: "Shipment not found" });

    const [updates] = await pool.execute(
      `SELECT status, location, notes, created_at FROM tracking_updates WHERE shipment_id = ? ORDER BY created_at ASC`,
      [rows[0].id],
    );

    res.json({ shipment: rows[0], updates });
  } catch (err) {
    console.error("Public tracking portal mapping exception:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/audit-logs (FIXED: Uses dynamically appended values for LIMIT/OFFSET to stop ER_WRONG_ARGUMENTS)
app.get("/api/audit-logs", authMiddleware, adminOnly, async (req, res) => {
  try {
    const { page, limit, action, entity_type } = req.query;
    
    const limitNumber = parseInt(limit, 10) || 25;
    const pageNumber = parseInt(page, 10) || 1;
    const offsetNumber = (pageNumber - 1) * limitNumber;

    let where = [];
    let params = [];

    if (action) {
      where.push("a.action = ?");
      params.push(action);
    }
    if (entity_type) {
      where.push("a.entity_type = ?");
      params.push(entity_type);
    }

    const whereClause = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const [rows] = await pool.execute(
      `SELECT a.*, usr.name as admin_name, usr.email as admin_email
       FROM audit_logs a
       LEFT JOIN users usr ON a.admin_id = usr.id
       ${whereClause}
       ORDER BY a.created_at DESC
       LIMIT ${limitNumber} OFFSET ${offsetNumber}`,
      params,
    );

    const [countResult] = await pool.execute(
      `SELECT COUNT(*) as total FROM audit_logs a ${whereClause}`,
      params,
    );

    res.json({ 
      logs: rows, 
      total: countResult[0].total, 
      page: pageNumber, 
      limit: limitNumber 
    });
  } catch (err) {
    console.error("Audit logs evaluation process exception:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// ── Health Check Validation ──
app.get("/api/health", (req, res) => {
  res.json({ status: "ok", time: new Date().toISOString() });
});

// ── Start Server Listener ──
app.listen(PORT, () => {
  console.log(`The Real Farms API server cleanly handling requests on port ${PORT}`);
});