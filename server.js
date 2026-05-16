const express = require("express");
const cors = require("cors");
const path = require("path");
const session = require("express-session");
const bcrypt = require("bcryptjs");

const db = require("./db");

// INIT TABLES
db.query(`
  CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(255) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(50) DEFAULT 'user'
  )
`, (err) => {
  if (err) console.log("Users table error:", err);
  else console.log("Users table ready");
});

db.query(`
  CREATE TABLE IF NOT EXISTS customers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    name VARCHAR(255) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`, (err) => {
  if (err) console.log("Customers table error:", err);
  else console.log("Customers table ready");
});

db.query(`
  CREATE TABLE IF NOT EXISTS transactions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    customer_id INT NOT NULL,
    amount DECIMAL(10,2) NOT NULL,
    type ENUM('credit', 'debit') NOT NULL,
    note TEXT,
    date DATE NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE CASCADE
  )
`, (err) => {
  if (err) console.log("Transactions table error:", err);
  else console.log("Transactions table ready");
});
db.query("SELECT COUNT(*) as count FROM users", (err, result) => {
  if (err) return;
  if (result[0].count === 0) {
    bcrypt.hash("1234", 10, (err, hashed) => {
      if (err) return;
      db.query("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", ["Admin", hashed, "admin"], (err) => {
        if (err) console.log("Default admin creation error:", err);
        else console.log("Default admin created: username=Admin, password=1234");
      });
    });
  }
});

const app = express();
const PORT = 3000;

// CORS (important for sessions)
app.use(cors({
  origin: true,
  credentials: true
}));

app.use(express.json());

// SESSION
app.use(session({
  secret: "mysecretkey",
  resave: false,
  saveUninitialized: false
}));

function auth(req, res, next) {
  if (!req.session.user) {
    return res.status(401).send("Login required");
  }
  next();
}

function adminAuth(req, res, next) {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.status(401).send("Admin login required");
  }
  next();
}

app.get("/admin.html", (req, res) => {
  res.sendFile(path.join(__dirname, "admin.html"));
});

app.use(express.static(path.join(__dirname)));

// AUTH MIDDLEWARE
function auth(req, res, next) {
  if (!req.session.user) {
    return res.status(401).send("Login required");
  }
  next();
}

//////////////////// AUTH ////////////////////

// REGISTER
app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password)
    return res.status(400).send("Missing data");

  const hashed = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO users (username, password) VALUES (?, ?)",
    [username, hashed],
    (err) => {
      if (err) {
        if (err.code === "ER_DUP_ENTRY")
          return res.send("User already exists");
        return res.status(500).send(err);
      }
      res.send("Registered successfully");
    }
  );
});

// LOGIN
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  db.query(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, result) => {
      if (err) return res.status(500).send(err);

      if (result.length === 0)
        return res.send("User not found");

      const user = result[0];

      const valid = await bcrypt.compare(password, user.password);

      if (!valid) return res.send("Wrong password");

      req.session.user = {
        id: user.id,
        username: user.username,
        role: user.role
      };

      res.send("Login successful");
    }
  );
});



app.get("/admin/check", (req, res) => {
  res.json({ ok: true, user: req.session.user || null });
});

// LOGOUT
app.get("/logout", (req, res) => {
  req.session.destroy();
  res.send("Logged out");
});

//////////////////// CUSTOMERS ////////////////////

// GET CUSTOMERS (WITH BALANCE)
app.get("/customers", auth, (req, res) => {
  const userId = req.session.user.id;

  const sql = `
    SELECT c.id, c.name,
    IFNULL(SUM(
      CASE 
        WHEN t.type = 'credit' THEN t.amount 
        ELSE -t.amount 
      END
    ), 0) AS amount
    FROM customers c
    LEFT JOIN transactions t ON c.id = t.customer_id
    WHERE c.user_id = ?
    GROUP BY c.id
  `;

  db.query(sql, [userId], (err, result) => {
    if (err) return res.status(500).send(err);
    res.json(result);
  });
});

// ADD CUSTOMER
app.post("/add", auth, (req, res) => {
  const { name } = req.body;
  const userId = req.session.user.id;

  if (!name) return res.status(400).send("Name required");

  db.query(
    "INSERT INTO customers (user_id, name) VALUES (?, ?)",
    [userId, name],
    (err) => {
      if (err) return res.status(500).send(err);
      res.send("Customer added");
    }
  );
});

// DELETE CUSTOMER
app.delete("/delete/:id", auth, (req, res) => {
  const id = req.params.id;

  db.query(
    "DELETE FROM customers WHERE id = ?",
    [id],
    err => {
      if (err) return res.status(500).send(err);
      res.send("Customer deleted");
    }
  );
});

//////////////////// TRANSACTIONS ////////////////////

// GET LEDGER
app.get("/ledger/:customerId", auth, (req, res) => {
  const customerId = req.params.customerId;

  db.query(
    "SELECT * FROM transactions WHERE customer_id = ? ORDER BY id DESC",
    [customerId],
    (err, result) => {
      if (err) return res.status(500).send(err);
      res.json(result);
    }
  );
});

// ADD TRANSACTION
app.post("/transaction", auth, (req, res) => {
  const { customerId, amount, type, note } = req.body;

  console.log("BODY:", req.body); // 🔍 debug

  if (!customerId || amount === undefined || !type) {
    return res.status(400).send("Missing data");
  }

  if (!["credit", "debit"].includes(type)) {
    return res.status(400).send("Invalid type");
  }

  const date = new Date().toISOString().split("T")[0];

  db.query(
    `INSERT INTO transactions 
     (customer_id, amount, type, note, date)
     VALUES (?, ?, ?, ?, Now())`,
    [customerId, amount, type, note || "", date],
    (err) => {
      if (err) {
        console.log("DB ERROR:", err);
        return res.status(500).send(err);
      }
      res.send("Transaction added");
    }
  );
});

// EDIT TRANSACTION
app.post("/edit-transaction", auth, (req, res) => {
  const { id, amount, note } = req.body;

  db.query(
    "UPDATE transactions SET amount=?, note=? WHERE id=?",
    [amount, note, id],
    err => {
      if (err) return res.status(500).send(err);
      res.send("Transaction updated");
    }
  );
});
// EDIT CUSTOMER
app.put("/edit-customer", (req, res) => {
  const { id, name } = req.body;

  db.query("UPDATE customers SET name=? WHERE id=?", [name, id], (err) => {
    if (err) return res.sendStatus(500);
    res.send("Updated");
  });
});

// DELETE CUSTOMER
app.delete("/delete-customer", (req, res) => {
  const { id } = req.body;

  db.query("DELETE FROM customers WHERE id=?", [id], (err) => {
    if (err) return res.sendStatus(500);
    res.send("Deleted");
  });
});
app.put("/edit-transaction",  (req, res) => {
  const { id, amount, note } = req.body;

  db.query(
    "UPDATE transactions SET amount=?, note=? WHERE id=?",
    [amount, note, id],
    () => res.send({ success: true })
  );
});

/* DELETE TRANSACTION */
app.delete("/delete-transaction",(req, res) => {
  const { id } = req.body;

  db.query(
    "DELETE FROM transactions WHERE id=?",
    [id],
    () => res.send({ success: true })
  );
});
//
app.post("/admin/login", async (req, res) => {

  const { username, password } = req.body;

  // FIXED ADMIN LOGIN
  if(username !== "Asish1"){
    return res.status(401).send("Invalid Admin ID");
  }

  if(password !== "1234"){
    return res.status(401).send("Wrong Password");
  }

  // CREATE ADMIN SESSION
  req.session.user = {
    username: "Asish1",
    role: "admin"
  };

  res.send("Admin Login Success");

});
app.get("/admin.html", adminAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "admin.html"));
});


/* =========================
   GET USERS
========================= */
app.get("/admin/users", adminAuth, (req, res) => {

  db.query(
    "SELECT id, username FROM users ORDER BY id ASC",
    (err, result) => {

      if(err){
        return res.status(500).send(err);
      }

      res.json(result);

    }
  );

});

/* =========================
   DELETE USER
========================= */
app.delete("/admin/delete-user/:id", adminAuth, (req, res) => {

  const id = req.params.id;

  db.query("DELETE FROM users WHERE id = ?", [id], (err) => {
    if (err) return res.status(500).send("Delete failed");
    res.send("User deleted");
  });

});

/* =========================
   RESET PASSWORD
========================= */
app.post("/admin/reset-password", adminAuth, (req, res) => {

  const { userId, newPassword } = req.body;

  if (!userId || !newPassword) return res.status(400).send("Missing data");

  bcrypt.hash(newPassword, 10, (err, hashed) => {
    if (err) return res.status(500).send("Hash error");

    db.query("UPDATE users SET password = ? WHERE id = ?", [hashed, userId], (err) => {
      if (err) return res.status(500).send("Reset failed");
      res.send("Password reset");
    });
  });

});

//////////////////// START ////////////////////

app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});