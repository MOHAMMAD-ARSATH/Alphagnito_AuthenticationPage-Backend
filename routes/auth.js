const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const db = require("../db");

const router = express.Router();

// For register
router.post("/register", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password)
    return res.status(400).json({ message: "All fields required" });

  const hashedPassword = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO users (username, password) VALUES (?, ?)",
    [username, hashedPassword],
    (err, result) => {
      if (err)
        return res.status(400).json({ message: "Username already exists" });

      res.json({ message: "User registered successfully" });
    }
  );
});

// For login
router.post("/login", (req, res) => {
  const { username, password } = req.body;

  db.query(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, results) => {
      if (err || results.length === 0)
        return res.status(400).json({ message: "Invalid credentials" });

      const user = results[0];
      const validPass = await bcrypt.compare(password, user.password);

      if (!validPass)
        return res.status(400).json({ message: "Invalid credentials" });

      const token = jwt.sign(
        { id: user.id },
        "SECRET_KEY",
        { expiresIn: "1h" }
      );

      res.json({ token });
    }
  );
});

module.exports = router;