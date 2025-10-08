const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ message: 'No token' });
  const token = authHeader.split(' ')[1];
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ message: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ message: 'Admins only' });
  next();
}

router.get('/bookings', authenticate, adminOnly, async (req, res) => {
  const pool = req.app.get('db');
  const [rows] = await pool.query('SELECT * FROM bookings');
  res.json(rows);
});

module.exports = router;
