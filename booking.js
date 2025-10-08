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

router.post('/', authenticate, async (req, res) => {
  const pool = req.app.get('db');
  const { studio_date, start_time, end_time, package, num_people, price } = req.body;
  try {
    await pool.query(
      'INSERT INTO bookings (user_id, studio_date, start_time, end_time, package, num_people, price) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [req.user.id, studio_date, start_time, end_time, package, num_people, price]
    );
    res.json({ message: 'Booking created successfully!' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

router.get('/', authenticate, async (req, res) => {
  const pool = req.app.get('db');
  const [rows] = await pool.query('SELECT * FROM bookings WHERE user_id = ?', [req.user.id]);
  res.json(rows);
});

module.exports = router;
