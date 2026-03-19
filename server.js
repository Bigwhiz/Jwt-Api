const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
app.use(bodyParser.json());

// Secret key (in production, store in environment variable)
const SECRET_KEY = 'my_super_secret_key';

// Fake in-memory "database"
const users = [
  {
    id: 1,
    username: 'admin',
    password: bcrypt.hashSync('password123', 8) // hashed password
  }
];

// Login route
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // Find user in "database"
  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).json({ message: 'User not found' });

  // Verify password
  const passwordIsValid = bcrypt.compareSync(password, user.password);
  if (!passwordIsValid) return res.status(401).json({ message: 'Invalid password' });

  // Create JWT payload
  const payload = { id: user.id, username: user.username };

  // Sign the token
  const token = jwt.sign(payload, SECRET_KEY, { expiresIn: '1h' });

  res.json({ token });
});

// Middleware to verify JWT
function verifyToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ message: 'No token provided' });

  const token = authHeader.split(' ')[1]; // "Bearer <token>"
  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) return res.status(401).json({ message: 'Invalid token' });
    req.user = decoded; // store decoded payload
    next();
  });
}

// Protected route
app.get('/dashboard', verifyToken, (req, res) => {
  res.json({ message: `Hello ${req.user.username}, welcome to the dashboard!` });
});

// Start server
app.listen(3000, () => {
  console.log('Server running on http://localhost:3000');
});