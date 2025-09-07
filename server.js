// server.js
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');

const authRoutes = require('./routes/auth');
const loggerMiddleware = require('./middleware/logger');
const authMiddleware = require('./middleware/auth');
const requireRole = require('./middleware/roles');

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(loggerMiddleware);

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 200 });
app.use(limiter);

app.use('/api/auth', authRoutes);

// Ejemplo de ruta protegida
app.get('/api/admin/dashboard', authMiddleware, requireRole('admin'), (req, res) => {
  res.json({ message: 'Bienvenido admin', user: req.user });
});

app.get('/api/profile', authMiddleware, (req, res) => {
  res.json({ message: 'Perfil', user: req.user });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server listening on ${PORT}`));