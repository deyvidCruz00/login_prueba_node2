const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { findByEmail, createUser, updateUser } = require('../stores/userStore');
const nodemailer = require('nodemailer');

const router = express.Router();

const MAX_ATTEMPTS = parseInt(process.env.MAX_LOGIN_ATTEMPTS || '5', 10);
const LOCK_TIME_MINUTES = parseInt(process.env.LOCK_TIME_MINUTES || '30', 10);
const RESET_EXPIRES_MINUTES = parseInt(process.env.RESET_PASSWORD_EXPIRES_MINUTES || '15', 10);

// Transporter nodemailer
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});


// REGISTER
router.post('/register', async (req, res) => {
  try {
    const { email, password, role } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email y password requeridos' });
    const user = await createUser({ email, password, role });
    res.status(201).json({ id: user.id, email: user.email, role: user.role });
  } catch (err) {
    res.status(400).json({ message: err.message });
  }
});

// LOGIN
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email y password requeridos' });
    const user = await findByEmail(email);
    if (!user) return res.status(401).json({ message: 'Credenciales inválidas' });

    // Verificar si está bloqueado
    if (user.lockUntil && Date.now() < user.lockUntil) {
      const minutesLeft = Math.ceil((user.lockUntil - Date.now()) / 60000);
      return res.status(423).json({ message: `Cuenta bloqueada. Intenta de nuevo en ${minutesLeft} minutos.` });
    }

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      user.failedLoginAttempts = (user.failedLoginAttempts || 0) + 1;
      if (user.failedLoginAttempts >= MAX_ATTEMPTS) {
        user.lockUntil = Date.now() + LOCK_TIME_MINUTES * 60 * 1000;
      }
      await updateUser(user);
      return res.status(401).json({ message: 'Credenciales inválidas' });
    }

    // login exitoso
    user.failedLoginAttempts = 0;
    user.lockUntil = null;
    await updateUser(user);

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '1h' });
    res.json({ token });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Error en el servidor' });
  }
});

// FORGOT PASSWORD
router.post('/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: 'Email requerido' });
    const user = await findByEmail(email);
    if (!user) return res.status(200).json({ message: 'Si el email existe se ha enviado un enlace' }); // no revelar existencia

    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    user.resetPasswordTokenHash = tokenHash;
    user.resetPasswordExpires = Date.now() + RESET_EXPIRES_MINUTES * 60 * 1000;
    await updateUser(user);

    const resetUrl = `${process.env.APP_URL}/reset-password?token=${rawToken}&email=${encodeURIComponent(user.email)}`;

    await transporter.sendMail({
      from: process.env.EMAIL_FROM,
      to: user.email,
      subject: 'Recuperación de contraseña',
      text: `Solicitaste recuperar tu contraseña. Usa este enlace (válido ${RESET_EXPIRES_MINUTES} minutos): ${resetUrl}`,
      html: `<p>Solicitaste recuperar tu contraseña. Usa este enlace (válido ${RESET_EXPIRES_MINUTES} minutos):</p><p><a href="${resetUrl}">${resetUrl}</a></p>`
    });

    res.status(200).json({ message: 'Si el email existe se ha enviado un enlace' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Error al enviar email' });
  }
});

// RESET PASSWORD
router.post('/reset-password', async (req, res) => {
  try {
    const { email, token, newPassword } = req.body;
    if (!email || !token || !newPassword) return res.status(400).json({ message: 'Parámetros incompletos' });
    const user = await findByEmail(email);
    if (!user) return res.status(400).json({ message: 'Token inválido o expirado' });

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    if (!user.resetPasswordTokenHash || user.resetPasswordTokenHash !== tokenHash) return res.status(400).json({ message: 'Token inválido o expirado' });
    if (!user.resetPasswordExpires || Date.now() > user.resetPasswordExpires) return res.status(400).json({ message: 'Token expirado' });

    // actualizar password
    const passwordHash = await bcrypt.hash(newPassword, 12);
    user.passwordHash = passwordHash;
    user.resetPasswordTokenHash = null;
    user.resetPasswordExpires = null;
    await updateUser(user);

    res.json({ message: 'Contraseña actualizada' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Error en el servidor' });
  }
});

module.exports = router;