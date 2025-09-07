// stores/userStore.js
const path = require('path');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcrypt');
const { readEncryptedJSON, writeEncryptedJSON } = require('../utils/storage');

const USERS_FILE = path.join(__dirname, '..', 'data', 'users.json.enc');
const SALT_ROUNDS = 12;

async function loadUsers() {
  const data = await readEncryptedJSON(USERS_FILE);
  return data || [];
}

async function saveUsers(users) {
  await writeEncryptedJSON(USERS_FILE, users);
}

async function findByEmail(email) {
  const users = await loadUsers();
  return users.find(u => u.email.toLowerCase() === email.toLowerCase());
}

async function findById(id) {
  const users = await loadUsers();
  return users.find(u => u.id === id);
}

async function createUser({ email, password, role = 'user' }) {
  const users = await loadUsers();
  if (users.some(u => u.email.toLowerCase() === email.toLowerCase())) {
    throw new Error('Usuario ya existe');
  }
  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
  const user = {
    id: uuidv4(),
    email,
    passwordHash,
    role,
    createdAt: Date.now(),
    failedLoginAttempts: 0,
    lockUntil: null,
    resetPasswordTokenHash: null,
    resetPasswordExpires: null
  };
  users.push(user);
  await saveUsers(users);
  return user;
}

async function updateUser(user) {
  const users = await loadUsers();
  const idx = users.findIndex(u => u.id === user.id);
  if (idx === -1) throw new Error('Usuario no encontrado');
  users[idx] = user;
  await saveUsers(users);
}

module.exports = { loadUsers, saveUsers, findByEmail, findById, createUser, updateUser };