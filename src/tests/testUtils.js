const request = require('supertest');
const app = require('../service');
const { DB, Role } = require('../database/database.js');

const tokenPattern = /^[a-zA-Z0-9\-_]*\.[a-zA-Z0-9\-_]*\.[a-zA-Z0-9\-_]*$/;

function randomName() {
  return Math.random().toString(36).substring(2, 12);
}

async function registerUser() {
  const user = { name: 'pizza diner', email: randomName() + '@test.com', password: 'a' };
  const res = await request(app).post('/api/auth').send(user);
  return { user: { ...user, id: res.body.user.id }, token: res.body.token };
}

async function createAdminUser() {
  const user = { name: randomName(), email: randomName() + '@admin.com', password: 'toomanysecrets', roles: [{ role: Role.Admin }] };
  const created = await DB.addUser(user);
  const res = await request(app).put('/api/auth').send({ email: user.email, password: user.password });
  return { user: { ...user, id: created.id }, token: res.body.token };
}

// Seeds a real franchise with one store and returns their ids, for tests that
// place orders (orders now require a store that belongs to the franchise).
async function createFranchiseStore() {
  const admin = await createAdminUser();
  const owner = await registerUser();
  const fRes = await request(app).post('/api/franchise').set('Authorization', `Bearer ${admin.token}`).send({ name: randomName(), admins: [{ email: owner.user.email }] });
  const franchise = fRes.body;
  const sRes = await request(app).post(`/api/franchise/${franchise.id}/store`).set('Authorization', `Bearer ${admin.token}`).send({ name: randomName() });
  return { franchiseId: franchise.id, storeId: sRes.body.id };
}

module.exports = { tokenPattern, randomName, registerUser, createAdminUser, createFranchiseStore };
