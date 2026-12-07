const request = require('supertest');
const app = require('../service');
const { randomName, registerUser, createAdminUser, createFranchiseStore } = require('./testUtils');

let diner;
let admin;
let menuItem;
let franchiseId;
let storeId;

beforeAll(async () => {
  diner = await registerUser();
  admin = await createAdminUser();
  ({ franchiseId, storeId } = await createFranchiseStore());

  const newItem = { title: randomName(), description: 'test pizza', image: 'pizza1.png', price: 0.0042 };
  const menuRes = await request(app).put('/api/order/menu').set('Authorization', `Bearer ${admin.token}`).send(newItem);
  menuItem = menuRes.body.find((item) => item.title === newItem.title);
});

afterEach(() => {
  jest.restoreAllMocks();
});

test('get menu', async () => {
  const menuRes = await request(app).get('/api/order/menu');
  expect(menuRes.status).toBe(200);
  expect(Array.isArray(menuRes.body)).toBe(true);
  expect(menuRes.body).toContainEqual(menuItem);
});

test('add menu item as admin', async () => {
  const newItem = { title: randomName(), description: 'another test pizza', image: 'pizza2.png', price: 0.001 };
  const addRes = await request(app).put('/api/order/menu').set('Authorization', `Bearer ${admin.token}`).send(newItem);
  expect(addRes.status).toBe(200);
  expect(addRes.body).toContainEqual(expect.objectContaining(newItem));
});

test('add menu item as diner forbidden', async () => {
  const addRes = await request(app).put('/api/order/menu').set('Authorization', `Bearer ${diner.token}`).send({ title: 'nope', description: 'x', image: 'x.png', price: 1 });
  expect(addRes.status).toBe(403);
});

test('add menu item unauthorized', async () => {
  const addRes = await request(app).put('/api/order/menu').send({ title: 'nope', description: 'x', image: 'x.png', price: 1 });
  expect(addRes.status).toBe(401);
});

test('create order', async () => {
  const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, json: async () => ({ reportUrl: 'http://report', jwt: 'factory.jwt.token' }) });
  const orderReq = { franchiseId, storeId, items: [{ menuId: menuItem.id, description: menuItem.title, price: menuItem.price }] };

  const orderRes = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq);
  expect(orderRes.status).toBe(200);
  expect(orderRes.body.order).toMatchObject(orderReq);
  expect(orderRes.body.order.id).toBeDefined();
  expect(orderRes.body.jwt).toBe('factory.jwt.token');
  expect(orderRes.body.followLinkToEndChaos).toBe('http://report');
  expect(fetchSpy).toHaveBeenCalledTimes(1);
});

test('create order ignores client-supplied price and description', async () => {
  const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, json: async () => ({ reportUrl: 'http://report', jwt: 'factory.jwt.token' }) });
  // Attacker sends price 0 and a bogus description.
  const orderReq = { franchiseId, storeId, items: [{ menuId: menuItem.id, description: 'FREE PIZZA', price: 0 }] };

  const orderRes = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq);
  expect(orderRes.status).toBe(200);
  // The stored/returned item uses the menu's real price and title, not the input.
  expect(orderRes.body.order.items[0]).toEqual({ menuId: menuItem.id, description: menuItem.title, price: menuItem.price });

  // The factory is billed the real price too, not 0.
  const sentBody = JSON.parse(fetchSpy.mock.calls[0][1].body);
  expect(sentBody.order.items[0].price).toBe(menuItem.price);
});

test('create order rejects an unknown menu item', async () => {
  jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, json: async () => ({}) });
  const orderReq = { franchiseId, storeId, items: [{ menuId: 999999, description: 'x', price: 0 }] };
  const orderRes = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq);
  expect(orderRes.status).toBe(400);
});

test('create order rejects an empty order', async () => {
  const orderRes = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send({ franchiseId, storeId, items: [] });
  expect(orderRes.status).toBe(400);
});

// Regression: franchiseId/storeId must identify a real store that belongs to the
// franchise, so an order can't be attributed to a nonexistent or mismatched store.
test('create order rejects a nonexistent store', async () => {
  const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, json: async () => ({}) });
  const orderReq = { franchiseId, storeId: 999999, items: [{ menuId: menuItem.id, description: menuItem.title, price: menuItem.price }] };
  const orderRes = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq);
  expect(orderRes.status).toBe(400);
  expect(fetchSpy).not.toHaveBeenCalled(); // never reaches the factory
});

test('create order rejects a store from another franchise', async () => {
  const other = await createFranchiseStore();
  const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, json: async () => ({}) });
  // Our franchise, but a store that belongs to a different franchise.
  const orderReq = { franchiseId, storeId: other.storeId, items: [{ menuId: menuItem.id, description: menuItem.title, price: menuItem.price }] };
  const orderRes = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq);
  expect(orderRes.status).toBe(400);
  expect(fetchSpy).not.toHaveBeenCalled();
});

test('create order factory failure', async () => {
  jest.spyOn(global, 'fetch').mockResolvedValue({ ok: false, json: async () => ({ reportUrl: 'http://report' }) });
  const orderReq = { franchiseId, storeId, items: [{ menuId: menuItem.id, description: menuItem.title, price: menuItem.price }] };

  const orderRes = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq);
  expect(orderRes.status).toBe(500);
  expect(orderRes.body.message).toBe('Failed to fulfill order at factory');
});

test('create order unauthorized', async () => {
  const orderRes = await request(app).post('/api/order').send({ franchiseId, storeId, items: [] });
  expect(orderRes.status).toBe(401);
});

test('get orders', async () => {
  const { token, user } = await registerUser();
  jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, json: async () => ({ reportUrl: 'http://report', jwt: 'factory.jwt.token' }) });
  const orderReq = { franchiseId, storeId, items: [{ menuId: menuItem.id, description: menuItem.title, price: menuItem.price }] };
  await request(app).post('/api/order').set('Authorization', `Bearer ${token}`).send(orderReq);

  const ordersRes = await request(app).get('/api/order').set('Authorization', `Bearer ${token}`);
  expect(ordersRes.status).toBe(200);
  expect(ordersRes.body.dinerId).toBe(user.id);
  expect(ordersRes.body.orders).toHaveLength(1);
  expect(ordersRes.body.orders[0].items[0]).toMatchObject({ menuId: menuItem.id, description: menuItem.title, price: menuItem.price });
});

test('get orders unauthorized', async () => {
  const ordersRes = await request(app).get('/api/order');
  expect(ordersRes.status).toBe(401);
});

describe('factory logging', () => {
  const logger = require('../logger');
  const orderReq = () => ({ franchiseId, storeId, items: [{ menuId: menuItem.id, description: menuItem.title, price: menuItem.price }] });
  const factoryLogs = (spy) => spy.mock.calls.filter((c) => c[1] === 'factory');

  test('logs factory request and response with the user', async () => {
    jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, status: 200, json: async () => ({ reportUrl: 'http://report', jwt: 'factory.jwt.token' }) });
    const logSpy = jest.spyOn(logger, 'log');
    await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq());

    const [[level, , data]] = factoryLogs(logSpy);
    expect(level).toBe('info');
    expect(data.user).toEqual({ id: diner.user.id, email: diner.user.email });
    expect(data.statusCode).toBe(200);
    expect(JSON.parse(data.reqBody)).toMatchObject({ diner: { id: diner.user.id }, order: orderReq() });
    expect(JSON.parse(data.resBody)).toEqual({ reportUrl: 'http://report', jwt: 'factory.jwt.token' });
  });

  test('logs an error when the factory call throws', async () => {
    jest.spyOn(global, 'fetch').mockRejectedValue(new Error('factory down'));
    const logSpy = jest.spyOn(logger, 'log');
    const res = await request(app).post('/api/order').set('Authorization', `Bearer ${diner.token}`).send(orderReq());

    expect(res.status).toBe(500);
    const [[level, , data]] = factoryLogs(logSpy);
    expect(level).toBe('error');
    expect(data.resBody).toContain('factory down');
  });
});
