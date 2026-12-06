const request = require('supertest');
const app = require('../service');
const logger = require('../logger');
const { TRAP_PATHS, BAIT, CANARY } = require('../honeypot');

afterEach(() => jest.restoreAllMocks());

const honeypotLogs = (spy) => spy.mock.calls.filter((c) => c[1] === 'honeypot').map((c) => c[2]);
const silentTraps = TRAP_PATHS.filter((path) => !BAIT[path]);

test.each(silentTraps)('%s is a trap that looks like a normal 404', async (path) => {
  const logSpy = jest.spyOn(logger, 'log');
  const res = await request(app).get(path);

  expect(res.status).toBe(404);
  expect(res.body).toEqual({ message: 'unknown endpoint' });
  expect(honeypotLogs(logSpy)).toEqual([expect.objectContaining({ baited: false })]);
});

test('/.env serves bait containing the canary credentials', async () => {
  const logSpy = jest.spyOn(logger, 'log');
  const res = await request(app).get('/.env');

  expect(res.status).toBe(200);
  expect(res.headers['content-type']).toMatch(/text\/plain/);
  expect(res.text).toContain(`ADMIN_EMAIL=${CANARY.email}`);
  expect(res.text).toContain(`ADMIN_PASSWORD=${CANARY.password}`);
  expect(res.text).toContain(`JWT_SECRET=${CANARY.jwtSecret}`);
  expect(honeypotLogs(logSpy)).toEqual([expect.objectContaining({ baited: true, path: '/.env' })]);
});

test('bait is only served to GET', async () => {
  const logSpy = jest.spyOn(logger, 'log');
  const res = await request(app).post('/.env');

  expect(res.status).toBe(404);
  expect(honeypotLogs(logSpy)).toEqual([expect.objectContaining({ baited: false })]);
});

test('records what the visitor sent', async () => {
  const logSpy = jest.spyOn(logger, 'log');
  await request(app)
    .post('/wp-login.php?redirect_to=x')
    .set('User-Agent', 'sqlmap/1.8')
    // A spoofed address first, then the real one the load balancer appended.
    .set('X-Forwarded-For', '203.0.113.7, 198.51.100.9')
    .send({ log: 'admin' });

  const [data] = honeypotLogs(logSpy);
  expect(data.ip).toBe('198.51.100.9');
  expect(data.userAgent).toBe('sqlmap/1.8');
  expect(data.method).toBe('POST');
  expect(data.path).toBe('/wp-login.php?redirect_to=x');
  expect(data.query).toEqual({ redirect_to: 'x' });
  expect(data.reqBody).toContain('admin');
});

test('ordinary unknown paths and real routes are not traps', async () => {
  const logSpy = jest.spyOn(logger, 'log');
  await request(app).get('/not-a-real-page');
  await request(app).get('/');
  expect(honeypotLogs(logSpy)).toHaveLength(0);
});

describe('canary tripwire', () => {
  const jwt = require('jsonwebtoken');
  const { registerUser } = require('./testUtils');
  const tripwires = (spy) => spy.mock.calls.filter((c) => c[1] === 'honeypot' && c[2].tripwire);

  test('logging in with canary credentials fires the tripwire but fails like any unknown user', async () => {
    const strangerRes = await request(app).put('/api/auth').send({ email: 'nobody-here@test.com', password: 'guess' });

    const logSpy = jest.spyOn(logger, 'log');
    const canaryRes = await request(app).put('/api/auth').send({ email: CANARY.email, password: CANARY.password });

    // Stealth: the attacker gets exactly what any failed login gets.
    expect(canaryRes.status).toBe(strangerRes.status);
    expect(canaryRes.body).toEqual(strangerRes.body);

    const [[level, , data]] = tripwires(logSpy);
    expect(level).toBe('error');
    expect(data.tripwire).toBe('canaryCredentials');
  });

  test('the canary password alone fires the tripwire', async () => {
    const logSpy = jest.spyOn(logger, 'log');
    await request(app).put('/api/auth').send({ email: 'someone@test.com', password: CANARY.password });
    expect(tripwires(logSpy)).toHaveLength(1);
  });

  test('a token forged with the canary secret fires the tripwire but is rejected like any bad token', async () => {
    const forged = jwt.sign({ id: 1, email: CANARY.email, roles: [{ role: 'admin' }] }, CANARY.jwtSecret);
    const bogusRes = await request(app).get('/api/user/me').set('Authorization', 'Bearer not-a-token');

    const logSpy = jest.spyOn(logger, 'log');
    const forgedRes = await request(app).get('/api/user/me').set('Authorization', `Bearer ${forged}`);

    expect(forgedRes.status).toBe(401);
    expect(forgedRes.body).toEqual(bogusRes.body);
    const [[level, , data]] = tripwires(logSpy);
    expect(level).toBe('error');
    expect(data.tripwire).toBe('forgedToken');
  });

  test('real users never trip it', async () => {
    const { user, token } = await registerUser();
    const logSpy = jest.spyOn(logger, 'log');
    await request(app).put('/api/auth').send({ email: user.email, password: user.password });
    await request(app).get('/api/user/me').set('Authorization', `Bearer ${token}`);
    expect(tripwires(logSpy)).toHaveLength(0);
  });
});

test('counts honeypot events by how far the visitor got', async () => {
  const metrics = require('../metrics');
  const counts = () => {
    const metric = metrics.collectMetrics().find((m) => m.name === 'honeypot_events');
    return Object.fromEntries(metric.sum.dataPoints.map((dp) => [dp.attributes.find((a) => a.key === 'kind').value.stringValue, dp.asInt]));
  };
  const before = counts();

  await request(app).get('/wp-login.php');
  await request(app).get('/.env');
  await request(app).put('/api/auth').send({ email: CANARY.email, password: CANARY.password });

  expect(counts()).toEqual({ scan: before.scan + 1, bait: before.bait + 1, tripwire: before.tripwire + 1 });
});
