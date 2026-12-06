const express = require('express');
const jwt = require('jsonwebtoken');
const config = require('./config.js');
const logger = require('./logger.js');
const metrics = require('./metrics.js');

// Paths that automated scanners probe for. JWT Pizza uses none of them, so no
// real user or frontend ever requests one: every hit here is a scanner or an
// attacker. That is what makes a honeypot useful: almost no false positives.
const TRAP_PATHS = [
  '/.env', // leaked environment files with database passwords and API keys
  '/.git/config', // exposed git repos leak source code
  '/wp-login.php', // WordPress login, the most scanned path on the internet
  '/wp-admin',
  '/phpmyadmin', // database admin panel
  '/admin',
  '/api/admin', // looks like it belongs to our own API
  '/server-status', // Apache status page
  '/config.json',
  '/backup.sql', // database dumps left on the server
];

// Canary credentials: fake secrets that exist only in the bait below. No real
// account uses them, so anyone who ever tries them must have taken them from
// the bait. Set your own in config.js (honeypot.canaryEmail, ...) so they
// can't be read from this public source file.
const CANARY = {
  email: config.honeypot?.canaryEmail ?? 'ops-admin@jwt.pizza',
  password: config.honeypot?.canaryPassword ?? 'Pizz4Adm1n!2025',
  jwtSecret: config.honeypot?.canaryJwtSecret ?? 'b7f3c91e04d2a8f65e1c7b93d0a4f8e2',
};

// Bait: instead of a 404, these paths serve what a misconfigured server would
// leak. It has to be believable: the usual variable names, plausible values,
// and the canary credentials mixed in with harmless-looking settings.
const BAIT = {
  '/.env': {
    contentType: 'text/plain',
    body: [
      'NODE_ENV=production',
      'PORT=80',
      'DB_HOST=pizza-db.cluster-c9x2kq.us-east-1.rds.amazonaws.com',
      'DB_USER=pizza_app',
      'DB_PASSWORD=Sl1ceOfL1fe#88',
      'DB_NAME=pizza',
      `JWT_SECRET=${CANARY.jwtSecret}`,
      '# bootstrap admin, remove after setup',
      `ADMIN_EMAIL=${CANARY.email}`,
      `ADMIN_PASSWORD=${CANARY.password}`,
      '',
    ].join('\n'),
  },
};

const honeypotRouter = express.Router();

// Only GET serves bait. A POST to /.env would be strange for a real leak, so
// it falls through to the plain 404 trap below.
honeypotRouter.get(Object.keys(BAIT), (req, res) => {
  const bait = BAIT[req.path];
  logger.honeypotLogger(req, { baited: true });
  metrics.honeypotEvent('bait');
  res.type(bait.contentType).send(bait.body);
});

honeypotRouter.all(TRAP_PATHS, (req, res) => {
  logger.honeypotLogger(req, { baited: false });
  metrics.honeypotEvent('scan');
  // Answer exactly like a normal unknown path, so the visitor can't tell
  // this path is watched.
  res.status(404).json({ message: 'unknown endpoint' });
});

// Tripwire: watches every request for the canary values coming back. A match
// proves the sender read the bait, so it logs at error level. It never changes
// the response: the canary admin doesn't exist and a forged token was never
// issued, so the real routes already fail it exactly as they would any wrong
// password or bad token. The attacker can't tell they were noticed.
// Must run after express.json() so req.body is parsed.
function canaryTripwire(req, res, next) {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  if (body.email === CANARY.email || body.password === CANARY.password) {
    logger.honeypotLogger(req, { tripwire: 'canaryCredentials' }, 'error');
    metrics.honeypotEvent('tripwire');
  }

  const token = req.headers.authorization?.split(' ')[1];
  if (token && signedWithCanarySecret(token)) {
    logger.honeypotLogger(req, { tripwire: 'forgedToken' }, 'error');
    metrics.honeypotEvent('tripwire');
  }
  next();
}

// A token that verifies with the canary secret was forged by someone who
// believed the bait's JWT_SECRET was real.
function signedWithCanarySecret(token) {
  try {
    jwt.verify(token, CANARY.jwtSecret);
    return true;
  } catch {
    return false;
  }
}

module.exports = { honeypotRouter, canaryTripwire, TRAP_PATHS, BAIT, CANARY };
