const express = require('express');
const { authRouter, setAuthUser } = require('./routes/authRouter.js');
const orderRouter = require('./routes/orderRouter.js');
const franchiseRouter = require('./routes/franchiseRouter.js');
const userRouter = require('./routes/userRouter.js');
const version = require('./version.json');
const metrics = require('./metrics.js');
const logger = require('./logger.js');
const { honeypotRouter, canaryTripwire } = require('./honeypot.js');

const app = express();
// Production runs behind one AWS load balancer, which appends the real client
// address to X-Forwarded-For. Trusting exactly one hop makes req.ip that
// address and ignores anything the client wrote in the header itself.
// Change this if a proxy is added or removed (for example, CloudFront).
app.set('trust proxy', 1);
app.use(metrics.requestTracker);
app.use(express.json());
app.use(logger.httpLogger);
app.use(setAuthUser);
app.use(metrics.activeUserTracker);
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

// Trap paths go before the real routes so they can't be shadowed by them.
app.use(honeypotRouter);
app.use(canaryTripwire);

const apiRouter = express.Router();
app.use('/api', apiRouter);
apiRouter.use('/auth', authRouter);
apiRouter.use('/user', userRouter);
apiRouter.use('/order', orderRouter);
apiRouter.use('/franchise', franchiseRouter);

apiRouter.use('/docs', (req, res) => {
  res.json({
    version: version.version,
    endpoints: [...authRouter.docs, ...userRouter.docs, ...orderRouter.docs, ...franchiseRouter.docs],
  });
});

app.get('/', (req, res) => {
  res.json({
    message: 'welcome to JWT Pizza',
    version: version.version,
  });
});

app.use('*', (req, res) => {
  res.status(404).json({
    message: 'unknown endpoint',
  });
});

// Default error handler for all exceptions and errors.
app.use((err, req, res, next) => {
  logger.unhandledErrorLogger(err, req);
  // The stack goes to the logs only; never send internals to the client.
  const statusCode = err.statusCode ?? 500;
  res.status(statusCode).json({ message: statusCode < 500 ? err.message : 'internal server error' });
  next();
});

module.exports = app;
