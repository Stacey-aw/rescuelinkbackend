const crypto = require('node:crypto');
require('dotenv').config();
const express = require('express');
const { cert, getApps, initializeApp } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { FieldValue, getFirestore } = require('firebase-admin/firestore');
const {
  normalizeMpesaPhone,
  paymentStatusForResultCode,
  timestampToMillis,
} = require('./paymentHelpers');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const PAYMENT_COLLECTION = 'payments';
const EMERGENCY_COLLECTION = 'emergencyCases';
const RATE_LIMIT_MS = 15_000;
const QUERY_AFTER_MS = 70_000;
const QUERY_RETRY_MS = 30_000;
const CALLBACK_RESPONSE = { ResultCode: 0, ResultDesc: 'Accepted' };
let adminApp;
let oauthToken;
let oauthTokenExpiresAt = 0;

app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));

function getFrontendOrigin() {
  const value = process.env.FRONTEND_URL;
  if (!value || value.endsWith('/')) throw new Error('FRONTEND_URL must be configured as an origin without a trailing slash.');
  const parsed = new URL(value);
  if (parsed.protocol !== 'https:' || parsed.origin !== value) throw new Error('FRONTEND_URL must be an HTTPS origin without a path.');
  return value;
}

function cors(req, res, next) {
  const origin = req.get('Origin');
  if (!process.env.FRONTEND_URL) {
    if (origin || req.method === 'OPTIONS') return res.status(503).json({ error: 'Frontend origin is not configured on the backend.' });
    return next();
  }

  let allowedOrigin;
  try {
    allowedOrigin = getFrontendOrigin();
  } catch {
    return res.status(503).json({ error: 'Frontend origin is not configured on the backend.' });
  }

  if (origin && origin !== allowedOrigin) return res.status(403).json({ error: 'This origin is not allowed.' });
  if (origin === allowedOrigin) {
    res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
    res.setHeader('Vary', 'Origin');
  }

  if (req.method === 'OPTIONS') {
    if (origin !== allowedOrigin) return res.sendStatus(403);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    return res.sendStatus(204);
  }
  return next();
}

app.use(cors);

function getFirebaseApp() {
  if (adminApp) return adminApp;
  const { FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL, FIREBASE_PRIVATE_KEY } = process.env;
  if (!FIREBASE_PROJECT_ID || !FIREBASE_CLIENT_EMAIL || !FIREBASE_PRIVATE_KEY) {
    throw new Error('Firebase Admin credentials are not configured.');
  }

  adminApp = getApps()[0] || initializeApp({
    credential: cert({
      projectId: FIREBASE_PROJECT_ID,
      clientEmail: FIREBASE_CLIENT_EMAIL,
      privateKey: FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n'),
    }),
    projectId: FIREBASE_PROJECT_ID,
  });
  return adminApp;
}

function getDb() {
  return getFirestore(getFirebaseApp());
}

async function requireParamedic(req, res, next) {
  const authorization = req.get('Authorization') || '';
  const tokenMatch = authorization.match(/^Bearer\s+(.+)$/i);
  if (!tokenMatch) return res.status(401).json({ error: 'Sign in again to make a payment.' });

  try {
    const firebaseApp = getFirebaseApp();
    const decoded = await getAuth(firebaseApp).verifyIdToken(tokenMatch[1]);
    const profile = await getDb().collection('users').doc(decoded.uid).get();
    const user = profile.data();
    if (!profile.exists || user.deleted === true || user.role !== 'paramedic' || user.status !== 'approved') {
      return res.status(403).json({ error: 'Only approved paramedics can manage payments.' });
    }
    req.paramedicUid = decoded.uid;
    return next();
  } catch (error) {
    if (error && typeof error.code === 'string' && error.code.startsWith('auth/')) {
      return res.status(401).json({ error: 'Your sign-in has expired. Sign in again to continue.' });
    }
    return res.status(503).json({ error: 'Your account could not be verified right now. Try again shortly.' });
  }
}

function getDarajaSettings() {
  const {
    MPESA_CONSUMER_KEY,
    MPESA_CONSUMER_SECRET,
    MPESA_SHORTCODE,
    MPESA_PASSKEY,
    MPESA_CALLBACK_TOKEN,
    BACKEND_URL,
  } = process.env;
  const environment = process.env.MPESA_ENV || 'sandbox';
  if (!MPESA_CONSUMER_KEY || !MPESA_CONSUMER_SECRET || !MPESA_SHORTCODE || !MPESA_PASSKEY) {
    throw new Error('M-Pesa credentials are not configured on the backend.');
  }
  if (!MPESA_CALLBACK_TOKEN || !/^[A-Za-z0-9_-]{32,}$/.test(MPESA_CALLBACK_TOKEN)) {
    throw new Error('MPESA_CALLBACK_TOKEN must be an unguessable URL-safe token of at least 32 characters.');
  }
  if (!BACKEND_URL || BACKEND_URL.endsWith('/')) {
    throw new Error('BACKEND_URL must be configured without a trailing slash.');
  }

  const backend = new URL(BACKEND_URL);
  if (backend.protocol !== 'https:' || backend.origin !== BACKEND_URL) {
    throw new Error('BACKEND_URL must be an HTTPS origin without a path.');
  }
  if (!['sandbox', 'production'].includes(environment)) {
    throw new Error('MPESA_ENV must be either sandbox or production.');
  }

  return {
    consumerKey: MPESA_CONSUMER_KEY,
    consumerSecret: MPESA_CONSUMER_SECRET,
    shortCode: MPESA_SHORTCODE,
    passkey: MPESA_PASSKEY,
    callbackUrl: `${BACKEND_URL}/api/payments/callback/${encodeURIComponent(MPESA_CALLBACK_TOKEN)}`,
    baseUrl: environment === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke',
    transactionType: process.env.MPESA_TRANSACTION_TYPE || 'CustomerPayBillOnline',
  };
}

function darajaTimestamp() {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Africa/Nairobi',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(new Date());
  const fields = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  return `${fields.year}${fields.month}${fields.day}${fields.hour}${fields.minute}${fields.second}`;
}

function stkPassword(settings, timestamp) {
  return Buffer.from(`${settings.shortCode}${settings.passkey}${timestamp}`).toString('base64');
}

async function readJsonResponse(response, operation) {
  let body;
  try {
    body = await response.json();
  } catch {
    throw new Error(`${operation} returned an unreadable response.`);
  }
  if (!response.ok) {
    const safeMessage = typeof body.errorMessage === 'string' ? body.errorMessage : `${operation} failed.`;
    throw new Error(safeMessage);
  }
  return body;
}

async function getOAuthToken(settings) {
  if (oauthToken && oauthTokenExpiresAt > Date.now() + 60_000) return oauthToken;

  const credentials = Buffer.from(`${settings.consumerKey}:${settings.consumerSecret}`).toString('base64');
  const url = `${settings.baseUrl}/oauth/v1/generate?grant_type=client_credentials`;
  const response = await fetch(url, {
    headers: { Authorization: `Basic ${credentials}` },
    signal: AbortSignal.timeout(15_000),
  });
  const body = await readJsonResponse(response, 'M-Pesa authentication');
  if (typeof body.access_token !== 'string' || !body.access_token) {
    throw new Error('M-Pesa authentication did not return an access token.');
  }
  const expiresIn = Number(body.expires_in) || 3600;
  oauthToken = body.access_token;
  oauthTokenExpiresAt = Date.now() + expiresIn * 1000;
  return oauthToken;
}

async function mpesaRequest(settings, path, body) {
  const token = await getOAuthToken(settings);
  const response = await fetch(`${settings.baseUrl}${path}`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  });
  return readJsonResponse(response, 'M-Pesa request');
}

function callbackMetadata(callback) {
  const items = callback && callback.CallbackMetadata && Array.isArray(callback.CallbackMetadata.Item)
    ? callback.CallbackMetadata.Item
    : [];
  return Object.fromEntries(items
    .filter((item) => item && typeof item.Name === 'string')
    .map((item) => [item.Name, item.Value]));
}

function safeMessage(error) {
  if (error instanceof Error && error.message) return error.message;
  return 'The payment request could not be completed.';
}

function makeError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function asyncRoute(handler) {
  return (req, res) => {
    Promise.resolve(handler(req, res)).catch((error) => {
      res.status(error.status || 500).json({ error: safeMessage(error) });
    });
  };
}

function validAmount(amount) {
  return (typeof amount === 'number' || (typeof amount === 'string' && amount.trim() !== ''))
    && Number.isSafeInteger(Number(amount))
    && Number(amount) >= 1;
}

async function checkEmergencyOwnership(db, emergencyId, uid) {
  const snapshot = await db.collection(EMERGENCY_COLLECTION).doc(emergencyId).get();
  if (!snapshot.exists || snapshot.data().dispatcher_uid !== uid) {
    throw makeError(404, 'The emergency could not be found for your account.');
  }
  return snapshot.data();
}

async function enforceRateLimit(db, uid, stableReference) {
  const limitId = crypto.createHash('sha256').update(`${uid}:${stableReference}`).digest('hex');
  const ref = db.collection('paymentRateLimits').doc(limitId);
  const now = Date.now();
  await db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    const lastRequestAt = Number(snapshot.data()?.lastRequestAt || 0);
    if (lastRequestAt && now - lastRequestAt < RATE_LIMIT_MS) {
      throw makeError(429, 'Please wait a few seconds before sending another payment prompt for this emergency.');
    }
    transaction.set(ref, { uid, lastRequestAt: now, updatedAt: FieldValue.serverTimestamp() });
  });
}

async function assertNoPendingPayment(db, uid, emergencyId, clientRef) {
  const queries = [];
  if (emergencyId) queries.push(db.collection(PAYMENT_COLLECTION).where('emergencyId', '==', emergencyId).get());
  if (clientRef) queries.push(db.collection(PAYMENT_COLLECTION).where('clientRef', '==', clientRef).get());
  const snapshots = await Promise.all(queries);
  const pending = snapshots.flatMap((snapshot) => snapshot.docs)
    .some((item) => item.data().paramedicUid === uid && item.data().status === 'pending');
  if (pending) throw makeError(409, 'A payment prompt is already pending for this emergency. Check its status before trying again.');
}

function paymentForClient(id, data) {
  return {
    id,
    emergencyId: data.emergencyId || null,
    clientRef: data.clientRef || null,
    phone: data.phone || null,
    amount: data.amount,
    payerFirstName: data.payerFirstName,
    payerSecondName: data.payerSecondName || null,
    status: data.status,
    mpesaReceipt: data.mpesaReceipt || null,
    transactionDate: data.transactionDate || null,
    resultCode: data.resultCode ?? null,
    resultDesc: data.resultDesc || null,
    createdAt: new Date(timestampToMillis(data.createdAt)).toISOString(),
    updatedAt: new Date(timestampToMillis(data.updatedAt)).toISOString(),
    reconciliationError: data.reconciliationError || null,
  };
}

async function reconcilePayment(db, paymentRef, paymentData) {
  if (paymentData.status !== 'pending') return;
  const createdAt = timestampToMillis(paymentData.createdAt);
  if (!createdAt || Date.now() - createdAt < QUERY_AFTER_MS || !paymentData.checkoutRequestId) return;

  const lockTime = Date.now();
  const claimed = await db.runTransaction(async (transaction) => {
    const currentSnapshot = await transaction.get(paymentRef);
    if (!currentSnapshot.exists) return false;
    const current = currentSnapshot.data();
    if (current.status !== 'pending') return false;
    const lastQueryAt = Number(current.lastQueryAt || 0);
    if (lastQueryAt && lockTime - lastQueryAt < QUERY_RETRY_MS) return false;
    transaction.update(paymentRef, { lastQueryAt: lockTime, reconciliationError: null, updatedAt: FieldValue.serverTimestamp() });
    return true;
  });
  if (!claimed) return;

  try {
    const settings = getDarajaSettings();
    const timestamp = darajaTimestamp();
    const response = await mpesaRequest(settings, '/mpesa/stkpushquery/v1/query', {
      BusinessShortCode: settings.shortCode,
      Password: stkPassword(settings, timestamp),
      Timestamp: timestamp,
      CheckoutRequestID: paymentData.checkoutRequestId,
    });

    if (response.ResultCode === undefined || response.ResultCode === null || response.ResultCode === '') return;
    const resultCode = String(response.ResultCode);
    const resultDesc = typeof response.ResultDesc === 'string' ? response.ResultDesc.slice(0, 500) : '';
    await db.runTransaction(async (transaction) => {
      const currentSnapshot = await transaction.get(paymentRef);
      if (!currentSnapshot.exists || currentSnapshot.data().status !== 'pending') return;
      transaction.update(paymentRef, {
        status: paymentStatusForResultCode(resultCode),
        resultCode,
        resultDesc,
        updatedAt: FieldValue.serverTimestamp(),
      });
    });
  } catch {
    await paymentRef.update({
      reconciliationError: 'M-Pesa status could not be checked. We will try again.',
      updatedAt: FieldValue.serverTimestamp(),
    }).catch(() => console.error('M-Pesa reconciliation error could not be recorded.'));
  }
}

async function attachClientPayments(db, uid, emergencyId, clientRef) {
  if (!clientRef) return [];
  const snapshot = await db.collection(PAYMENT_COLLECTION).where('clientRef', '==', clientRef).get();
  const matching = snapshot.docs.filter((item) => item.data().paramedicUid === uid);
  const writes = matching.filter((item) => item.data().emergencyId !== emergencyId);
  await Promise.all(writes.map((item) => item.ref.update({
    emergencyId,
    updatedAt: FieldValue.serverTimestamp(),
  })));
  return matching;
}

app.get('/health', (_req, res) => res.status(200).json({ status: 'ok' }));

app.post('/api/payments/callback/:callbackToken', asyncRoute(async (req, res) => {
  res.status(200).json(CALLBACK_RESPONSE);
  const configuredToken = process.env.MPESA_CALLBACK_TOKEN || '';
  const receivedToken = String(req.params.callbackToken || '');
  const validToken = configuredToken.length >= 32
    && receivedToken.length === configuredToken.length
    && crypto.timingSafeEqual(Buffer.from(receivedToken), Buffer.from(configuredToken));
  if (!validToken) return;

  const callback = req.body?.Body?.stkCallback;
  if (!callback || typeof callback.CheckoutRequestID !== 'string' || callback.ResultCode === undefined) return;

  try {
    const db = getDb();
    const match = await db.collection(PAYMENT_COLLECTION)
      .where('checkoutRequestId', '==', callback.CheckoutRequestID)
      .limit(1)
      .get();
    if (match.empty) return;

    const paymentRef = match.docs[0].ref;
    const resultCode = String(callback.ResultCode);
    const resultDesc = typeof callback.ResultDesc === 'string' ? callback.ResultDesc.slice(0, 500) : '';
    const metadata = callbackMetadata(callback);
    const callbackPhone = normalizeMpesaPhone(String(metadata.PhoneNumber ?? ''));
    const transactionDate = metadata.TransactionDate === undefined ? null : String(metadata.TransactionDate);
    const receipt = typeof metadata.MpesaReceiptNumber === 'string' ? metadata.MpesaReceiptNumber : null;

    await db.runTransaction(async (transaction) => {
      const currentSnapshot = await transaction.get(paymentRef);
      if (!currentSnapshot.exists || currentSnapshot.data().status !== 'pending') return;
      const update = {
        status: paymentStatusForResultCode(resultCode),
        resultCode,
        resultDesc,
        updatedAt: FieldValue.serverTimestamp(),
      };
      if (receipt) update.mpesaReceipt = receipt;
      if (transactionDate) update.transactionDate = transactionDate;
      if (callbackPhone) update.phone = callbackPhone;
      transaction.update(paymentRef, update);
    });
  } catch {
    console.error('M-Pesa callback processing failed.');
  }
}));

app.post('/api/payments/stk-push', requireParamedic, asyncRoute(async (req, res) => {
  const phone = normalizeMpesaPhone(req.body?.phone);
  if (!phone) {
    throw makeError(400, 'Enter a valid Kenyan M-Pesa number, such as 0712345678 or 254712345678.');
  }
  if (!validAmount(req.body?.amount)) throw makeError(400, 'Enter a whole-number amount of at least KES 1.');
  if (typeof req.body?.firstName !== 'string' || !req.body.firstName.trim()) {
    throw makeError(400, 'Payer first name is required.');
  }
  const firstName = req.body.firstName.trim().slice(0, 80);
  const secondName = typeof req.body.secondName === 'string' && req.body.secondName.trim()
    ? req.body.secondName.trim().slice(0, 80)
    : null;
  const emergencyId = typeof req.body.emergencyId === 'string' && req.body.emergencyId.trim()
    ? req.body.emergencyId.trim()
    : null;
  const suppliedClientRef = typeof req.body.clientRef === 'string' && req.body.clientRef.trim()
    ? req.body.clientRef.trim()
    : null;
  if (!emergencyId && !suppliedClientRef) {
    throw makeError(400, 'An emergency ID or client reference is required.');
  }
  if (suppliedClientRef && suppliedClientRef.length > 120) {
    throw makeError(400, 'The emergency reference is invalid.');
  }

  const db = getDb();
  const emergency = emergencyId ? await checkEmergencyOwnership(db, emergencyId, req.paramedicUid) : null;
  const clientRef = suppliedClientRef || emergency?.payment_client_ref || null;
  const stableReference = emergency?.payment_client_ref || clientRef || emergencyId;
  const settings = getDarajaSettings();
  await assertNoPendingPayment(db, req.paramedicUid, emergencyId, clientRef);
  await enforceRateLimit(db, req.paramedicUid, stableReference);

  const paymentRef = db.collection(PAYMENT_COLLECTION).doc();
  const amount = Number(req.body.amount);
  await paymentRef.set({
    id: paymentRef.id,
    paramedicUid: req.paramedicUid,
    emergencyId,
    clientRef,
    phone,
    amount,
    payerFirstName: firstName,
    payerSecondName: secondName,
    callbackPayerName: null,
    status: 'pending',
    mpesaReceipt: null,
    transactionDate: null,
    checkoutRequestId: null,
    merchantRequestId: null,
    resultCode: null,
    resultDesc: null,
    createdAt: FieldValue.serverTimestamp(),
    updatedAt: FieldValue.serverTimestamp(),
  });

  try {
    const timestamp = darajaTimestamp();
    const response = await mpesaRequest(settings, '/mpesa/stkpush/v1/processrequest', {
      BusinessShortCode: settings.shortCode,
      Password: stkPassword(settings, timestamp),
      Timestamp: timestamp,
      TransactionType: settings.transactionType,
      Amount: amount,
      PartyA: phone,
      PartyB: settings.shortCode,
      PhoneNumber: phone,
      CallBackURL: settings.callbackUrl,
      AccountReference: 'RescueLink',
      TransactionDesc: 'Paramedic emergency payment',
    });

    if (String(response.ResponseCode) !== '0' || !response.CheckoutRequestID) {
      const description = typeof response.ResponseDescription === 'string'
        ? response.ResponseDescription.slice(0, 500)
        : 'M-Pesa did not accept the payment request.';
      await paymentRef.update({
        status: 'failed',
        resultCode: response.ResponseCode === undefined ? null : String(response.ResponseCode),
        resultDesc: description,
        updatedAt: FieldValue.serverTimestamp(),
      });
      throw makeError(502, description);
    }

    await paymentRef.update({
      checkoutRequestId: String(response.CheckoutRequestID),
      merchantRequestId: typeof response.MerchantRequestID === 'string' ? response.MerchantRequestID : null,
      updatedAt: FieldValue.serverTimestamp(),
    });
    return res.status(201).json({ id: paymentRef.id, status: 'pending' });
  } catch (error) {
    const snapshot = await paymentRef.get();
    if (snapshot.exists && snapshot.data().status === 'pending') {
      await paymentRef.update({
        status: 'failed',
        resultDesc: safeMessage(error).slice(0, 500),
        updatedAt: FieldValue.serverTimestamp(),
      });
    }
    throw error.status ? error : makeError(502, safeMessage(error));
  }
}));

app.get('/api/payments/emergency/:emergencyId', requireParamedic, asyncRoute(async (req, res) => {
  const db = getDb();
  const emergency = await checkEmergencyOwnership(db, req.params.emergencyId, req.paramedicUid);
  const byEmergency = await db.collection(PAYMENT_COLLECTION)
    .where('emergencyId', '==', req.params.emergencyId)
    .get();
  const linkedByReference = await attachClientPayments(
    db,
    req.paramedicUid,
    req.params.emergencyId,
    emergency.payment_client_ref,
  );
  const documents = new Map();
  for (const item of [...byEmergency.docs, ...linkedByReference]) {
    if (item.data().paramedicUid === req.paramedicUid) documents.set(item.id, item);
  }
  const payments = [...documents.values()]
    .map((item) => ({ ref: item.ref, data: item.data() }))
    .sort((a, b) => timestampToMillis(b.data.createdAt) - timestampToMillis(a.data.createdAt));
  for (const { ref, data } of payments) {
    void reconcilePayment(db, ref, data).catch(() => console.error('M-Pesa status reconciliation failed.'));
  }
  const latest = await Promise.all(payments.map(async ({ ref }) => {
    const snapshot = await ref.get();
    return { id: ref.id, data: snapshot.data() };
  }));
  return res.json({ payments: latest.map(({ id, data }) => paymentForClient(id, data)) });
}));

app.get('/api/payments/:id', requireParamedic, asyncRoute(async (req, res) => {
  const db = getDb();
  const ref = db.collection(PAYMENT_COLLECTION).doc(req.params.id);
  const snapshot = await ref.get();
  if (!snapshot.exists || snapshot.data().paramedicUid !== req.paramedicUid) {
    throw makeError(404, 'The payment could not be found.');
  }
  void reconcilePayment(db, ref, snapshot.data()).catch(() => console.error('M-Pesa status reconciliation failed.'));
  const latest = await ref.get();
  return res.json(paymentForClient(latest.id, latest.data()));
}));

const reconciliationInterval = setInterval(async () => {
  if (!process.env.FIREBASE_PROJECT_ID || !process.env.FIREBASE_CLIENT_EMAIL || !process.env.FIREBASE_PRIVATE_KEY) return;
  try {
    const db = getDb();
    const snapshot = await db.collection(PAYMENT_COLLECTION).where('status', '==', 'pending').get();
    await Promise.all(snapshot.docs.map((payment) => reconcilePayment(db, payment.ref, payment.data())));
  } catch {
    console.error('Background M-Pesa reconciliation could not run.');
  }
}, 30_000);
reconciliationInterval.unref();

app.use((error, _req, res, _next) => {
  if (res.headersSent) return;
  if (_req.path.startsWith('/api/payments/callback/')) return res.status(200).json(CALLBACK_RESPONSE);
  const status = Number(error.status) || 500;
  res.status(status).json({ error: status === 500 ? 'The request could not be completed right now.' : safeMessage(error) });
});

app.listen(PORT, () => {
  console.info(`Rescue Link backend listening on port ${PORT}.`);
});

module.exports = { app, darajaTimestamp, stkPassword };
