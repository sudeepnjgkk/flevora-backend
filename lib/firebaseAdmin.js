const admin = require('firebase-admin');

function initAdmin() {
  if (admin.apps.length > 0) return admin.app();

  const projectId = process.env.FIREBASE_PROJECT_ID;
  const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
  const rawKey = process.env.FIREBASE_PRIVATE_KEY;

  if (!projectId || !clientEmail || !rawKey) {
    throw new Error('Missing Firebase Admin environment variables.');
  }

  return admin.initializeApp({
    credential: admin.credential.cert({
      projectId,
      clientEmail,
      privateKey: rawKey.replace(/\\n/g, '\n'),
    }),
  });
}

function getAdmin() {
  initAdmin();
  return {
    adminAuth: admin.auth(),
    adminDb: admin.firestore(),
    FieldValue: admin.firestore.FieldValue,
  };
}

async function verifyFirebaseBearer(req) {
  const header = req.headers.authorization || req.headers.Authorization || '';
  if (!header.startsWith('Bearer ')) {
    const err = new Error('Missing Authorization Bearer token.');
    err.status = 401;
    throw err;
  }
  const idToken = header.slice(7).trim();
  if (!idToken) {
    const err = new Error('Empty Firebase ID token.');
    err.status = 401;
    throw err;
  }
  const { adminAuth } = getAdmin();
  try {
    return await adminAuth.verifyIdToken(idToken);
  } catch {
    const err = new Error('Invalid or expired Firebase ID token.');
    err.status = 401;
    throw err;
  }
}

module.exports = { getAdmin, verifyFirebaseBearer };
