const crypto = require('crypto');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const OTP_TTL_MS = 5 * 60_000;
const OTP_COOLDOWN_MS = 60_000;
const MAX_OTP_ATTEMPTS = 5;
const RECENT_AUTH_SEC = 600;
const RECOVERY_COUNT = 8;

function getOtpSecret() {
  return process.env.SECURITY_OTP_SECRET || process.env.CRON_SECRET || process.env.FIREBASE_PRIVATE_KEY || 'flevora_otp_dev_fallback';
}

function hashSecretValue(uid, value) {
  return crypto.createHmac('sha256', getOtpSecret()).update(`${uid}:${String(value).trim().toUpperCase()}`).digest('hex');
}

function safeEqualHex(a, b) {
  try {
    const ba = Buffer.from(String(a), 'hex');
    const bb = Buffer.from(String(b), 'hex');
    return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
  } catch {
    return false;
  }
}

function isEmailConfigured() {
  return Boolean(process.env.RESEND_API_KEY && process.env.SECURITY_EMAIL_FROM);
}

async function sendSecurityEmail(toEmail, otpCode, purpose) {
  if (!isEmailConfigured()) {
    const err = new Error('Email OTP delivery is not configured on the server.');
    err.status = 503;
    err.code = 'EMAIL_NOT_CONFIGURED';
    throw err;
  }
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: process.env.SECURITY_EMAIL_FROM,
      to: [toEmail],
      subject: `Flevora Security Code: ${otpCode}`,
      html: `<div style="font-family:sans-serif;padding:16px"><h2>Flevora Security Verification</h2><p>Purpose: <b>${purpose}</b></p><p style="font-size:28px;font-weight:bold;letter-spacing:4px">${otpCode}</p><p>This code expires in 5 minutes. Never share this code with anyone.</p></div>`,
    }),
  });
  if (!res.ok) {
    const err = new Error('Failed to deliver verification email.');
    err.status = 502;
    throw err;
  }
}

async function logSecurityEvent(adminDb, FieldValue, uid, type, summary, meta = {}) {
  await adminDb.collection('users').doc(uid).collection('security_events').add({
    type,
    summary,
    meta,
    createdAtMs: Date.now(),
    createdAt: FieldValue.serverTimestamp(),
  }).catch(() => {});
}

async function generateRecoveryCodes(adminDb, uid) {
  const col = adminDb.collection('users').doc(uid).collection('recovery_codes');
  const old = await col.get();
  const delBatch = adminDb.batch();
  old.docs.forEach((d) => delBatch.delete(d.ref));
  if (!old.empty) await delBatch.commit();

  const rawCodes = [];
  const addBatch = adminDb.batch();
  for (let i = 0; i < RECOVERY_COUNT; i++) {
    const raw = `${crypto.randomBytes(2).toString('hex').toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    rawCodes.push(raw);
    const ref = col.doc();
    addBatch.set(ref, {
      codeHash: hashSecretValue(uid, raw),
      used: false,
      createdAtMs: Date.now(),
    });
  }
  await addBatch.commit();
  return rawCodes;
}

function requireRecentAuth(decoded) {
  const nowSec = Math.floor(Date.now() / 1000);
  if (!decoded.auth_time || nowSec - decoded.auth_time > RECENT_AUTH_SEC) {
    const err = new Error('Recent authentication required. Please sign in again.');
    err.status = 403;
    err.code = 'REAUTH_REQUIRED';
    throw err;
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST' && req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  let decoded;
  try {
    decoded = await verifyFirebaseBearer(req);
  } catch (err) {
    return res.status(err.status || 401).json({ error: err.message });
  }

  const uid = decoded.uid;
  const { adminAuth, adminDb, FieldValue } = getAdmin();
  const userRef = adminDb.collection('users').doc(uid);
  const sessCol = userRef.collection('security_sessions');
  const settingsRef = userRef.collection('security_settings').doc('private');

  if (req.method === 'GET') {
    try {
      const currentSessionId = String(req.query?.sessionId || '').trim();
      const [sSnap, setSnap, rcSnap] = await Promise.all([
        sessCol.orderBy('lastActiveAtMs', 'desc').limit(25).get(),
        settingsRef.get(),
        userRef.collection('recovery_codes').where('used', '==', false).get(),
      ]);
      const sessions = sSnap.docs.map((d) => {
        const x = d.data();
        return {
          sessionId: d.id,
          deviceName: x.deviceName || 'Device',
          operatingSystem: x.operatingSystem || 'Android',
          operatingSystemVersion: x.operatingSystemVersion || '',
          appVersion: x.appVersion || '1.0.0',
          status: x.status || 'active',
          createdAtMs: x.createdAtMs || 0,
          lastActiveAtMs: x.lastActiveAtMs || 0,
          twoFactorVerified: Boolean(x.twoFactorVerified),
          isCurrentDevice: Boolean(currentSessionId && d.id === currentSessionId),
        };
      });
      const sec = setSnap.exists ? setSnap.data() : {};
      return res.status(200).json({
        ok: true,
        sessions,
        twoFactor: {
          enabled: Boolean(sec.email2faEnabled),
          email: decoded.email || '',
          recoveryCodesRemaining: rcSnap.size,
          emailProviderConfigured: isEmailConfigured(),
        },
      });
    } catch {
      return res.status(500).json({ error: 'Failed to fetch security sessions.' });
    }
  }
    const body = req.body || {};
  const action = String(body.action || '').trim();

  try {
    if (action === 'registerSession') {
      const now = Date.now();
      const sessionId = String(body.sessionId || '').trim().slice(0, 80) || crypto.randomUUID();
      const setSnap = await settingsRef.get();
      const twoFaEnabled = Boolean(setSnap.exists && setSnap.data()?.email2faEnabled);
      const ref = sessCol.doc(sessionId);
      const existing = await ref.get();

      const payload = {
        sessionId,
        ownerUid: uid,
        deviceId: String(body.deviceId || '').slice(0, 80),
        deviceName: String(body.deviceName || 'Android Device').slice(0, 80),
        operatingSystem: String(body.operatingSystem || 'Android').slice(0, 30),
        operatingSystemVersion: String(body.operatingSystemVersion || '').slice(0, 30),
        appVersion: String(body.appVersion || '1.0.0').slice(0, 20),
        deviceType: String(body.deviceType || 'phone').slice(0, 20),
        status: 'active',
        lastActiveAtMs: now,
        lastSeenAtMs: now,
        lastAuthenticationAtMs: (decoded.auth_time || Math.floor(now / 1000)) * 1000,
        twoFactorVerified: existing.exists ? Boolean(existing.data()?.twoFactorVerified) : !twoFaEnabled,
        updatedAt: FieldValue.serverTimestamp(),
      };
      if (!existing.exists) {
        payload.createdAtMs = now;
        payload.createdAt = FieldValue.serverTimestamp();
        await logSecurityEvent(adminDb, FieldValue, uid, 'new_session', `Logged in on ${payload.deviceName}`);
      }
      await ref.set(payload, { merge: true });
      return res.status(200).json({
        ok: true,
        sessionId,
        twoFactorRequired: twoFaEnabled && !payload.twoFactorVerified,
      });
    }

    if (action === 'updateSessionActivity') {
      const sessionId = String(body.sessionId || '').trim();
      if (!sessionId) return res.status(400).json({ error: 'sessionId is required.' });
      const ref = sessCol.doc(sessionId);
      const snap = await ref.get();
      if (!snap.exists || snap.data()?.ownerUid !== uid) return res.status(404).json({ error: 'Session not found.' });
      if (snap.data().status !== 'active') return res.status(401).json({ error: 'Session revoked.', code: 'SESSION_REVOKED' });
      const now = Date.now();
      if (now - (snap.data().lastActiveAtMs || 0) >= 60_000) {
        await ref.update({ lastActiveAtMs: now, lastSeenAtMs: now, updatedAt: FieldValue.serverTimestamp() });
      }
      return res.status(200).json({ ok: true });
    }

    if (action === 'logoutSession') {
      const targetId = String(body.targetSessionId || '').trim();
      if (!targetId) return res.status(400).json({ error: 'targetSessionId is required.' });
      const ref = sessCol.doc(targetId);
      const snap = await ref.get();
      if (!snap.exists || snap.data()?.ownerUid !== uid) return res.status(404).json({ error: 'Session not found.' });
      const now = Date.now();
      await ref.update({ status: 'revoked', revokedAtMs: now, revocationReason: 'user_logout_device' });
      if (snap.data()?.deviceId) {
        await userRef.collection('devices').doc(snap.data().deviceId).delete().catch(() => {});
      }
      await logSecurityEvent(adminDb, FieldValue, uid, 'device_logged_out', `Logged out ${snap.data()?.deviceName || 'device'}`);
      return res.status(200).json({ ok: true, targetSessionId: targetId });
    }

    if (action === 'logoutAllOtherSessions') {
      const currentSessionId = String(body.currentSessionId || '').trim();
      const now = Date.now();
      const activeSnap = await sessCol.where('status', '==', 'active').get();
      const b = adminDb.batch();
      let count = 0;
      let keepDeviceId = '';
      activeSnap.docs.forEach((d) => {
        if (d.id === currentSessionId) {
          keepDeviceId = d.data()?.deviceId || '';
          return;
        }
        count++;
        b.update(d.ref, { status: 'revoked', revokedAtMs: now, revocationReason: 'logout_all_other_devices' });
      });
      await b.commit();

      const devSnap = await userRef.collection('devices').get();
      const dbatch = adminDb.batch();
      devSnap.docs.forEach((d) => { if (d.id !== keepDeviceId) dbatch.delete(d.ref); });
      await dbatch.commit();

      await settingsRef.set({ minSessionIssuedAtMs: now, updatedAtMs: now }, { merge: true });
      await logSecurityEvent(adminDb, FieldValue, uid, 'other_devices_logged_out', `Logged out ${count} other session(s)`);
      return res.status(200).json({ ok: true, revokedCount: count });
    }

    if (action === 'revokeAllSessions') {
      const now = Date.now();
      const activeSnap = await sessCol.where('status', '==', 'active').get();
      const b = adminDb.batch();
      activeSnap.docs.forEach((d) => b.update(d.ref, { status: 'revoked', revokedAtMs: now, revocationReason: 'revoke_all_sessions' }));
      await b.commit();

      const devSnap = await userRef.collection('devices').get();
      const dbatch = adminDb.batch();
      devSnap.docs.forEach((d) => dbatch.delete(d.ref));
      await dbatch.commit();

      await adminAuth.revokeRefreshTokens(uid);
      await logSecurityEvent(adminDb, FieldValue, uid, 'all_devices_logged_out', 'Logged out of all devices globally');
      return res.status(200).json({ ok: true, signedOutAll: true });
    }

    if (action === 'startEmail2FAEnrollment' || action === 'sendLoginOTP') {
      if (action === 'startEmail2FAEnrollment') requireRecentAuth(decoded);
      const email = decoded.email;
      if (!email) return res.status(400).json({ error: 'Verified account email is required.' });

      const chalCol = userRef.collection('security_challenges');
      const recent = await chalCol.orderBy('createdAtMs', 'desc').limit(1).get();
      const now = Date.now();
      if (!recent.empty && now - (recent.docs[0].data()?.createdAtMs || 0) < OTP_COOLDOWN_MS) {
        return res.status(429).json({ error: 'Please wait 60 seconds before requesting another code.' });
      }

      const otpCode = String(crypto.randomInt(100000, 1000000));
      await sendSecurityEmail(email, otpCode, action === 'sendLoginOTP' ? 'Login 2FA Verification' : 'Enable Email 2FA');

      const chalRef = chalCol.doc();
      await chalRef.set({
        challengeId: chalRef.id,
        purpose: action === 'sendLoginOTP' ? 'login' : 'enroll',
        otpHash: hashSecretValue(uid, otpCode),
        attempts: 0,
        consumed: false,
        expiresAtMs: now + OTP_TTL_MS,
        createdAtMs: now,
      });
      return res.status(200).json({ ok: true, challengeId: chalRef.id, expiresInSec: 300 });
    }

    if (action === 'verifyEmail2FAEnrollment' || action === 'verifyLoginOTP') {
      const challengeId = String(body.challengeId || '').trim();
      const code = String(body.code || '').trim();
      const sessionId = String(body.sessionId || '').trim();
      if (!challengeId || !code) return res.status(400).json({ error: 'challengeId and code are required.' });

      const chalRef = userRef.collection('security_challenges').doc(challengeId);
      const result = await adminDb.runTransaction(async (tx) => {
        const snap = await tx.get(chalRef);
        if (!snap.exists) return { status: 404, error: 'Challenge not found.' };
        const ch = snap.data();
        if (ch.consumed) return { status: 409, error: 'Code already used.' };
        if (Date.now() > ch.expiresAtMs) return { status: 410, error: 'Code expired.' };
        if ((ch.attempts || 0) >= MAX_OTP_ATTEMPTS) return { status: 429, error: 'Too many failed attempts.' };

        const match = safeEqualHex(ch.otpHash, hashSecretValue(uid, code));
        if (!match) {
          tx.update(chalRef, { attempts: FieldValue.increment(1) });
          return { status: 400, error: 'Invalid verification code.' };
        }
        tx.update(chalRef, { consumed: true, consumedAtMs: Date.now() });
        return { status: 200 };
      });

      if (result.status !== 200) {
        await logSecurityEvent(adminDb, FieldValue, uid, 'failed_otp', 'Failed Email OTP verification attempt');
        return res.status(result.status).json({ error: result.error });
      }

      if (action === 'verifyEmail2FAEnrollment') {
        await settingsRef.set({ email2faEnabled: true, updatedAtMs: Date.now() }, { merge: true });
        const recoveryCodes = await generateRecoveryCodes(adminDb, uid);
        await logSecurityEvent(adminDb, FieldValue, uid, '2fa_enabled', 'Email Two-Factor Authentication enabled');
        return res.status(200).json({ ok: true, enabled: true, recoveryCodes });
      }

      if (sessionId) await sessCol.doc(sessionId).set({ twoFactorVerified: true }, { merge: true });
      return res.status(200).json({ ok: true, verified: true });
    }

    if (action === 'verifyRecoveryCode') {
      const code = String(body.code || '').trim().toUpperCase();
      const sessionId = String(body.sessionId || '').trim();
      const codeHash = hashSecretValue(uid, code);
      const snap = await userRef.collection('recovery_codes').where('used', '==', false).where('codeHash', '==', codeHash).limit(1).get();
      if (snap.empty) return res.status(400).json({ error: 'Invalid or already used recovery code.' });
      await snap.docs[0].ref.update({ used: true, usedAtMs: Date.now() });
      if (sessionId) await sessCol.doc(sessionId).set({ twoFactorVerified: true }, { merge: true });
      await logSecurityEvent(adminDb, FieldValue, uid, 'recovery_code_used', 'Used a backup recovery code');
      return res.status(200).json({ ok: true, verified: true });
    }

    if (action === 'disableEmail2FA') {
      requireRecentAuth(decoded);
      await settingsRef.set({ email2faEnabled: false, updatedAtMs: Date.now() }, { merge: true });
      await logSecurityEvent(adminDb, FieldValue, uid, '2fa_disabled', 'Email Two-Factor Authentication disabled');
      return res.status(200).json({ ok: true, enabled: false });
    }

    if (action === 'regenerateRecoveryCodes') {
      requireRecentAuth(decoded);
      const recoveryCodes = await generateRecoveryCodes(adminDb, uid);
      await logSecurityEvent(adminDb, FieldValue, uid, 'recovery_codes_regenerated', 'Backup recovery codes regenerated');
      return res.status(200).json({ ok: true, recoveryCodes });
    }

    return res.status(400).json({ error: 'Unsupported action.' });
  } catch (err) {
    const code = err?.status || 500;
    return res.status(code).json({ error: err?.message || 'Security server error.', code: err?.code || '' });
  }
};
