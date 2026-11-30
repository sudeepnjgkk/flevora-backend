const { AccessToken } = require('livekit-server-sdk');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });

  const apiKey = process.env.LIVEKIT_API_KEY;
  const apiSecret = process.env.LIVEKIT_API_SECRET;
  const wsUrl = process.env.LIVEKIT_URL;
  if (!apiKey || !apiSecret || !wsUrl) {
    return res.status(500).json({ ok: false, error: 'LiveKit server variables not configured.' });
  }

  try {
    const decoded = await verifyFirebaseBearer(req);
    const uid = decoded.uid;
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const callId = String(body.callId || '').trim();
    if (!callId) return res.status(400).json({ ok: false, error: 'callId is required.' });

    const { adminDb } = getAdmin();
    const [callSnap, meSnap] = await Promise.all([
      adminDb.collection('dm_calls').doc(callId).get(),
      adminDb.collection('users').doc(uid).get(),
    ]);

    if (!callSnap.exists) return res.status(404).json({ ok: false, error: 'Call not found.' });
    const call = callSnap.data() || {};
    const me = meSnap.exists ? (meSnap.data() || {}) : {};

    if (call.callerUid !== uid && call.recipientUid !== uid) {
      return res.status(403).json({ ok: false, error: 'You are not a participant in this call.' });
    }
    if (!['ringing', 'accepted', 'connected'].includes(call.status)) {
      return res.status(410).json({ ok: false, error: `Call is already ${call.status}.` });
    }
    if (call.status === 'ringing' && call.expiresAtMs && Date.now() > call.expiresAtMs) {
      return res.status(410).json({ ok: false, error: 'Call expired.' });
    }

    const otherUid = call.callerUid === uid ? call.recipientUid : call.callerUid;
    const otherSnap = await adminDb.collection('users').doc(otherUid).get();
    const other = otherSnap.exists ? (otherSnap.data() || {}) : {};
    const myBlocked = Array.isArray(me.blockedUsers) ? me.blockedUsers : [];
    const otherBlocked = Array.isArray(other.blockedUsers) ? other.blockedUsers : [];
    if (myBlocked.includes(otherUid) || otherBlocked.includes(uid)) {
      return res.status(403).json({ ok: false, error: 'Call unavailable due to block settings.' });
    }

    const roomName = `flevora_dm_call_${callId}`;
    const at = new AccessToken(apiKey, apiSecret, {
      identity: uid,
      name: me.username || 'user',
      ttl: '2h',
    });
    at.addGrant({
      roomJoin: true,
      room: roomName,
      canPublish: true,
      canSubscribe: true,
      canPublishData: true,
    });

    const token = await at.toJwt();
    return res.status(200).json({ ok: true, token, wsUrl, roomName });
  } catch (err) {
    const code = err?.status || 500;
    return res.status(code).json({ ok: false, error: code === 401 ? err.message : 'Failed to issue call token.' });
  }
};
