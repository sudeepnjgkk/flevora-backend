const { AccessToken } = require('livekit-server-sdk');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

async function handleToken(req, res, decoded, body) {
  const apiKey = process.env.LIVEKIT_API_KEY;
  const apiSecret = process.env.LIVEKIT_API_SECRET;
  const wsUrl = process.env.LIVEKIT_URL;
  const maxGuests = Math.min(3, Math.max(1, Number(process.env.LIVEKIT_MAX_GUESTS || 3)));
  if (!apiKey || !apiSecret || !wsUrl) {
    return res.status(500).json({ ok: false, error: 'LiveKit server environment variables are not configured.' });
  }
  const uid = decoded.uid;
  const liveId = String(body.liveId || '').trim();
  const requestedRole = String(body.role || 'viewer').trim();
  if (!liveId) return res.status(400).json({ ok: false, error: 'liveId is required.' });
  if (liveId === 'preflight') return res.status(200).json({ ok: true, preflight: true, wsUrl, maxGuests });

  const { adminDb } = getAdmin();
  const [liveSnap, meSnap] = await Promise.all([
    adminDb.collection('live_sessions').doc(liveId).get(),
    adminDb.collection('users').doc(uid).get(),
  ]);
  if (!liveSnap.exists) return res.status(404).json({ ok: false, error: 'Live session not found.' });

  const live = liveSnap.data() || {};
  const me = meSnap.exists ? (meSnap.data() || {}) : {};
  if (['suspended', 'banned', 'deactivated', 'deleted'].includes(me.status)) {
    return res.status(403).json({ ok: false, error: 'Your account is restricted.' });
  }
  if (live.status !== 'live' && !(live.hostUid === uid && live.status === 'preparing')) {
    return res.status(410).json({ ok: false, error: 'This Live session has ended.' });
  }
  if ((Array.isArray(live.removedUids) ? live.removedUids : []).includes(uid)) {
    return res.status(403).json({ ok: false, error: 'You were removed from this Live session.' });
  }

  const hostSnap = await adminDb.collection('users').doc(live.hostUid).get();
  const hostUser = hostSnap.exists ? (hostSnap.data() || {}) : {};
  if ((Array.isArray(hostUser.blockedUsers) ? hostUser.blockedUsers : []).includes(uid) ||
      (Array.isArray(me.blockedUsers) ? me.blockedUsers : []).includes(live.hostUid)) {
    return res.status(403).json({ ok: false, error: 'This Live is unavailable.' });
  }
  if (live.hostUid !== uid) {
    if (['suspended', 'banned', 'deactivated', 'deleted'].includes(hostUser.status)) {
      return res.status(403).json({ ok: false, error: 'Host account is unavailable.' });
    }
    if (me.isMinor === true && live.ageRestricted === true) {
      return res.status(403).json({ ok: false, error: 'This Live has age restrictions.' });
    }
    const isFollower = (Array.isArray(hostUser.followers) ? hostUser.followers : []).includes(uid);
    if (hostUser.isPrivate && !isFollower) {
      return res.status(403).json({ ok: false, error: 'Private account. Follow host to watch Live.' });
    }
    if (live.audience === 'followers' && !isFollower) {
      return res.status(403).json({ ok: false, error: 'This Live is for followers only.' });
    }
    if (live.audience === 'restricted' && !(Array.isArray(live.allowedUids) ? live.allowedUids : []).includes(uid)) {
      return res.status(403).json({ ok: false, error: 'You are not in the allowed audience.' });
    }
  }

  let verifiedRole = 'viewer';
  if (live.hostUid === uid && requestedRole === 'host') {
    verifiedRole = 'host';
  } else if (requestedRole === 'guest') {
    const guestSnap = await adminDb.collection('live_sessions').doc(liveId).collection('guest_requests').doc(uid).get();
    const guestData = guestSnap.exists ? (guestSnap.data() || {}) : {};
    const activeGuests = Array.isArray(live.activeGuests) ? live.activeGuests : [];
    if (guestData.status === 'accepted' && me.isMinor !== true && (activeGuests.includes(uid) || activeGuests.length < maxGuests)) {
      verifiedRole = 'guest';
    } else {
      return res.status(403).json({ ok: false, error: 'Guest publishing permission not granted by host.' });
    }
  }

  const canPublish = verifiedRole === 'host' || verifiedRole === 'guest';
  const roomName = `flevora_live_${liveId}`;
  const at = new AccessToken(apiKey, apiSecret, { identity: uid, name: me.username || 'user', ttl: '2h' });
  at.addGrant({ roomJoin: true, room: roomName, canPublish, canSubscribe: true, canPublishData: true });
  return res.status(200).json({ ok: true, token: await at.toJwt(), wsUrl, roomName, role: verifiedRole });
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });

  try {
    const decoded = await verifyFirebaseBearer(req);
    const uid = decoded.uid;
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    if (req.query?.route === 'token' || (!body.action && body.liveId && body.role !== undefined)) {
      return await handleToken(req, res, decoded, body);
    }

    const { action, liveId, guestUid, status } = body;
    if (!action || !liveId) return res.status(400).json({ ok: false, error: 'action and liveId are required.' });
    const { adminDb, FieldValue } = getAdmin();
    const liveRef = adminDb.collection('live_sessions').doc(String(liveId));
    const liveSnap = await liveRef.get();
    if (!liveSnap.exists) return res.status(404).json({ ok: false, error: 'Live session not found.' });
    const live = liveSnap.data() || {};
    if (live.hostUid !== uid) return res.status(403).json({ ok: false, error: 'Only the host can perform this action.' });

    if (action === 'end') {
      const durationSec = Math.max(1, Math.round((Date.now() - (live.startedAtMs || Date.now())) / 1000));
      await liveRef.update({ status: 'ended', endedAtMs: Date.now(), durationSec, activeGuests: [], viewerCount: 0 });
      return res.status(200).json({ ok: true, durationSec });
    }
    if (action === 'guest_respond' && guestUid) {
      const maxGuests = Math.min(3, Math.max(1, Number(process.env.LIVEKIT_MAX_GUESTS || 3)));
      const activeGuests = Array.isArray(live.activeGuests) ? live.activeGuests : [];
      if (status === 'accepted' && activeGuests.length >= maxGuests && !activeGuests.includes(guestUid)) {
        return res.status(400).json({ ok: false, error: `Maximum ${maxGuests} guests allowed.` });
      }
      await liveRef.collection('guest_requests').doc(String(guestUid)).set({ status, updatedAtMs: Date.now() }, { merge: true });
      await liveRef.update({
        activeGuests: status === 'accepted' ? FieldValue.arrayUnion(String(guestUid)) : FieldValue.arrayRemove(String(guestUid)),
      });
      return res.status(200).json({ ok: true });
    }
    return res.status(400).json({ ok: false, error: 'Unsupported action.' });
  } catch (err) {
    const code = err?.status || 500;
    return res.status(code).json({ ok: false, error: code === 401 ? err.message : 'Server error.' });
  }
};
