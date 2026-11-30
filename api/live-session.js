const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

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
    const { action, liveId, guestUid, status } = body;

    if (!action || !liveId) {
      return res.status(400).json({ ok: false, error: 'action and liveId are required.' });
    }

    const { adminDb, FieldValue } = getAdmin();
    const liveRef = adminDb.collection('live_sessions').doc(String(liveId));
    const liveSnap = await liveRef.get();
    if (!liveSnap.exists) {
      return res.status(404).json({ ok: false, error: 'Live session not found.' });
    }
    const live = liveSnap.data() || {};

    if (live.hostUid !== uid) {
      return res.status(403).json({ ok: false, error: 'Only the host can perform this action.' });
    }

    if (action === 'end') {
      const durationSec = Math.max(1, Math.round((Date.now() - (live.startedAtMs || Date.now())) / 1000));
      await liveRef.update({
        status: 'ended',
        endedAtMs: Date.now(),
        durationSec,
        activeGuests: [],
        viewerCount: 0,
      });
      return res.status(200).json({ ok: true, durationSec });
    }

    if (action === 'guest_respond' && guestUid) {
      const maxGuests = Math.min(3, Math.max(1, Number(process.env.LIVEKIT_MAX_GUESTS || 3)));
      const activeGuests = Array.isArray(live.activeGuests) ? live.activeGuests : [];
      if (status === 'accepted' && activeGuests.length >= maxGuests && !activeGuests.includes(guestUid)) {
        return res.status(400).json({ ok: false, error: `Maximum ${maxGuests} guests allowed.` });
      }
      await liveRef.collection('guest_requests').doc(String(guestUid)).set({
        status,
        updatedAtMs: Date.now(),
      }, { merge: true });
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
