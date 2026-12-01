const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');
const { runDeletionStep } = require('./account-deletion-worker');

const RECENT_AUTH_MAX_AGE_SEC = 600; // 10 minutes

module.exports = async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  let decoded;
  try {
    decoded = await verifyFirebaseBearer(req);
  } catch (err) {
    return res.status(err.status || 401).json({ error: err.message });
  }

  const uid = decoded.uid;
  const { adminDb, FieldValue } = getAdmin();
  const jobRef = adminDb.collection('account_deletions').doc(uid);

  if (req.method === 'GET') {
    const snap = await jobRef.get();
    if (!snap.exists) return res.status(200).json({ ok: true, job: null });
    const d = snap.data() || {};
    return res.status(200).json({
      ok: true,
      job: {
        requestId: d.requestId,
        status: d.status,
        requestedAtMs: d.requestedAtMs || 0,
        completedAtMs: d.completedAtMs || 0,
        deletedPosts: d.deletedPosts || 0,
        deletedStories: d.deletedStories || 0,
        deletedMedia: d.deletedMedia || 0,
        pendingMediaCount: Array.isArray(d.pendingMediaUrls) ? d.pendingMediaUrls.length : 0,
        failedMediaCount: Array.isArray(d.failedMediaUrls) ? d.failedMediaUrls.length : 0,
        relationshipsCleaned: Boolean(d.relationshipsCleaned),
        lastErrorSafe: d.lastErrorSafe || '',
      },
    });
  }

  const body = req.body || {};
  const action = String(body.action || '').trim();

  if (action === 'request') {
    const nowSec = Math.floor(Date.now() / 1000);
    if (!decoded.auth_time || nowSec - decoded.auth_time > RECENT_AUTH_MAX_AGE_SEC) {
      return res.status(403).json({
        error: 'Recent authentication required. Please re-enter your password or sign in again.',
        code: 'REAUTH_REQUIRED',
      });
    }

    if (body.consentAccepted !== true || String(body.confirmPhrase || '').trim().toUpperCase() !== 'DELETE') {
      return res.status(400).json({ error: 'Explicit confirmation ("DELETE") is required.' });
    }

    const existing = await jobRef.get();
    if (existing.exists) {
      const ed = existing.data();
      if (ed.status !== 'canceled') {
        return res.status(200).json({ ok: true, requestId: ed.requestId, status: ed.status, deduplicated: true });
      }
    }

    const now = Date.now();
    await adminDb.collection('users').doc(uid).set({ status: 'deleting', isOnline: false, updatedAt: FieldValue.serverTimestamp() }, { merge: true });

    // End active live sessions hosted by this user immediately
    const liveSnap = await adminDb.collection('live_sessions').where('hostUid', '==', uid).where('status', '==', 'live').get();
    for (const l of liveSnap.docs) {
      await l.ref.update({ status: 'ended', endedAtMs: now, activeGuests: [], viewerCount: 0 }).catch(() => {});
    }

    const jobData = {
      requestId: `del_${uid}_${now}`,
      uid,
      status: 'confirmed',
      workflowVersion: '1.0',
      consentAccepted: true,
      requestedAt: FieldValue.serverTimestamp(),
      requestedAtMs: now,
      confirmedAtMs: now,
      completedAtMs: 0,
      deletedPosts: 0,
      deletedStories: 0,
      deletedMedia: 0,
      pendingMediaUrls: [],
      failedMediaUrls: [],
      relationshipsCleaned: false,
      processingLock: null,
      processingLockExpiresAtMs: 0,
      lastErrorSafe: '',
      updatedAtMs: now,
    };

    await jobRef.set(jobData);
    const firstStep = await runDeletionStep(uid).catch(() => ({ status: 'confirmed' }));
    return res.status(201).json({ ok: true, requestId: jobData.requestId, status: firstStep.status || 'confirmed' });
  }

  return res.status(400).json({ error: 'Unsupported action.' });
};
