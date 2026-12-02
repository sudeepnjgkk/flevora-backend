const { AccessToken } = require('livekit-server-sdk');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

async function writeCallHistory(adminDb, FieldValue, call, finalStatus, durationSeconds) {
  if (!call.conversationId) return;
  const convoRef = adminDb.collection('conversations').doc(call.conversationId);
  const msgRef = convoRef.collection('messages').doc(`call_${call.callId}`);
  const label =
    finalStatus === 'ended' && durationSeconds > 0
      ? `${call.callType === 'video' ? 'Video' : 'Voice'} call • ${Math.floor(durationSeconds / 60)}:${String(durationSeconds % 60).padStart(2, '0')}`
      : finalStatus === 'missed'
      ? `Missed ${call.callType === 'video' ? 'video' : 'voice'} call`
      : finalStatus === 'declined'
      ? `Declined ${call.callType === 'video' ? 'video' : 'voice'} call`
      : `Canceled ${call.callType === 'video' ? 'video' : 'voice'} call`;

  await msgRef.set({
    senderUid: call.callerUid,
    recipientUid: call.recipientUid,
    text: label,
    mediaType: 'call_event',
    callId: call.callId,
    callType: call.callType,
    callStatus: finalStatus,
    durationSeconds: durationSeconds || 0,
    read: false,
    createdAt: FieldValue.serverTimestamp(),
  }, { merge: true });

  await convoRef.set({
    participants: [call.callerUid, call.recipientUid],
    updatedAt: FieldValue.serverTimestamp(),
    lastMessage: `📞 ${label}`,
    lastSenderUid: call.callerUid,
  }, { merge: true });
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
    const { action, callId, targetUid, callType } = body;

    const { adminDb, FieldValue } = getAdmin();

    if (req.query?.route === 'token' || (!action && callId)) {
      const apiKey = process.env.LIVEKIT_API_KEY;
      const apiSecret = process.env.LIVEKIT_API_SECRET;
      const wsUrl = process.env.LIVEKIT_URL;
      if (!apiKey || !apiSecret || !wsUrl) return res.status(500).json({ ok: false, error: 'LiveKit not configured.' });
      const cleanId = String(callId || '').trim();
      if (!cleanId) return res.status(400).json({ ok: false, error: 'callId is required.' });
      const [callSnap, meSnap] = await Promise.all([
        adminDb.collection('dm_calls').doc(cleanId).get(),
        adminDb.collection('users').doc(uid).get(),
      ]);
      if (!callSnap.exists) return res.status(404).json({ ok: false, error: 'Call not found.' });
      const call = callSnap.data() || {};
      const me = meSnap.exists ? (meSnap.data() || {}) : {};
      if (call.callerUid !== uid && call.recipientUid !== uid) return res.status(403).json({ ok: false, error: 'Unauthorized.' });
      if (!['ringing', 'accepted', 'connected'].includes(call.status)) return res.status(410).json({ ok: false, error: `Call is ${call.status}.` });
      if (call.status === 'ringing' && call.expiresAtMs && Date.now() > call.expiresAtMs) return res.status(410).json({ ok: false, error: 'Call expired.' });
      const otherUid = call.callerUid === uid ? call.recipientUid : call.callerUid;
      const otherSnap = await adminDb.collection('users').doc(otherUid).get();
      const other = otherSnap.exists ? (otherSnap.data() || {}) : {};
      if ((me.blockedUsers || []).includes(otherUid) || (other.blockedUsers || []).includes(uid)) {
        return res.status(403).json({ ok: false, error: 'Call unavailable due to block settings.' });
      }
      const roomName = `flevora_dm_call_${cleanId}`;
      const at = new AccessToken(apiKey, apiSecret, { identity: uid, name: me.username || 'user', ttl: '2h' });
      at.addGrant({ roomJoin: true, room: roomName, canPublish: true, canSubscribe: true, canPublishData: true });
      return res.status(200).json({ ok: true, token: await at.toJwt(), wsUrl, roomName });
    }

    if (action === 'start') {
      const cleanTarget = String(targetUid || '').trim();
      const type = callType === 'video' ? 'video' : 'voice';
      if (!cleanTarget || cleanTarget === uid) {
        return res.status(400).json({ ok: false, error: 'Invalid recipient.' });
      }
      const chatId = [uid, cleanTarget].sort().join('_');
      const [meSnap, targetSnap, convoSnap] = await Promise.all([
        adminDb.collection('users').doc(uid).get(),
        adminDb.collection('users').doc(cleanTarget).get(),
        adminDb.collection('conversations').doc(chatId).get(),
      ]);

      if (!targetSnap.exists) return res.status(404).json({ ok: false, error: 'User not found.' });
      const me = meSnap.exists ? (meSnap.data() || {}) : {};
      const target = targetSnap.data() || {};

      if (['suspended', 'banned', 'deactivated', 'deleted'].includes(me.status) ||
          ['suspended', 'banned', 'deactivated', 'deleted'].includes(target.status)) {
        return res.status(403).json({ ok: false, error: 'Account unavailable for calls.' });
      }
      const myBlocked = Array.isArray(me.blockedUsers) ? me.blockedUsers : [];
      const targetBlocked = Array.isArray(target.blockedUsers) ? target.blockedUsers : [];
      if (myBlocked.includes(cleanTarget) || targetBlocked.includes(uid)) {
        return res.status(403).json({ ok: false, error: 'Call blocked.' });
      }
      if (convoSnap.exists && convoSnap.data()?.type === 'group') {
        return res.status(400).json({ ok: false, error: 'Group calls are not supported here.' });
      }

      const callRule = target.allowCallsFrom || target.allowMessagesFrom || 'everyone';
      const isFollower = Array.isArray(target.followers) && target.followers.includes(uid);
      const isFollowing = Array.isArray(target.following) && target.following.includes(uid);
      if (callRule === 'none') {
        return res.status(403).json({ ok: false, error: `@${target.username} does not accept calls.` });
      }
      if (callRule === 'followers' && !isFollower) {
        return res.status(403).json({ ok: false, error: `@${target.username} only accepts calls from followers.` });
      }
      if (callRule === 'friends' && !(isFollower && isFollowing)) {
        return res.status(403).json({ ok: false, error: `@${target.username} only accepts calls from mutual friends.` });
      }
      if (target.isMinor === true && !(isFollower && isFollowing)) {
        return res.status(403).json({ ok: false, error: 'Calls require mutual connection for safety.' });
      }
      const now = Date.now();
      const recentCalls = await adminDb.collection('dm_calls')
        .where('status', 'in', ['ringing', 'accepted', 'connected'])
        .limit(20)
        .get();
      const busy = recentCalls.docs.some((d) => {
        const c = d.data() || {};
        const notExpired = !c.expiresAtMs || c.status !== 'ringing' || c.expiresAtMs > now;
        return notExpired && ([c.callerUid, c.recipientUid].includes(uid) || [c.callerUid, c.recipientUid].includes(cleanTarget));
      });
      if (busy) {
        return res.status(409).json({ ok: false, busy: true, error: 'User is currently on another call.' });
      }

      const newRef = adminDb.collection('dm_calls').doc();
      const callDoc = {
        callId: newRef.id,
        conversationId: chatId,
        callerUid: uid,
        callerUsername: me.username || 'user',
        callerAvatar: me.avatar || me.photoUrl || '',
        recipientUid: cleanTarget,
        recipientUsername: target.username || 'user',
        recipientAvatar: target.avatar || target.photoUrl || '',
        callType: type,
        status: 'ringing',
        roomName: `flevora_dm_call_${newRef.id}`,
        initiatedAtMs: now,
        expiresAtMs: now + 45_000,
        acceptedAtMs: null,
        connectedAtMs: null,
        endedAtMs: null,
        durationSeconds: 0,
        endedBy: '',
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      };
      await newRef.set(callDoc);
      return res.status(200).json({ ok: true, call: callDoc });
    }

    if (!callId) return res.status(400).json({ ok: false, error: 'callId is required.' });
    const callRef = adminDb.collection('dm_calls').doc(String(callId));
    const snap = await callRef.get();
    if (!snap.exists) return res.status(404).json({ ok: false, error: 'Call not found.' });
    const call = snap.data() || {};

    if (call.callerUid !== uid && call.recipientUid !== uid) {
      return res.status(403).json({ ok: false, error: 'Unauthorized.' });
    }

    const now = Date.now();
    if (action === 'accept') {
      if (call.recipientUid !== uid) return res.status(403).json({ ok: false, error: 'Only recipient can accept.' });
      if (call.status !== 'ringing') return res.status(409).json({ ok: false, error: `Call is ${call.status}.` });
      if (call.expiresAtMs && now > call.expiresAtMs) {
        await callRef.update({ status: 'missed', endedAtMs: now, updatedAt: FieldValue.serverTimestamp() });
        await writeCallHistory(adminDb, FieldValue, call, 'missed', 0);
        return res.status(410).json({ ok: false, error: 'Call expired.' });
      }
      await callRef.update({ status: 'accepted', acceptedAtMs: now, updatedAt: FieldValue.serverTimestamp() });
      return res.status(200).json({ ok: true });
    }

    if (action === 'connected') {
      if (!['accepted', 'connected'].includes(call.status)) return res.status(409).json({ ok: false, error: 'Call not accepted.' });
      if (!call.connectedAtMs) {
        await callRef.update({ status: 'connected', connectedAtMs: now, updatedAt: FieldValue.serverTimestamp() });
      }
      return res.status(200).json({ ok: true });
    }

    if (action === 'decline') {
      if (call.recipientUid !== uid) return res.status(403).json({ ok: false, error: 'Only recipient can decline.' });
      if (!['ringing', 'accepted'].includes(call.status)) return res.status(200).json({ ok: true });
      await callRef.update({ status: 'declined', endedAtMs: now, endedBy: uid, updatedAt: FieldValue.serverTimestamp() });
      await writeCallHistory(adminDb, FieldValue, call, 'declined', 0);
      return res.status(200).json({ ok: true });
    }

    if (action === 'cancel') {
      if (call.callerUid !== uid) return res.status(403).json({ ok: false, error: 'Only caller can cancel.' });
      if (call.status !== 'ringing') return res.status(200).json({ ok: true });
      await callRef.update({ status: 'canceled', endedAtMs: now, endedBy: uid, updatedAt: FieldValue.serverTimestamp() });
      await writeCallHistory(adminDb, FieldValue, call, 'canceled', 0);
      return res.status(200).json({ ok: true });
    }

    if (action === 'timeout') {
      if (call.status !== 'ringing') return res.status(200).json({ ok: true });
      await callRef.update({ status: 'missed', endedAtMs: now, updatedAt: FieldValue.serverTimestamp() });
      await writeCallHistory(adminDb, FieldValue, call, 'missed', 0);
      return res.status(200).json({ ok: true });
    }

    if (action === 'end') {
      if (['ended', 'declined', 'canceled', 'missed'].includes(call.status)) return res.status(200).json({ ok: true });
      const dur = call.connectedAtMs ? Math.max(1, Math.round((now - call.connectedAtMs) / 1000)) : 0;
      const finalStatus = call.connectedAtMs ? 'ended' : (call.callerUid === uid ? 'canceled' : 'declined');
      await callRef.update({ status: finalStatus, endedAtMs: now, endedBy: uid, durationSeconds: dur, updatedAt: FieldValue.serverTimestamp() });
      await writeCallHistory(adminDb, FieldValue, call, finalStatus, dur);
      return res.status(200).json({ ok: true, durationSeconds: dur });
    }

    return res.status(400).json({ ok: false, error: 'Invalid action.' });
  } catch (err) {
    const code = err?.status || 500;
    return res.status(code).json({ ok: false, error: code === 401 ? err.message : 'Call server error.' });
  }
};
