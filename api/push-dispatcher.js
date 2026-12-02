const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const EXPO_PUSH_URL = 'https://exp.host/--/api/v2/push/send';
const EXPO_RECEIPTS_URL = 'https://exp.host/--/api/v2/push/getReceipts';

function isValidExpoToken(t) {
  return typeof t === 'string' && (t.startsWith('ExponentPushToken[') || t.startsWith('ExpoPushToken['));
}

function isRecipientAllowed(targetUser, actorUid, eventType) {
  if (!targetUser) return false;
  if (['suspended', 'banned', 'deactivated', 'deleted'].includes(targetUser.status)) return false;
  if (Array.isArray(targetUser.blockedUsers) && targetUser.blockedUsers.includes(actorUid)) return false;
  if (Array.isArray(targetUser.restrictedUsers) && targetUser.restrictedUsers.includes(actorUid)) return false;
  if (targetUser.notifPush === false || targetUser.pauseAllPush === true) return false;
  if (typeof targetUser.notifPausedUntil === 'number' && targetUser.notifPausedUntil > Date.now()) return false;
  if (targetUser.quietHoursEnabled) {
    const h = new Date().getUTCHours(); // 23:00–07:00 IST approx 17:30–01:30 UTC
    if (h >= 18 || h < 2) return false;
  }
  if (eventType === 'like' || eventType === 'story_like') return targetUser.notifLikes !== false;
  if (eventType === 'comment') return targetUser.notifComments !== false;
  if (eventType === 'reply') return targetUser.notifReplies !== false && targetUser.notifComments !== false;
  if (eventType === 'mention' || eventType === 'tag') return targetUser.notifMentions !== false;
  if (eventType === 'follow') return targetUser.notifFollows !== false;
  if (eventType === 'follow_request') return targetUser.notifFollowRequests !== false && targetUser.notifFollows !== false;
  if (eventType === 'dm' || eventType === 'group_dm' || eventType === 'message') return targetUser.notifDm !== false && targetUser.notifMessages !== false;
  if (eventType === 'collab_invite' || eventType === 'collab') return targetUser.notifCollab !== false;
  if (eventType === 'live') return targetUser.notifLive !== false;
  if (eventType === 'live_schedule') return targetUser.notifLiveSchedule !== false;
  if (eventType === 'reel') return targetUser.notifReels !== false;
  if (eventType === 'story_reply' || eventType === 'story_reaction') return targetUser.notifStories !== false;
  return true;
}

function resolveChannelId(eventType) {
  if (eventType === 'call' || eventType === 'dm_call') return 'calls';
  if (eventType === 'dm' || eventType === 'group_dm' || eventType === 'message') return 'messages';
  if (eventType === 'comment' || eventType === 'reply' || eventType === 'mention' || eventType === 'tag') return 'comments';
  if (eventType === 'story_like' || eventType === 'story_reply' || eventType === 'story_reaction' || eventType === 'live') return 'stories_reels';
  if (eventType === 'follow' || eventType === 'follow_request') return 'social';
  return 'default';
}

async function fetchRecipientTokens(adminDb, recipientUid) {
  const devSnap = await adminDb.collection('users').doc(recipientUid).collection('devices')
    .where('enabled', '==', true)
    .limit(10)
    .get();
  const seen = new Set();
  const tokens = [];
  devSnap.docs.forEach((d) => {
    const data = d.data() || {};
    if (isValidExpoToken(data.token) && !seen.has(data.token)) {
      seen.add(data.token);
      tokens.push({ token: data.token, ref: d.ref });
    }
  });
  return tokens;
}

async function sendToExpo(messages) {
  if (!messages.length) return { ok: false, tickets: [] };
  const res = await fetch(EXPO_PUSH_URL, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Accept-encoding': 'gzip, deflate', 'Content-Type': 'application/json' },
    body: JSON.stringify(messages),
  });
  const json = await res.json().catch(() => ({}));
  return { ok: res.ok, tickets: Array.isArray(json?.data) ? json.data : [] };
}

async function checkExpoReceipts(adminDb, FieldValue) {
  const sentSnap = await adminDb.collection('push_events')
    .where('status', '==', 'sent')
    .limit(20)
    .get();
  const unchecked = sentSnap.docs.filter((d) => !d.data()?.receiptChecked && Array.isArray(d.data()?.ticketIds) && d.data().ticketIds.length > 0);
  if (!unchecked.length) return 0;

  const ids = Array.from(new Set(unchecked.flatMap((d) => d.data().ticketIds))).slice(0, 50);
  const res = await fetch(EXPO_RECEIPTS_URL, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids }),
  });
  const json = await res.json().catch(() => ({}));
  const receipts = json?.data || {};
  let checked = 0;

  for (const docSnap of unchecked) {
    const tIds = docSnap.data().ticketIds || [];
    const statuses = tIds.map((id) => receipts[id]?.status).filter(Boolean);
    if (!statuses.length) continue;
    const anyOk = statuses.includes('ok');
    await docSnap.ref.update({
      receiptChecked: true,
      status: anyOk ? 'delivered' : 'failed',
      updatedAt: FieldValue.serverTimestamp(),
    });
    checked += 1;
  }
  return checked;
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const { adminDb, FieldValue } = getAdmin();

  // Scheduled Cron Sweep (Retries + Receipts)
  if (req.method === 'GET') {
    const cronSecret = process.env.CRON_SECRET || '';
    const authHeader = req.headers.authorization || '';
    if (cronSecret && req.query.secret !== cronSecret && authHeader !== `Bearer ${cronSecret}`) {
      return res.status(401).json({ ok: false, error: 'Unauthorized.' });
    }
    try {
      const now = Date.now();
      const pendingSnap = await adminDb.collection('push_events')
        .where('status', 'in', ['pending', 'retry_wait'])
        .where('nextAttemptAtMs', '<=', now)
        .limit(25)
        .get();

      let processed = 0;
      for (const docSnap of pendingSnap.docs) {
        const claimed = await adminDb.runTransaction(async (tx) => {
          const fresh = await tx.get(docSnap.ref);
          const d = fresh.data() || {};
          if (!['pending', 'retry_wait'].includes(d.status)) return null;
          if (d.lockUntilMs && d.lockUntilMs > now) return null;
          tx.update(docSnap.ref, { status: 'processing', lockUntilMs: now + 45000 });
          return d;
        });
        if (!claimed) continue;

        const tokens = await fetchRecipientTokens(adminDb, claimed.recipientUid);
        if (!tokens.length) {
          await docSnap.ref.update({ status: 'failed', failureReason: 'no_tokens', updatedAt: FieldValue.serverTimestamp() });
          continue;
        }
        const channelId = resolveChannelId(claimed.eventType);
        const msgs = tokens.map((t) => ({
          to: t.token, sound: 'default', priority: 'high', channelId,
          title: claimed.title || 'Flevora', body: claimed.body || '', data: claimed.data || {},
        }));
        const out = await sendToExpo(msgs);
        const ticketIds = out.tickets.filter((tk) => tk.status === 'ok' && tk.id).map((tk) => tk.id);
        const attempts = (claimed.attempts || 0) + 1;
        if (ticketIds.length > 0) {
          await docSnap.ref.update({
            status: 'sent', ticketIds, attempts, lockUntilMs: null,
            processedAt: FieldValue.serverTimestamp(), updatedAt: FieldValue.serverTimestamp(),
          });
        } else if (attempts >= (claimed.maxAttempts || 3)) {
          await docSnap.ref.update({ status: 'failed', attempts, failureReason: 'max_attempts', updatedAt: FieldValue.serverTimestamp() });
        } else {
          await docSnap.ref.update({
            status: 'retry_wait', attempts, lockUntilMs: null,
            nextAttemptAtMs: now + attempts * 300_000, updatedAt: FieldValue.serverTimestamp(),
          });
        }
        processed += 1;
      }

      const receiptsChecked = await checkExpoReceipts(adminDb, FieldValue);
      return res.status(200).json({ ok: true, processed, receiptsChecked });
    } catch {
      return res.status(500).json({ ok: false, error: 'Dispatcher sweep failed.' });
    }
  }

  if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });

  try {
    const decoded = await verifyFirebaseBearer(req);
    const actorUid = decoded.uid;
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const { recipientUid, eventType, relatedEntityId, title, message, data, dedupKey } = body;

    if (!recipientUid || recipientUid === actorUid || !eventType) {
      return res.status(400).json({ ok: false, error: 'Invalid push event parameters.' });
    }

    const [targetSnap, actorSnap] = await Promise.all([
      adminDb.collection('users').doc(String(recipientUid)).get(),
      adminDb.collection('users').doc(actorUid).get(),
    ]);
    if (!targetSnap.exists) return res.status(404).json({ ok: false, error: 'Recipient not found.' });
    const target = targetSnap.data() || {};
    const actor = actorSnap.exists ? (actorSnap.data() || {}) : {};

    if (!isRecipientAllowed(target, actorUid, eventType)) {
      return res.status(200).json({ ok: true, skipped: true, reason: 'privacy_or_preferences' });
    }

    const now = Date.now();
    const safeDedup = dedupKey ? String(dedupKey).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 90) : '';
    const eventRef = safeDedup ? adminDb.collection('push_events').doc(safeDedup) : adminDb.collection('push_events').doc();
    if (safeDedup) {
      const existing = await eventRef.get();
      if (existing.exists && ['sent', 'delivered', 'processing'].includes(existing.data()?.status)) {
        return res.status(200).json({ ok: true, deduplicated: true });
      }
    }

    const hidePreview = Boolean(target.hideMessagePreviews) && (eventType === 'dm' || eventType === 'group_dm' || eventType === 'message');
    const safeTitle = String(title || 'Flevora').slice(0, 80);
    const safeBody = hidePreview
      ? `@${actor.username || 'Someone'} sent you a message`
      : String(message || 'New activity on Flevora').slice(0, 180);

    const tokens = await fetchRecipientTokens(adminDb, String(recipientUid));
    if (!tokens.length) {
      await eventRef.set({
        eventId: eventRef.id, eventType, actorUid, recipientUid: String(recipientUid),
        relatedEntityId: String(relatedEntityId || ''), status: 'failed', failureReason: 'no_tokens',
        createdAt: FieldValue.serverTimestamp(), updatedAt: FieldValue.serverTimestamp(),
      }, { merge: true });
      return res.status(200).json({ ok: true, skipped: true, reason: 'no_tokens' });
    }

    const channelId = resolveChannelId(eventType);
    const expoMsgs = tokens.map((t) => ({
      to: t.token, sound: 'default', priority: 'high', channelId,
      title: safeTitle, body: safeBody, data: data || {},
    }));
    const out = await sendToExpo(expoMsgs);
    const ticketIds = [];
    for (let i = 0; i < out.tickets.length; i++) {
      const tk = out.tickets[i];
      if (tk?.status === 'ok' && tk.id) ticketIds.push(tk.id);
      if (tk?.status === 'error' && tk?.details?.error === 'DeviceNotRegistered' && tokens[i]?.ref) {
        await tokens[i].ref.update({ enabled: false, token: '', updatedAt: FieldValue.serverTimestamp() }).catch(() => {});
      }
    }

    const finalStatus = ticketIds.length > 0 ? 'sent' : 'retry_wait';
    await eventRef.set({
      eventId: eventRef.id,
      eventType,
      actorUid,
      recipientUid: String(recipientUid),
      relatedEntityId: String(relatedEntityId || ''),
      title: safeTitle,
      body: safeBody,
      data: data || {},
      status: finalStatus,
      ticketIds,
      receiptChecked: false,
      attempts: 1,
      maxAttempts: 3,
      nextAttemptAtMs: finalStatus === 'retry_wait' ? now + 300_000 : null,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    }, { merge: true });

    return res.status(200).json({ ok: true, status: finalStatus, sentCount: ticketIds.length });
  } catch (err) {
    const code = err?.status || 500;
    return res.status(code).json({ ok: false, error: code === 401 ? err.message : 'Push dispatch error.' });
  }
};
        
