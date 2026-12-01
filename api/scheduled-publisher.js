const crypto = require('crypto');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const EXPO_PUSH_URL = 'https://exp.host/--/api/v2/push/send';
const LOCK_TTL_MS = 90_000;
const MAX_ATTEMPTS = 5;
const BATCH_LIMIT = 15;
const CLOUDINARY_PREFIX = 'https://res.cloudinary.com/faqfo0lu/';

async function notifyOwnerPush(adminDb, FieldValue, ownerUid, eventType, title, message, scheduleId, publishedId) {
  try {
    await adminDb.collection('notifications').add({
      toUid: ownerUid,
      fromUid: ownerUid,
      fromUsername: 'flevora',
      type: eventType,
      postId: publishedId || '',
      scheduleId,
      message,
      read: false,
      createdAt: FieldValue.serverTimestamp(),
    });

    const userSnap = await adminDb.collection('users').doc(ownerUid).get();
    const prefs = userSnap.data()?.notificationPrefs || {};
    if (prefs.pushEnabled === false) return;

    const devSnap = await adminDb.collection('users').doc(ownerUid).collection('devices').where('enabled', '==', true).get();
    const tokens = devSnap.docs.map((d) => d.data()?.token).filter((t) => typeof t === 'string' && t.startsWith('ExponentPushToken['));
    if (!tokens.length) return;

    const messages = tokens.map((to) => ({
      to,
      sound: 'default',
      title,
      body: message,
      channelId: 'default',
      data: { type: eventType, scheduleId, postId: publishedId || '', route: publishedId ? '/profile' : '/notification' },
    }));

    await fetch(EXPO_PUSH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(messages),
    }).catch(() => {});
  } catch {}
}

async function publishSingleItem(adminDb, FieldValue, docRef) {
  const now = Date.now();
  const lockToken = crypto.randomUUID();

  const locked = await adminDb.runTransaction(async (tx) => {
    const snap = await tx.get(docRef);
    if (!snap.exists) return null;
    const d = snap.data();
    if (d.status !== 'scheduled' || Number(d.scheduledAtMs) > now) return null;
    if (d.nextRetryAtMs && Number(d.nextRetryAtMs) > now) return null;
    if (d.processingLock && Number(d.processingLockExpiresAtMs) > now) return null;

    tx.update(docRef, {
      status: 'processing',
      processingLock: lockToken,
      processingLockExpiresAtMs: now + LOCK_TTL_MS,
      processingStartedAt: FieldValue.serverTimestamp(),
      processingStartedAtMs: now,
      lastAttemptAt: FieldValue.serverTimestamp(),
      lastAttemptAtMs: now,
      attemptCount: FieldValue.increment(1),
      updatedAt: FieldValue.serverTimestamp(),
      updatedAtMs: now,
    });
    return { ...d, attemptCount: (Number(d.attemptCount) || 0) + 1 };
  });

  if (!locked) return { skipped: true };

  const scheduleId = docRef.id;
  try {
    const userSnap = await adminDb.collection('users').doc(locked.ownerUid).get();
    if (!userSnap.exists) throw Object.assign(new Error('Owner account not found.'), { permanent: true });
    const userData = userSnap.data();
    if (['suspended', 'banned', 'deleted', 'deactivated'].includes(userData?.status)) {
      throw Object.assign(new Error('Owner account is restricted.'), { permanent: true });
    }

    const slides = Array.isArray(locked.slides) ? locked.slides : [];
    const uploadedUrls = slides.map((s) => s.uploadedUrl).filter((u) => typeof u === 'string' && u.startsWith(CLOUDINARY_PREFIX));
    if (!uploadedUrls.length) {
      throw Object.assign(new Error('Missing valid Cloudinary media.'), { permanent: true });
    }

    const caption = String(locked.caption || '');
    const hashtags = Array.from(new Set((caption.match(/#\w+/g) || []).map((h) => h.toLowerCase())));
    const mentionNames = Array.from(new Set((caption.match(/@([a-zA-Z0-9_]+)/g) || []).map((m) => m.slice(1).toLowerCase())));

    let mentionedUids = [];
    if (mentionNames.length) {
      const uSnaps = await adminDb.collection('users').where('username', 'in', mentionNames.slice(0, 10)).get().catch(() => null);
      if (uSnaps) mentionedUids = uSnaps.docs.map((x) => x.id);
    }

    const taggedUids = Array.isArray(locked.taggedUids) ? locked.taggedUids : [];
    const collaboratorUids = Array.isArray(locked.collaboratorUids) ? locked.collaboratorUids : [];
    const postId = `sched_${scheduleId}`;
    const postRef = adminDb.collection('posts').doc(postId);

    const existingPost = await postRef.get();
    if (!existingPost.exists) {
      await postRef.create({
        uid: locked.ownerUid,
        username: userData.username || 'user',
        userAvatar: userData.photoUrl || userData.avatar || '',
        mediaUrl: uploadedUrls[0],
        media: uploadedUrls,
        mediaTypes: slides.map((s) => s.type),
        mediaType: locked.contentType === 'reel' ? 'video' : (slides[0]?.type === 'video' ? 'video' : 'image'),
        aspectRatio: locked.aspectRatio || '1:1',
        filters: slides.map((s) => s.filter || 'Original'),
        altTexts: slides.map((s) => s.altText || ''),
        caption: caption.trim(),
        hashtags,
        mentions: mentionedUids,
        taggedUids,
        taggedUsers: [],
        pendingCollaborators: collaboratorUids,
        collaborators: [],
        location: String(locked.location || ''),
        audience: locked.audience || 'everyone',
        allowedUids: locked.audience === 'closeFriends' && Array.isArray(userData.closeFriends) ? userData.closeFriends : [],
        hideLikeCount: Boolean(locked.hideLikeCount),
        hideViewCount: Boolean(locked.hideViewCount),
        commentsDisabled: Boolean(locked.commentsDisabled),
        allowReshare: locked.allowReshare !== false,
        ...(locked.remixOf ? { remixOf: locked.remixOf } : {}),
        likes: [],
        reposts: [],
        views: 0,
        status: 'published',
        scheduledFromId: scheduleId,
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      });

      const notifyTargets = new Set([...taggedUids, ...mentionedUids]);
      for (const tid of notifyTargets) {
        if (tid && tid !== locked.ownerUid) {
          await adminDb.collection('notifications').add({
            toUid: tid,
            fromUid: locked.ownerUid,
            fromUsername: userData.username || 'user',
            type: taggedUids.includes(tid) ? 'tag' : 'mention',
            postId,
            message: taggedUids.includes(tid) ? 'tagged you in a post.' : 'mentioned you in a post.',
            read: false,
            createdAt: FieldValue.serverTimestamp(),
          }).catch(() => {});
        }
      }

      for (const cid of collaboratorUids) {
        if (cid && cid !== locked.ownerUid) {
          await adminDb.collection('notifications').add({
            toUid: cid,
            fromUid: locked.ownerUid,
            fromUsername: userData.username || 'user',
            type: 'collab_invite',
            postId,
            message: 'invited you to collaborate on a post.',
            read: false,
            createdAt: FieldValue.serverTimestamp(),
          }).catch(() => {});
        }
      }
    }

    const doneAt = Date.now();
    await docRef.update({
      status: 'published',
      publishedAt: FieldValue.serverTimestamp(),
      publishedAtMs: doneAt,
      publishedContentId: postId,
      processingLock: null,
      processingLockExpiresAtMs: 0,
      updatedAt: FieldValue.serverTimestamp(),
      updatedAtMs: doneAt,
      lastStatusUpdate: `Published as ${postId}`,
    });

    await notifyOwnerPush(
      adminDb,
      FieldValue,
      locked.ownerUid,
      'scheduled_published',
      'Scheduled Content Published',
      `Your scheduled ${locked.contentType === 'reel' ? 'Reel' : 'Post'} is now live!`,
      scheduleId,
      postId
    );

    return { published: true, scheduleId, postId };
  } catch (err) {
    const failAt = Date.now();
    const isPerm = Boolean(err?.permanent) || locked.attemptCount >= MAX_ATTEMPTS;
    const backoffMs = Math.min(3600_000, 60_000 * Math.pow(2, locked.attemptCount));
    const safeMsg = err?.permanent ? err.message : 'Temporary publishing issue. Retrying automatically.';

    await docRef.update({
      status: isPerm ? 'failed' : 'scheduled',
      nextRetryAtMs: isPerm ? 0 : failAt + backoffMs,
      failureCode: err?.permanent ? 'PERMANENT_VALIDATION_ERROR' : 'TRANSIENT_PUBLISH_ERROR',
      safeFailureMessage: safeMsg,
      processingLock: null,
      processingLockExpiresAtMs: 0,
      updatedAt: FieldValue.serverTimestamp(),
      updatedAtMs: failAt,
      lastStatusUpdate: isPerm ? `Failed: ${safeMsg}` : `Retry scheduled in ${Math.round(backoffMs / 60000)}m`,
    }).catch(() => {});

    if (isPerm) {
      await notifyOwnerPush(
        adminDb,
        FieldValue,
        locked.ownerUid,
        'scheduled_failed',
        'Scheduled Content Failed',
        `Your scheduled ${locked.contentType === 'reel' ? 'Reel' : 'Post'} could not be published. Tap to review.`,
        scheduleId,
        ''
      );
    }
    return { failed: isPerm, retrying: !isPerm, scheduleId };
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const cronSecret = process.env.CRON_SECRET || '';
  const authHeader = req.headers.authorization || req.headers.Authorization || '';
  const isCron = Boolean(cronSecret && authHeader === `Bearer ${cronSecret}`);

  let scopedUid = null;
  if (!isCron) {
    try {
      const decoded = await verifyFirebaseBearer(req);
      scopedUid = decoded.uid;
    } catch (err) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
  }

  const { adminDb, FieldValue } = getAdmin();
  const now = Date.now();

  try {
    let q = adminDb
      .collection('scheduled_content')
      .where('status', '==', 'scheduled')
      .where('scheduledAtMs', '<=', now);

    if (scopedUid) {
      q = adminDb
        .collection('scheduled_content')
        .where('ownerUid', '==', scopedUid)
        .where('status', '==', 'scheduled')
        .where('scheduledAtMs', '<=', now);
    }

    const snap = await q.orderBy('scheduledAtMs', 'asc').limit(BATCH_LIMIT).get();
    const results = [];
    for (const d of snap.docs) {
      results.push(await publishSingleItem(adminDb, FieldValue, d.ref));
    }
    return res.status(200).json({ ok: true, checked: snap.size, results });
  } catch (err) {
    return res.status(500).json({ error: 'Scheduler run failed.' });
  }
};
