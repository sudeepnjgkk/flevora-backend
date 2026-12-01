const crypto = require('crypto');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const ALLOWED_TYPES = new Set(['post', 'reel']);
const ALLOWED_AUDIENCES = new Set(['everyone', 'followers', 'closeFriends']);
const CLOUDINARY_PREFIX = 'https://res.cloudinary.com/faqfo0lu/';
const MAX_ACTIVE_SCHEDULES = 25;
const MAX_CAPTION_LEN = 2200;

function isValidTimezone(tz) {
  if (typeof tz !== 'string' || !tz.trim() || tz.length > 64) return false;
  try {
    Intl.DateTimeFormat(undefined, { timeZone: tz.trim() });
    return true;
  } catch {
    return false;
  }
}

function validateSlides(slides, contentType) {
  if (!Array.isArray(slides) || slides.length === 0 || slides.length > 20) {
    return 'At least 1 media item (max 20) is required.';
  }
  if (contentType === 'reel' && slides.length > 1) {
    return 'A scheduled Reel can only contain 1 video.';
  }
  for (const sl of slides) {
    const url = sl?.uploadedUrl || sl?.url || '';
    if (typeof url !== 'string' || !url.startsWith(CLOUDINARY_PREFIX)) {
      return 'All media must be uploaded to Flevora Cloudinary before scheduling.';
    }
    if (contentType === 'reel' && sl?.type !== 'video') {
      return 'Scheduled Reels require a video file.';
    }
  }
  return null;
}

function validateScheduleTime(scheduledAtMs) {
  const ms = Number(scheduledAtMs);
  if (!Number.isFinite(ms)) return 'Invalid scheduled timestamp.';
  const now = Date.now();
  if (ms < now + 60_000) return 'Schedule time must be at least 1 minute in the future.';
  if (ms > now + 365 * 86400_000) return 'Cannot schedule more than 365 days in advance.';
  return null;
}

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

  if (req.method === 'GET') {
    try {
      const statusFilter = typeof req.query?.status === 'string' ? req.query.status.trim() : '';
      const limitNum = Math.min(50, Math.max(1, parseInt(req.query?.limit, 10) || 30));
      let q = adminDb.collection('scheduled_content').where('ownerUid', '==', uid);
      if (statusFilter && statusFilter !== 'all') {
        q = q.where('status', '==', statusFilter);
      }
      const snap = await q.orderBy('scheduledAtMs', 'desc').limit(limitNum).get();
      const items = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
      return res.status(200).json({ ok: true, items });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to load scheduled content.' });
    }
  }

  const body = req.body || {};
  const action = String(body.action || '').trim();

  try {
    const userSnap = await adminDb.collection('users').doc(uid).get();
    const userData = userSnap.exists ? userSnap.data() : {};
    if (['suspended', 'banned', 'deleted', 'deactivated'].includes(userData?.status)) {
      return res.status(403).json({ error: 'Account is restricted from scheduling content.' });
    }

    if (action === 'create') {
      const contentType = String(body.contentType || 'post').trim();
      if (!ALLOWED_TYPES.has(contentType)) return res.status(400).json({ error: 'Invalid contentType.' });

      const audience = String(body.audience || 'everyone').trim();
      if (!ALLOWED_AUDIENCES.has(audience)) return res.status(400).json({ error: 'Invalid audience.' });

      const timezone = String(body.timezone || 'UTC').trim();
      if (!isValidTimezone(timezone)) return res.status(400).json({ error: 'Invalid timezone.' });

      const timeErr = validateScheduleTime(body.scheduledAtMs);
      if (timeErr) return res.status(400).json({ error: timeErr });

      const slideErr = validateSlides(body.slides, contentType);
      if (slideErr) return res.status(400).json({ error: slideErr });

      const caption = String(body.caption || '').slice(0, MAX_CAPTION_LEN);
      const idempotencyKey = String(body.idempotencyKey || '').trim().slice(0, 80) || crypto.randomUUID();

      const dupSnap = await adminDb
        .collection('scheduled_content')
        .where('ownerUid', '==', uid)
        .where('idempotencyKey', '==', idempotencyKey)
        .limit(1)
        .get();
      if (!dupSnap.empty) {
        return res.status(200).json({ ok: true, scheduleId: dupSnap.docs[0].id, deduplicated: true });
      }

      const activeSnap = await adminDb
        .collection('scheduled_content')
        .where('ownerUid', '==', uid)
        .where('status', '==', 'scheduled')
        .limit(MAX_ACTIVE_SCHEDULES + 1)
        .get();
      if (activeSnap.size >= MAX_ACTIVE_SCHEDULES) {
        return res.status(429).json({ error: `Max ${MAX_ACTIVE_SCHEDULES} active scheduled items allowed.` });
      }

      const now = Date.now();
      const scheduledAtMs = Number(body.scheduledAtMs);
      const cleanSlides = body.slides.map((sl) => ({
        id: String(sl.id || `sl_${now}`),
        uploadedUrl: String(sl.uploadedUrl || sl.url),
        type: sl.type === 'video' ? 'video' : 'image',
        filter: String(sl.filter || 'Original'),
        rotate: Number(sl.rotate) || 0,
        flip: Boolean(sl.flip),
        muted: Boolean(sl.muted),
        altText: String(sl.altText || '').slice(0, 300),
      }));

      const docRef = adminDb.collection('scheduled_content').doc();
      const payload = {
        scheduleId: docRef.id,
        ownerUid: uid,
        contentType,
        caption: caption.trim(),
        slides: cleanSlides,
        mediaUrls: cleanSlides.map((s) => s.uploadedUrl),
        mediaTypes: cleanSlides.map((s) => s.type),
        mediaType: cleanSlides[0].type,
        thumbnailUrl: cleanSlides[0].uploadedUrl,
        aspectRatio: String(body.aspectRatio || '1:1'),
        location: String(body.location || '').trim().slice(0, 120),
        taggedUids: Array.isArray(body.taggedUids) ? body.taggedUids.slice(0, 20).map(String) : [],
        collaboratorUids: Array.isArray(body.collaboratorUids) ? body.collaboratorUids.slice(0, 5).map(String) : [],
        audience,
        hideLikeCount: Boolean(body.hideLikeCount),
        hideViewCount: Boolean(body.hideViewCount),
        commentsDisabled: Boolean(body.commentsDisabled),
        allowReshare: body.allowReshare !== false,
        remixOf: body.remixOf?.postId ? { postId: String(body.remixOf.postId), username: String(body.remixOf.username || '') } : null,
        draftId: String(body.draftId || ''),
        scheduledAt: new Date(scheduledAtMs).toISOString(),
        scheduledAtMs,
        timezone,
        status: 'scheduled',
        createdAt: FieldValue.serverTimestamp(),
        createdAtMs: now,
        updatedAt: FieldValue.serverTimestamp(),
        updatedAtMs: now,
        processingStartedAt: null,
        processingStartedAtMs: 0,
        publishedAt: null,
        publishedAtMs: 0,
        publishedContentId: '',
        lastAttemptAt: null,
        lastAttemptAtMs: 0,
        attemptCount: 0,
        nextRetryAtMs: 0,
        failureCode: '',
        safeFailureMessage: '',
        idempotencyKey,
        processingLock: null,
        processingLockExpiresAtMs: 0,
        cancelledAt: null,
        cancelledAtMs: 0,
        lastStatusUpdate: `Scheduled for ${new Date(scheduledAtMs).toISOString()}`,
      };

      await docRef.set(payload);
      return res.status(201).json({ ok: true, scheduleId: docRef.id, item: payload });
    }

    const scheduleId = String(body.scheduleId || '').trim();
    if (!scheduleId) return res.status(400).json({ error: 'scheduleId is required.' });
    const ref = adminDb.collection('scheduled_content').doc(scheduleId);

    if (action === 'update' || action === 'reschedule') {
      const result = await adminDb.runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        if (!snap.exists) return { status: 404, error: 'Scheduled item not found.' };
        const cur = snap.data();
        if (cur.ownerUid !== uid) return { status: 403, error: 'Forbidden.' };
        if (cur.status === 'published' || cur.status === 'cancelled') {
          return { status: 409, error: `Cannot edit ${cur.status} content.` };
        }
        const now = Date.now();
        if (cur.status === 'processing' && cur.processingLock && cur.processingLockExpiresAtMs > now) {
          return { status: 409, error: 'Item is currently publishing. Try again shortly.' };
        }

        const patch = { updatedAt: FieldValue.serverTimestamp(), updatedAtMs: now };
        if (body.scheduledAtMs !== undefined) {
          const tErr = validateScheduleTime(body.scheduledAtMs);
          if (tErr) return { status: 400, error: tErr };
          patch.scheduledAtMs = Number(body.scheduledAtMs);
          patch.scheduledAt = new Date(patch.scheduledAtMs).toISOString();
        }
        if (body.timezone !== undefined) {
          if (!isValidTimezone(body.timezone)) return { status: 400, error: 'Invalid timezone.' };
          patch.timezone = String(body.timezone).trim();
        }
        if (action === 'update') {
          if (body.caption !== undefined) patch.caption = String(body.caption).trim().slice(0, MAX_CAPTION_LEN);
          if (body.location !== undefined) patch.location = String(body.location).trim().slice(0, 120);
          if (body.audience !== undefined) {
            if (!ALLOWED_AUDIENCES.has(body.audience)) return { status: 400, error: 'Invalid audience.' };
            patch.audience = body.audience;
          }
          if (body.hideLikeCount !== undefined) patch.hideLikeCount = Boolean(body.hideLikeCount);
          if (body.hideViewCount !== undefined) patch.hideViewCount = Boolean(body.hideViewCount);
          if (body.commentsDisabled !== undefined) patch.commentsDisabled = Boolean(body.commentsDisabled);
          if (body.allowReshare !== undefined) patch.allowReshare = Boolean(body.allowReshare);
        }
        if (cur.status === 'failed') {
          patch.status = 'scheduled';
          patch.failureCode = '';
          patch.safeFailureMessage = '';
          patch.nextRetryAtMs = 0;
        }
        patch.lastStatusUpdate = action === 'reschedule' ? 'Rescheduled by owner' : 'Updated by owner';
        tx.update(ref, patch);
        return { status: 200, patch };
      });
      if (result.status !== 200) return res.status(result.status).json({ error: result.error });
      return res.status(200).json({ ok: true, scheduleId, updated: result.patch });
    }

    if (action === 'cancel') {
      const result = await adminDb.runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        if (!snap.exists) return { status: 404, error: 'Scheduled item not found.' };
        const cur = snap.data();
        if (cur.ownerUid !== uid) return { status: 403, error: 'Forbidden.' };
        if (cur.status === 'published') return { status: 409, error: 'Already published; cannot cancel.' };
        const now = Date.now();
        if (cur.status === 'processing' && cur.processingLock && cur.processingLockExpiresAtMs > now) {
          return { status: 409, error: 'Publishing is already in progress and cannot be cancelled safely.' };
        }
        if (cur.status === 'cancelled') return { status: 200, alreadyCancelled: true };
        tx.update(ref, {
          status: 'cancelled',
          cancelledAt: FieldValue.serverTimestamp(),
          cancelledAtMs: now,
          updatedAt: FieldValue.serverTimestamp(),
          updatedAtMs: now,
          processingLock: null,
          processingLockExpiresAtMs: 0,
          lastStatusUpdate: 'Cancelled by owner',
        });
        return { status: 200 };
      });
      if (result.status !== 200) return res.status(result.status).json({ error: result.error });
      return res.status(200).json({ ok: true, scheduleId, status: 'cancelled' });
    }

    if (action === 'retry') {
      const result = await adminDb.runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        if (!snap.exists) return { status: 404, error: 'Scheduled item not found.' };
        const cur = snap.data();
        if (cur.ownerUid !== uid) return { status: 403, error: 'Forbidden.' };
        if (cur.status !== 'failed') return { status: 409, error: 'Only failed items can be retried.' };
        if (cur.failureCode === 'PERMANENT_VALIDATION_ERROR') {
          return { status: 400, error: 'Permanent error. Please edit or reschedule this item.' };
        }
        const now = Date.now();
        tx.update(ref, {
          status: 'scheduled',
          nextRetryAtMs: now,
          failureCode: '',
          safeFailureMessage: '',
          updatedAt: FieldValue.serverTimestamp(),
          updatedAtMs: now,
          lastStatusUpdate: 'Queued for retry by owner',
        });
        return { status: 200 };
      });
      if (result.status !== 200) return res.status(result.status).json({ error: result.error });
      return res.status(200).json({ ok: true, scheduleId, status: 'scheduled' });
    }

    return res.status(400).json({ error: 'Unsupported action.' });
  } catch (err) {
    return res.status(500).json({ error: 'Internal scheduling error.' });
  }
};
    
