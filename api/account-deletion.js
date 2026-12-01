const crypto = require('crypto');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const LOCK_TTL_MS = 60_000;
const CLOUD_NAME = 'faqfo0lu';
const CLOUDINARY_PREFIX = `https://res.cloudinary.com/${CLOUD_NAME}/`;

function parseCloudinaryAsset(url) {
  if (typeof url !== 'string' || !url.startsWith(CLOUDINARY_PREFIX)) return null;
  const rest = url.slice(CLOUDINARY_PREFIX.length);
  const parts = rest.split('/');
  const resourceType = parts[0] === 'video' ? 'video' : parts[0] === 'raw' ? 'raw' : 'image';
  const uploadIdx = parts.indexOf('upload');
  if (uploadIdx === -1) return null;
  let afterUpload = parts.slice(uploadIdx + 1);
  if (afterUpload[0] && /^v\d+$/.test(afterUpload[0])) afterUpload = afterUpload.slice(1);
  const joined = afterUpload.join('/').split('?')[0];
  const publicId = joined.replace(/\.[^/.]+$/, '');
  if (!publicId || publicId.includes('..')) return null;
  return { publicId, resourceType, url };
}

async function destroyCloudinaryAsset(asset) {
  const apiKey = process.env.CLOUDINARY_API_KEY;
  const apiSecret = process.env.CLOUDINARY_API_SECRET;
  if (!apiKey || !apiSecret) {
    return { ok: false, permanent: false, error: 'Cloudinary Admin credentials missing on server.' };
  }
  const timestamp = Math.floor(Date.now() / 1000);
  const toSign = `public_id=${asset.publicId}&timestamp=${timestamp}${apiSecret}`;
  const signature = crypto.createHash('sha1').update(toSign).digest('hex');

  const body = new URLSearchParams({
    public_id: asset.publicId,
    timestamp: String(timestamp),
    api_key: apiKey,
    signature,
  });

  const res = await fetch(`https://api.cloudinary.com/v1_1/${CLOUD_NAME}/${asset.resourceType}/destroy`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const json = await res.json().catch(() => ({}));
  if (res.ok && (json.result === 'ok' || json.result === 'not found')) {
    return { ok: true };
  }
  return { ok: false, permanent: res.status === 400, error: json?.error?.message || `HTTP ${res.status}` };
}

async function deleteSubcollectionBounded(colRef, limitCount = 25) {
  const snap = await colRef.limit(limitCount).get();
  if (snap.empty) return 0;
  const batch = colRef.firestore.batch();
  snap.docs.forEach((d) => batch.delete(d.ref));
  await batch.commit();
  return snap.size;
}

async function runDeletionStep(uid) {
  const { adminAuth, adminDb, FieldValue } = getAdmin();
  const jobRef = adminDb.collection('account_deletions').doc(uid);
  const now = Date.now();
  const lockToken = crypto.randomUUID();

  const job = await adminDb.runTransaction(async (tx) => {
    const snap = await tx.get(jobRef);
    if (!snap.exists) return null;
    const d = snap.data();
    if (['completed', 'canceled', 'failed'].includes(d.status)) return { terminal: true, job: d };
    if (d.processingLock && Number(d.processingLockExpiresAtMs) > now) return { busy: true, job: d };

    const nextStatus = d.status === 'confirmed' ? 'processing_firestore' : d.status;
    tx.update(jobRef, {
      status: nextStatus,
      processingLock: lockToken,
      processingLockExpiresAtMs: now + LOCK_TTL_MS,
      updatedAtMs: now,
      updatedAt: FieldValue.serverTimestamp(),
    });
    return { active: true, job: { ...d, status: nextStatus } };
  });

  if (!job) return { status: 'not_found' };
  if (job.terminal || job.busy) return { status: job.job.status, busy: Boolean(job.busy) };

  const cur = job.job;
  const collectedUrls = new Set(Array.isArray(cur.pendingMediaUrls) ? cur.pendingMediaUrls : []);

  try {
    if (cur.status === 'processing_firestore') {
      // 1. User Posts & Reels (+ nested comments/replies)
      const postsSnap = await adminDb.collection('posts').where('uid', '==', uid).limit(10).get();
      if (!postsSnap.empty) {
        for (const pDoc of postsSnap.docs) {
          const pd = pDoc.data() || {};
          if (pd.mediaUrl) collectedUrls.add(pd.mediaUrl);
          if (pd.thumbnailUrl) collectedUrls.add(pd.thumbnailUrl);
          if (pd.voiceoverUrl) collectedUrls.add(pd.voiceoverUrl);
          if (Array.isArray(pd.media)) pd.media.forEach((u) => u && collectedUrls.add(u));

          const cSnap = await pDoc.ref.collection('comments').limit(20).get();
          for (const cDoc of cSnap.docs) {
            await deleteSubcollectionBounded(cDoc.ref.collection('replies'), 20);
            await cDoc.ref.delete();
          }
          if (cSnap.size < 20) await pDoc.ref.delete();
        }
        await jobRef.update({
          pendingMediaUrls: Array.from(collectedUrls),
          deletedPosts: FieldValue.increment(postsSnap.size),
          processingLock: null,
          processingLockExpiresAtMs: 0,
          updatedAtMs: Date.now(),
        });
        return { status: 'processing_firestore', more: true };
      }

      // 2. Stories, Notes, Scheduled Content, Live Sessions, Notifications, Push Events
      const storiesSnap = await adminDb.collection('stories').where('uid', '==', uid).limit(15).get();
      if (!storiesSnap.empty) {
        const b = adminDb.batch();
        storiesSnap.docs.forEach((d) => {
          const sd = d.data() || {};
          if (sd.mediaUrl) collectedUrls.add(sd.mediaUrl);
          if (sd.thumbnailUrl) collectedUrls.add(sd.thumbnailUrl);
          b.delete(d.ref);
        });
        await b.commit();
        await jobRef.update({
          pendingMediaUrls: Array.from(collectedUrls),
          deletedStories: FieldValue.increment(storiesSnap.size),
          processingLock: null,
          processingLockExpiresAtMs: 0,
          updatedAtMs: Date.now(),
        });
        return { status: 'processing_firestore', more: true };
      }

      await adminDb.collection('notes').doc(uid).delete().catch(() => {});

      const schedSnap = await adminDb.collection('scheduled_content').where('ownerUid', '==', uid).limit(15).get();
      if (!schedSnap.empty) {
        const b = adminDb.batch();
        schedSnap.docs.forEach((d) => {
          const sd = d.data() || {};
          if (Array.isArray(sd.mediaUrls)) sd.mediaUrls.forEach((u) => u && collectedUrls.add(u));
          b.delete(d.ref);
        });
        await b.commit();
      }

      const liveSnap = await adminDb.collection('live_sessions').where('hostUid', '==', uid).limit(5).get();
      for (const lDoc of liveSnap.docs) {
        const ld = lDoc.data() || {};
        if (ld.thumbnailUrl) collectedUrls.add(ld.thumbnailUrl);
        for (const sub of ['chat', 'presence', 'reactions', 'moderators', 'guest_requests', 'moderation_logs']) {
          await deleteSubcollectionBounded(lDoc.ref.collection(sub), 25);
        }
        await lDoc.ref.delete();
      }

      const lsSnap = await adminDb.collection('live_schedules').where('hostUid', '==', uid).limit(15).get();
      if (!lsSnap.empty) {
        const b = adminDb.batch();
        lsSnap.docs.forEach((d) => b.delete(d.ref));
        await b.commit();
      }

      const n1 = await adminDb.collection('notifications').where('toUid', '==', uid).limit(20).get();
      const n2 = await adminDb.collection('notifications').where('fromUid', '==', uid).limit(20).get();
      if (!n1.empty || !n2.empty) {
        const b = adminDb.batch();
        n1.docs.forEach((d) => b.delete(d.ref));
        n2.docs.forEach((d) => b.delete(d.ref));
        await b.commit();
      }

      const peSnap = await adminDb.collection('push_events').where('actorUid', '==', uid).limit(20).get();
      if (!peSnap.empty) {
        const b = adminDb.batch();
        peSnap.docs.forEach((d) => b.delete(d.ref));
        await b.commit();
      }

      // User subcollections + avatar
      const uRef = adminDb.collection('users').doc(uid);
      const uSnap = await uRef.get();
      if (uSnap.exists) {
        const ud = uSnap.data() || {};
        if (ud.avatar) collectedUrls.add(ud.avatar);
        if (ud.photoUrl) collectedUrls.add(ud.photoUrl);
        if (ud.coverPhoto) collectedUrls.add(ud.coverPhoto);
      }
      for (const sub of ['collections', 'closeFriends', 'devices', 'security_events', 'scheduled']) {
        await deleteSubcollectionBounded(uRef.collection(sub), 25);
      }

      await jobRef.update({
        status: 'processing_relationships',
        pendingMediaUrls: Array.from(collectedUrls),
        processingLock: null,
        processingLockExpiresAtMs: 0,
        updatedAtMs: Date.now(),
      });
      return { status: 'processing_relationships', more: true };
    }

    if (cur.status === 'processing_relationships') {
      // Clean references from other users without deleting other users
      for (const field of ['followers', 'following', 'followRequests', 'closeFriends', 'blockedUsers', 'restrictedUsers', 'mutedUsers']) {
        const relSnap = await adminDb.collection('users').where(field, 'array-contains', uid).limit(25).get();
        if (!relSnap.empty) {
          const b = adminDb.batch();
          relSnap.docs.forEach((d) => b.update(d.ref, { [field]: FieldValue.arrayRemove(uid) }));
          await b.commit();
        }
      }

      // Shared Conversations & Group DMs: remove membership only, preserve other users' messages
      const convSnap = await adminDb.collection('conversations').where('participants', 'array-contains', uid).limit(20).get();
      for (const cDoc of convSnap.docs) {
        const cd = cDoc.data() || {};
        const remaining = (cd.participants || []).filter((p) => p !== uid);
        const patch = {
          participants: FieldValue.arrayRemove(uid),
          admins: FieldValue.arrayRemove(uid),
        };
        if (cd.type === 'group' && remaining.length > 0 && Array.isArray(cd.admins) && cd.admins.length === 1 && cd.admins[0] === uid) {
          patch.admins = [remaining[0]];
        }
        await cDoc.ref.update(patch).catch(() => {});
      }

      // Broadcast Channels: remove membership or transfer/archive if owner
      const chSnap = await adminDb.collection('channels').where('members', 'array-contains', uid).limit(20).get();
      for (const chDoc of chSnap.docs) {
        const ch = chDoc.data() || {};
        const nextAdmins = (ch.admins || []).filter((a) => a !== uid);
        const patch = {
          members: FieldValue.arrayRemove(uid),
          admins: FieldValue.arrayRemove(uid),
          moderators: FieldValue.arrayRemove(uid),
          memberCount: FieldValue.increment(-1),
        };
        if (ch.ownerUid === uid) {
          if (nextAdmins.length > 0) patch.ownerUid = nextAdmins[0];
          else patch.status = 'archived';
        }
        await chDoc.ref.update(patch).catch(() => {});
      }

      await jobRef.update({
        status: 'processing_media',
        relationshipsCleaned: true,
        processingLock: null,
        processingLockExpiresAtMs: 0,
        updatedAtMs: Date.now(),
      });
      return { status: 'processing_media', more: true };
    }

    if (cur.status === 'processing_media') {
      const urls = Array.from(collectedUrls);
      const batchUrls = urls.slice(0, 10);
      const remainingUrls = urls.slice(10);
      let deletedCount = 0;
      const failedUrls = Array.isArray(cur.failedMediaUrls) ? [...cur.failedMediaUrls] : [];

      for (const url of batchUrls) {
        const asset = parseCloudinaryAsset(url);
        if (!asset) continue;
        // Verify no other active post references this exact media URL
        const refCheck = await adminDb.collection('posts').where('media', 'array-contains', url).limit(1).get();
        if (!refCheck.empty) continue;

        const res = await destroyCloudinaryAsset(asset);
        if (res.ok) deletedCount++;
        else failedUrls.push(url);
      }

      const nextStatus = remainingUrls.length > 0 ? 'processing_media' : 'processing_auth';
      await jobRef.update({
        status: nextStatus,
        pendingMediaUrls: remainingUrls,
        failedMediaUrls: failedUrls.slice(0, 50),
        deletedMedia: FieldValue.increment(deletedCount),
        processingLock: null,
        processingLockExpiresAtMs: 0,
        updatedAtMs: Date.now(),
      });
      return { status: nextStatus, more: true };
    }

    if (cur.status === 'processing_auth') {
      await adminDb.collection('users').doc(uid).delete().catch(() => {});
      try {
        await adminAuth.deleteUser(uid);
      } catch (e) {
        if (e?.code !== 'auth/user-not-found') throw e;
      }

      const doneAt = Date.now();
      await jobRef.update({
        status: 'completed',
        completedAtMs: doneAt,
        completedAt: FieldValue.serverTimestamp(),
        pendingMediaUrls: [],
        processingLock: null,
        processingLockExpiresAtMs: 0,
        updatedAtMs: doneAt,
      });
      return { status: 'completed', more: false };
    }

    return { status: cur.status, more: false };
  } catch (err) {
    await jobRef.update({
      processingLock: null,
      processingLockExpiresAtMs: 0,
      lastErrorSafe: 'Temporary cleanup error. Safe to retry.',
      updatedAtMs: Date.now(),
    }).catch(() => {});
    throw err;
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const cronSecret = process.env.CRON_SECRET || '';
  const authHeader = req.headers.authorization || req.headers.Authorization || '';
  const isCron = Boolean(cronSecret && authHeader === `Bearer ${cronSecret}`);

  let targetUid = '';
  if (isCron) {
    targetUid = String(req.query?.uid || req.body?.uid || '').trim();
  } else {
    try {
      const decoded = await verifyFirebaseBearer(req);
      targetUid = decoded.uid;
    } catch (err) {
      return res.status(err.status || 401).json({ error: err.message });
    }
  }

  if (!targetUid) return res.status(400).json({ error: 'uid is required.' });

  try {
    const out = await runDeletionStep(targetUid);
    return res.status(200).json({ ok: true, ...out });
  } catch {
    return res.status(500).json({ error: 'Deletion step failed safely. Please retry.' });
  }
};

module.exports.runDeletionStep = runDeletionStep;
          
