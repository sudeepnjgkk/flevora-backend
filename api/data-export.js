const crypto = require('crypto');
const zlib = require('zlib');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const EXPORT_TTL_MS = 7 * 86400_000;
const DOWNLOAD_LINK_TTL_MS = 10 * 60_000;
const LOCK_TTL_MS = 45_000;
const EXPO_PUSH_URL = 'https://exp.host/--/api/v2/push/send';

const ALL_CATEGORIES = [
  'account', 'posts', 'reels', 'stories', 'scheduled',
  'interactions', 'relationships', 'messages', 'activity', 'creator', 'media',
];

function getSigningSecret() {
  return process.env.EXPORT_SIGNING_SECRET || process.env.CRON_SECRET || process.env.FIREBASE_PRIVATE_KEY || 'flevora_export_fallback';
}

function signDownloadParams(exportId, uid, expMs) {
  return crypto
    .createHmac('sha256', getSigningSecret())
    .update(`${exportId}:${uid}:${expMs}`)
    .digest('hex');
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(files) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const f of files) {
    const nameBuf = Buffer.from(f.name, 'utf8');
    const rawBuf = Buffer.from(f.content, 'utf8');
    const compBuf = zlib.deflateRawSync(rawBuf);
    const crc = crc32(rawBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compBuf.length, 18);
    local.writeUInt32LE(rawBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);

    localParts.push(local, compBuf);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compBuf.length, 20);
    central.writeUInt32LE(rawBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    centralParts.push(central);
    offset += local.length + compBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, end]);
}

function sanitizeUser(d) {
  if (!d) return {};
  const copy = { ...d };
  delete copy.password;
  delete copy.otp;
  delete copy.pushToken;
  return copy;
}

async function notifyExportPush(adminDb, FieldValue, uid, type, title, message, exportId) {
  try {
    await adminDb.collection('notifications').add({
      toUid: uid,
      fromUid: uid,
      fromUsername: 'flevora',
      type,
      exportId,
      message,
      read: false,
      createdAt: FieldValue.serverTimestamp(),
    });
    const devSnap = await adminDb.collection('users').doc(uid).collection('devices').where('enabled', '==', true).get();
    const tokens = devSnap.docs.map((d) => d.data()?.token).filter((t) => typeof t === 'string' && t.startsWith('ExponentPushToken['));
    if (!tokens.length) return;
    await fetch(EXPO_PUSH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(tokens.map((to) => ({
        to, sound: 'default', title, body: message, channelId: 'default',
        data: { type, exportId, route: '/settings' },
      }))),
    }).catch(() => {});
  } catch {}
}

async function collectExportData(adminDb, FieldValue, exportId, uid) {
  const expRef = adminDb.collection('data_exports').doc(exportId);
  const now = Date.now();
  const lock = crypto.randomUUID();

  const locked = await adminDb.runTransaction(async (tx) => {
    const snap = await tx.get(expRef);
    if (!snap.exists) return null;
    const d = snap.data();
    if (d.ownerUid !== uid || ['ready', 'canceled', 'expired'].includes(d.status)) return { done: true, d };
    if (d.processingLock && Number(d.processingLockExpiresAtMs) > now) return { busy: true, d };
    tx.update(expRef, {
      status: 'collecting',
      stage: 'collecting_records',
      processingLock: lock,
      processingLockExpiresAtMs: now + LOCK_TTL_MS,
      updatedAtMs: now,
    });
    return { active: true, d };
  });

  if (!locked) return { error: 'Export not found.' };
  if (locked.done || locked.busy) return { status: locked.d.status };

  const cats = new Set(Array.isArray(locked.d.categories) && locked.d.categories.length ? locked.d.categories : ALL_CATEGORIES);
  const counts = {};
  const chunks = [];
  const mediaManifest = [];

  try {
    const uSnap = await adminDb.collection('users').doc(uid).get();
    const uData = sanitizeUser(uSnap.exists ? uSnap.data() : {});
    if (uData.status === 'deleting') {
      await expRef.update({ status: 'canceled', stage: 'account_deleting', processingLock: null, updatedAtMs: Date.now() });
      return { status: 'canceled' };
    }

    if (cats.has('account')) {
      chunks.push({ name: 'account/profile.json', data: uData });
      chunks.push({
        name: 'account/privacy_settings.json',
        data: {
          isPrivate: Boolean(uData.isPrivate),
          commentsControl: uData.commentsControl || 'everyone',
          allowTags: uData.allowTags || 'everyone',
          allowMessagesFrom: uData.allowMessagesFrom || 'everyone',
          hiddenWords: uData.hiddenWords || [],
          language: uData.language || 'English',
          darkMode: Boolean(uData.darkMode),
        },
      });
      if (uData.avatar) mediaManifest.push({ category: 'avatar', url: uData.avatar, ownerUid: uid });
    }

    if (cats.has('posts') || cats.has('reels')) {
      const pSnap = await adminDb.collection('posts').where('uid', '==', uid).limit(200).get();
      const allPosts = pSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
      const posts = allPosts.filter((p) => p.mediaType !== 'video');
      const reels = allPosts.filter((p) => p.mediaType === 'video');
      if (cats.has('posts')) {
        chunks.push({ name: 'content/posts.json', data: posts });
        counts.posts = posts.length;
      }
      if (cats.has('reels')) {
        chunks.push({ name: 'content/reels.json', data: reels });
        counts.reels = reels.length;
      }
      allPosts.forEach((p) => {
        if (Array.isArray(p.media)) p.media.forEach((u) => mediaManifest.push({ category: p.mediaType === 'video' ? 'reel' : 'post', postId: p.id, url: u }));
        else if (p.mediaUrl) mediaManifest.push({ category: p.mediaType === 'video' ? 'reel' : 'post', postId: p.id, url: p.mediaUrl });
      });
    }

    if (cats.has('stories')) {
      const sSnap = await adminDb.collection('stories').where('uid', '==', uid).limit(100).get();
      const stories = sSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
      chunks.push({ name: 'content/stories.json', data: stories });
      counts.stories = stories.length;
    }

    if (cats.has('scheduled')) {
      const scSnap = await adminDb.collection('scheduled_content').where('ownerUid', '==', uid).limit(100).get();
      const scheduled = scSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
      chunks.push({ name: 'content/scheduled-content.json', data: scheduled });
      counts.scheduled = scheduled.length;
    }
        if (cats.has('interactions')) {
      const likedSnap = await adminDb.collection('posts').where('likes', 'array-contains', uid).limit(100).get();
      const likedIds = likedSnap.docs.map((d) => ({ postId: d.id, uid: d.data()?.uid || '', mediaType: d.data()?.mediaType || 'image' }));
      chunks.push({
        name: 'interactions/interactions.json',
        data: {
          savedPostIds: uData.savedPosts || [],
          likedPosts: likedIds,
        },
      });
      counts.interactions = (uData.savedPosts?.length || 0) + likedIds.length;
    }

    if (cats.has('creator')) {
      chunks.push({
        name: 'creator/creator-settings.json',
        data: {
          accountType: uData.accountType || 'personal',
          isProfessional: Boolean(uData.isProfessional),
          category: uData.category || '',
          showCategoryOnProfile: uData.showCategoryOnProfile !== false,
        },
      });
    }

    if (cats.has('relationships')) {
      const cfSnap = await adminDb.collection('users').doc(uid).collection('closeFriends').limit(200).get();
      chunks.push({
        name: 'relationships/relationships.json',
        data: {
          followers: uData.followers || [],
          following: uData.following || [],
          followRequests: uData.followRequests || [],
          closeFriends: cfSnap.docs.map((d) => d.id),
          blockedUsers: uData.blockedUsers || [],
          restrictedUsers: uData.restrictedUsers || [],
          mutedUsers: uData.mutedUsers || [],
        },
      });
      counts.relationships = (uData.followers?.length || 0) + (uData.following?.length || 0);
    }

    if (cats.has('messages')) {
      const convSnap = await adminDb.collection('conversations').where('participants', 'array-contains', uid).limit(40).get();
      const authoredMessages = [];
      const convSummary = [];
      for (const cDoc of convSnap.docs) {
        const cd = cDoc.data() || {};
        convSummary.push({ conversationId: cDoc.id, type: cd.type || 'direct', participantCount: (cd.participants || []).length });
        const mSnap = await cDoc.ref.collection('messages').where('senderUid', '==', uid).limit(100).get();
        mSnap.docs.forEach((m) => authoredMessages.push({ conversationId: cDoc.id, id: m.id, ...m.data() }));
      }
      chunks.push({ name: 'messages/conversations.json', data: convSummary });
      chunks.push({ name: 'messages/authored-messages.json', data: authoredMessages });
      counts.messages = authoredMessages.length;
    }

    if (cats.has('activity')) {
      const [nSnap, call1, liveSnap, repSnap] = await Promise.all([
        adminDb.collection('notifications').where('toUid', '==', uid).limit(100).get(),
        adminDb.collection('dm_calls').where('callerUid', '==', uid).limit(50).get(),
        adminDb.collection('live_sessions').where('hostUid', '==', uid).limit(50).get(),
        adminDb.collection('reports').where('reporterUid', '==', uid).limit(50).get(),
      ]);
      const notifications = nSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
      const calls = call1.docs.map((d) => ({ id: d.id, ...d.data() }));
      const lives = liveSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
      const reports = repSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
      chunks.push({ name: 'activity/notifications.json', data: notifications });
      chunks.push({ name: 'activity/call-history.json', data: calls });
      chunks.push({ name: 'activity/live-history.json', data: lives });
      chunks.push({ name: 'activity/reports.json', data: reports });
      counts.activity = notifications.length + calls.length + lives.length;
    }

    if (cats.has('media')) {
      chunks.push({ name: 'media/media-manifest.json', data: mediaManifest });
      counts.media = mediaManifest.length;
    }

    const summary = {
      exportId,
      ownerUid: uid,
      format: 'flevora-zip-v1',
      exportedAt: new Date().toISOString(),
      includedCategories: Array.from(cats),
      counts,
      note: 'Other participants private profiles, raw auth tokens, and expired/deleted messages are excluded for privacy.',
    };
    chunks.push({ name: 'metadata/export-summary.json', data: summary });

    const batch = adminDb.batch();
    chunks.forEach((ch, idx) => {
      const cRef = expRef.collection('chunks').doc(String(idx).padStart(3, '0'));
      batch.set(cRef, { name: ch.name, json: JSON.stringify(ch.data, null, 2) });
    });
    await batch.commit();

    const readyAt = Date.now();
    await expRef.update({
      status: 'ready',
      stage: 'completed',
      counts,
      chunkCount: chunks.length,
      readyAtMs: readyAt,
      expiresAtMs: readyAt + EXPORT_TTL_MS,
      processingLock: null,
      processingLockExpiresAtMs: 0,
      updatedAtMs: readyAt,
    });

    await notifyExportPush(adminDb, FieldValue, uid, 'export_ready', 'Your Data Export is Ready', 'Tap to download your Flevora information archive.', exportId);
    return { status: 'ready', counts };
  } catch (err) {
    await expRef.update({
      status: 'failed',
      stage: 'failed',
      errorSafe: 'Temporary error collecting export data. Tap Retry.',
      processingLock: null,
      processingLockExpiresAtMs: 0,
      updatedAtMs: Date.now(),
    }).catch(() => {});
    return { status: 'failed' };
  }
}

module.exports = async function handler(req, res) {
  const { adminDb, FieldValue } = getAdmin();

  if (req.method === 'GET' && req.query?.action === 'download') {
    const id = String(req.query.id || '').trim();
    const uid = String(req.query.uid || '').trim();
    const exp = Number(req.query.exp || 0);
    const sig = String(req.query.sig || '').trim();
    if (!id || !uid || !exp || !sig || Date.now() > exp) {
      return res.status(403).json({ error: 'Download link expired or invalid.' });
    }
    const expected = signDownloadParams(id, uid, exp);
    if (sig !== expected) return res.status(403).json({ error: 'Invalid signature.' });

    const expSnap = await adminDb.collection('data_exports').doc(id).get();
    if (!expSnap.exists) return res.status(404).json({ error: 'Export not found.' });
    const ed = expSnap.data();
    if (ed.ownerUid !== uid || ed.status !== 'ready' || (ed.expiresAtMs && Date.now() > ed.expiresAtMs)) {
      return res.status(410).json({ error: 'Export is no longer available.' });
    }

    const chunkSnap = await expSnap.ref.collection('chunks').get();
    const files = chunkSnap.docs.map((d) => ({ name: `flevora-data-export/${d.data().name}`, content: d.data().json || '{}' }));
    files.push({
      name: 'flevora-data-export/README.html',
      content: `<html><body><h1>Flevora Personal Data Export</h1><p>Export ID: ${id}</p><p>Generated: ${new Date(ed.readyAtMs || Date.now()).toISOString()}</p><p>Expires: ${new Date(ed.expiresAtMs).toISOString()}</p></body></html>`,
    });

    const zipBuf = buildZipBuffer(files);
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="flevora-export-${id.slice(0, 8)}.zip"`);
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(zipBuf);
  }

  let decoded;
  try {
    decoded = await verifyFirebaseBearer(req);
  } catch (err) {
    return res.status(err.status || 401).json({ error: err.message });
  }
  const uid = decoded.uid;

  if (req.method === 'GET') {
    const snap = await adminDb.collection('data_exports').where('ownerUid', '==', uid).orderBy('createdAtMs', 'desc').limit(15).get();
    const now = Date.now();
    const exportsList = snap.docs.map((d) => {
      const x = d.data();
      const expired = x.status === 'ready' && x.expiresAtMs && now > x.expiresAtMs;
      return {
        exportId: d.id,
        status: expired ? 'expired' : x.status,
        stage: x.stage,
        categories: x.categories || ALL_CATEGORIES,
        counts: x.counts || {},
        createdAtMs: x.createdAtMs || 0,
        readyAtMs: x.readyAtMs || 0,
        expiresAtMs: x.expiresAtMs || 0,
        errorSafe: x.errorSafe || '',
      };
    });
    return res.status(200).json({ ok: true, exports: exportsList });
  }

  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  const body = req.body || {};
  const action = String(body.action || '').trim();

  if (action === 'request') {
    const uSnap = await adminDb.collection('users').doc(uid).get();
    if (uSnap.data()?.status === 'deleting') {
      return res.status(403).json({ error: 'Data export is unavailable while account deletion is in progress.' });
    }

    const activeSnap = await adminDb.collection('data_exports').where('ownerUid', '==', uid).where('status', 'in', ['requested', 'collecting']).limit(1).get();
    if (!activeSnap.empty) {
      return res.status(200).json({ ok: true, exportId: activeSnap.docs[0].id, deduplicated: true });
    }

    const categories = Array.isArray(body.categories) && body.categories.length
      ? body.categories.filter((c) => ALL_CATEGORIES.includes(c))
      : ALL_CATEGORIES;

    const now = Date.now();
    const ref = adminDb.collection('data_exports').doc();
    await ref.set({
      exportId: ref.id,
      ownerUid: uid,
      status: 'requested',
      stage: 'queued',
      categories,
      createdAt: FieldValue.serverTimestamp(),
      createdAtMs: now,
      updatedAtMs: now,
      expiresAtMs: now + EXPORT_TTL_MS,
      processingLock: null,
      processingLockExpiresAtMs: 0,
    });

    const out = await collectExportData(adminDb, FieldValue, ref.id, uid);
    return res.status(201).json({ ok: true, exportId: ref.id, ...out });
  }

  const exportId = String(body.exportId || '').trim();
  if (!exportId) return res.status(400).json({ error: 'exportId is required.' });
  const expRef = adminDb.collection('data_exports').doc(exportId);
  const expSnap = await expRef.get();
  if (!expSnap.exists || expSnap.data()?.ownerUid !== uid) {
    return res.status(404).json({ error: 'Export not found.' });
  }

  if (action === 'retry') {
    if (expSnap.data().status !== 'failed') return res.status(409).json({ error: 'Only failed exports can be retried.' });
    await expRef.update({ status: 'requested', stage: 'retrying', errorSafe: '', updatedAtMs: Date.now() });
    const out = await collectExportData(adminDb, FieldValue, exportId, uid);
    return res.status(200).json({ ok: true, exportId, ...out });
  }

  if (action === 'cancel') {
    if (!['requested', 'collecting'].includes(expSnap.data().status)) {
      return res.status(409).json({ error: 'Cannot cancel at this stage.' });
    }
    await expRef.update({ status: 'canceled', stage: 'canceled', processingLock: null, updatedAtMs: Date.now() });
    return res.status(200).json({ ok: true, exportId, status: 'canceled' });
  }

  if (action === 'download_link') {
    const ed = expSnap.data();
    if (ed.status !== 'ready' || (ed.expiresAtMs && Date.now() > ed.expiresAtMs)) {
      return res.status(410).json({ error: 'Export is not ready or has expired.' });
    }
    const expMs = Date.now() + DOWNLOAD_LINK_TTL_MS;
    const sig = signDownloadParams(exportId, uid, expMs);
    const proto = req.headers['x-forwarded-proto'] || 'https';
    const host = req.headers.host || 'flevora-backend.vercel.app';
    const url = `${proto}://${host}/api/data-export?action=download&id=${encodeURIComponent(exportId)}&uid=${encodeURIComponent(uid)}&exp=${expMs}&sig=${sig}`;
    return res.status(200).json({ ok: true, url, expiresAtMs: expMs });
  }

  return res.status(400).json({ error: 'Unsupported action.' });
};
