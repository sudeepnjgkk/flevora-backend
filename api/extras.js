const crypto = require('crypto');
const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const HELP_ARTICLES = [
  { id: 'acc_privacy', cat: 'Privacy & Safety', title: 'Private Accounts & Close Friends', body: 'Switch to a Private Account in Settings so only approved followers see your posts, Reels, and stories. Close Friends lets you share stories with a selected list.' },
  { id: 'collab_guide', cat: 'Posts & Reels', title: 'How Collab Posts Work', body: 'Invite up to 5 collaborators when creating or editing a post. Once accepted, the post appears on both profiles and shares attribution.' },
  { id: 'archive_del', cat: 'Account & Content', title: 'Archive vs Recently Deleted', body: 'Archived posts/Reels are hidden from public view indefinitely and can be restored anytime. Recently Deleted items stay for 30 days before permanent removal.' },
  { id: 'verify_badge', cat: 'Verification', title: 'Verified Badge Eligibility', body: 'Submit a verification request from Settings → Verified Badge. Only Flevora admins can approve or revoke verified badges after review.' },
  { id: 'monetization', cat: 'Creators', title: 'Creator Monetization, Gifts & Subscriptions', body: 'Monetization requires an active account in good standing and a configured payment provider. Flevora never simulates payouts without verified provider settlement.' },
  { id: 'copyright', cat: 'Legal & Safety', title: 'Copyright & Counter-Notifications', body: 'Submit a copyright complaint with original work details and declaration. Content is reviewed by admins before enforcement.' },
];

function clean(v, max = 120) {
  return String(v || '').replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, max);
}

async function destroyCloudinaryIfUnused(adminDb, mediaUrl) {
  const key = process.env.CLOUDINARY_API_KEY;
  const secret = process.env.CLOUDINARY_API_SECRET;
  const cloud = process.env.CLOUDINARY_CLOUD_NAME || 'faqfo0lu';
  if (!key || !secret || !mediaUrl || !mediaUrl.includes('res.cloudinary.com')) return false;
  const dup = await adminDb.collection('posts').where('mediaUrl', '==', mediaUrl).limit(1).get();
  if (!dup.empty) return false;
  const m = mediaUrl.match(/\/upload\/(?:v\d+\/)?(.+)\.[a-z0-9]+$/i);
  if (!m?.[1]) return false;
  const publicId = m[1];
  const resourceType = mediaUrl.includes('/video/upload/') ? 'video' : 'image';
  const ts = Math.floor(Date.now() / 1000);
  const sig = crypto.createHash('sha1').update(`public_id=${publicId}&timestamp=${ts}${secret}`).digest('hex');
  const form = new URLSearchParams({ public_id: publicId, timestamp: String(ts), api_key: key, signature: sig });
  const r = await fetch(`https://api.cloudinary.com/v1_1/${cloud}/${resourceType}/destroy`, { method: 'POST', body: form });
  return r.ok;
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'GET' && req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });

  try {
    const decoded = await verifyFirebaseBearer(req);
    const uid = decoded.uid;
    const { adminDb, FieldValue } = getAdmin();
    const body = req.method === 'POST' ? (typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {})) : {};
    const p = { ...(req.query || {}), ...body };
    const action = clean(p.action, 32);

    // 1. COLLAB POSTS (invite, cancel, remove)
    if (action === 'collab') {
      const { op, postId, targetUid } = p;
      if (!postId) return res.status(400).json({ ok: false, error: 'postId required.' });
      const postRef = adminDb.collection('posts').doc(String(postId));
      const postSnap = await postRef.get();
      if (!postSnap.exists) return res.status(404).json({ ok: false, error: 'Post not found.' });
      const post = postSnap.data() || {};
      const isOwner = post.uid === uid;

      if (op === 'invite') {
        if (!isOwner) return res.status(403).json({ ok: false, error: 'Only owner can invite collaborators.' });
        const tUid = clean(targetUid, 64);
        if (!tUid || tUid === uid) return res.status(400).json({ ok: false, error: 'Invalid targetUid.' });
        const [meSnap, tSnap] = await Promise.all([adminDb.collection('users').doc(uid).get(), adminDb.collection('users').doc(tUid).get()]);
        if (!tSnap.exists) return res.status(404).json({ ok: false, error: 'User not found.' });
        const me = meSnap.data() || {};
        const tu = tSnap.data() || {};
        if ((me.blockedUsers || []).includes(tUid) || (tu.blockedUsers || []).includes(uid)) {
          return res.status(403).json({ ok: false, error: 'Cannot invite blocked user.' });
        }
        const total = (post.collaborators || []).length + (post.pendingCollaborators || []).length;
        if (total >= 5) return res.status(400).json({ ok: false, error: 'Maximum 5 collaborators allowed.' });
        await postRef.update({ pendingCollaborators: FieldValue.arrayUnion(tUid), updatedAt: FieldValue.serverTimestamp() });
        await adminDb.collection('notifications').add({
          toUid: tUid, fromUid: uid, fromUsername: me.username || 'user', type: 'collab_invite',
          postId, message: 'invited you to collaborate on a post.', read: false, createdAt: FieldValue.serverTimestamp(),
        });
        return res.status(200).json({ ok: true });
      }
      if (op === 'cancel') {
        if (!isOwner) return res.status(403).json({ ok: false, error: 'Only owner can cancel invitation.' });
        await postRef.update({ pendingCollaborators: FieldValue.arrayRemove(clean(targetUid, 64)), updatedAt: FieldValue.serverTimestamp() });
        return res.status(200).json({ ok: true });
      }
      if (op === 'remove') {
        const tUid = clean(targetUid || uid, 64);
        if (!isOwner && tUid !== uid) return res.status(403).json({ ok: false, error: 'Not authorized to remove collaborator.' });
        await postRef.update({ collaborators: FieldValue.arrayRemove(tUid), pendingCollaborators: FieldValue.arrayRemove(tUid), updatedAt: FieldValue.serverTimestamp() });
        return res.status(200).json({ ok: true });
      }
      return res.status(400).json({ ok: false, error: 'Invalid collab op.' });
    }

    // 2. ADD YOURS DISCOVERY
    if (action === 'add_yours') {
      const promptQ = clean(p.prompt || '', 100).toLowerCase();
      const snap = await adminDb.collection('stories').orderBy('createdAt', 'desc').limit(80).get();
      const now = Date.now();
      const meSnap = await adminDb.collection('users').doc(uid).get();
      const me = meSnap.data() || {};
      const promptsMap = {};
      const responses = [];
      for (const d of snap.docs) {
        const st = { id: d.id, ...d.data() };
        if (st.archived || (st.expiresAt && st.expiresAt <= now)) continue;
        if ((me.blockedUsers || []).includes(st.uid)) continue;
        if (st.closeFriendsOnly && st.uid !== uid) continue;
        const aySticker = (Array.isArray(st.stickers) ? st.stickers : []).find((x) => x.type === 'add_yours');
        const pText = clean(st.addYoursPrompt || aySticker?.prompt || '', 100);
        if (!pText) continue;
        const key = pText.toLowerCase();
        if (!promptsMap[key]) promptsMap[key] = { prompt: pText, count: 0, coverUrl: st.mediaUrl || '' };
        promptsMap[key].count += 1;
        if (!promptQ || key === promptQ) responses.push(st);
      }
      return res.status(200).json({ ok: true, prompts: Object.values(promptsMap).sort((a, b) => b.count - a.count), responses: responses.slice(0, 30) });
    }

    // 3. QR PROFILE RESOLUTION
    if (action === 'resolve_qr') {
      const uname = clean(p.username || '', 40).toLowerCase().replace(/^@/, '');
      const targetId = clean(p.uid || '', 64);
      let userSnap = null;
      if (targetId) userSnap = await adminDb.collection('users').doc(targetId).get();
      else if (uname) {
        const q = await adminDb.collection('users').where('username', '==', uname).limit(1).get();
        if (!q.empty) userSnap = q.docs[0];
      }
      if (!userSnap || !userSnap.exists) return res.status(404).json({ ok: false, error: 'Profile not found.' });
      const u = userSnap.data() || {};
      if (['deleted', 'deactivated', 'suspended', 'banned'].includes(u.status)) {
        return res.status(410).json({ ok: false, error: 'This profile is unavailable.' });
      }
      return res.status(200).json({ ok: true, uid: userSnap.id, username: u.username, fullName: u.fullName || '', isVerified: Boolean(u.isVerified || u.verified) });
    }
        // 4. CROSS-POSTING SETTINGS & AUDIT LOG
    if (action === 'crosspost') {
      const cfgRef = adminDb.collection('users').doc(uid).collection('crosspost_settings').doc('config');
      if (req.method === 'GET') {
        const [cfg, logs] = await Promise.all([
          cfgRef.get(),
          adminDb.collection('users').doc(uid).collection('crosspost_logs').orderBy('createdAtMs', 'desc').limit(15).get(),
        ]);
        return res.status(200).json({ ok: true, config: cfg.exists ? cfg.data() : { broadcastDefault: false }, logs: logs.docs.map((d) => ({ id: d.id, ...d.data() })) });
      }
      if (p.op === 'save_config') {
        await cfgRef.set({ broadcastDefault: Boolean(p.broadcastDefault), updatedAtMs: Date.now() }, { merge: true });
        return res.status(200).json({ ok: true });
      }
      if (p.op === 'log_share') {
        const postId = clean(p.postId, 64);
        const dest = clean(p.destination || 'system_share', 32);
        if (!postId || !p.consent) return res.status(400).json({ ok: false, error: 'postId and user consent required.' });
        const dup = await adminDb.collection('users').doc(uid).collection('crosspost_logs')
          .where('postId', '==', postId).where('destination', '==', dest).limit(1).get();
        if (!dup.empty) return res.status(200).json({ ok: true, deduplicated: true });
        await adminDb.collection('users').doc(uid).collection('crosspost_logs').add({
          postId, destination: dest, status: 'shared', createdAtMs: Date.now(), createdAt: FieldValue.serverTimestamp(),
        });
        return res.status(201).json({ ok: true });
      }
    }

    // 5. ARCHIVE & RESTORE (Posts, Reels, Stories)
    if (action === 'archive') {
      if (req.method === 'GET') {
        const [pSnap, sSnap] = await Promise.all([
          adminDb.collection('posts').where('uid', '==', uid).where('isArchived', '==', true).limit(40).get(),
          adminDb.collection('stories').where('uid', '==', uid).where('archived', '==', true).limit(40).get(),
        ]);
        return res.status(200).json({
          ok: true,
          posts: pSnap.docs.map((d) => ({ id: d.id, ...d.data() })).filter((x) => !x.isDeleted),
          stories: sSnap.docs.map((d) => ({ id: d.id, ...d.data() })).filter((x) => !x.isDeleted),
        });
      }
      const { itemType, itemId, archived } = p;
      const col = itemType === 'story' ? 'stories' : 'posts';
      const ref = adminDb.collection(col).doc(clean(itemId, 64));
      const snap = await ref.get();
      if (!snap.exists || snap.data().uid !== uid) return res.status(403).json({ ok: false, error: 'Unauthorized.' });
      await ref.update(col === 'stories' ? { archived: Boolean(archived) } : { isArchived: Boolean(archived), updatedAt: FieldValue.serverTimestamp() });
      return res.status(200).json({ ok: true });
    }

    // 6. RECENTLY DELETED (30-Day Retention, Restore, Permanent Delete + Cloudinary Cleanup)
    if (action === 'recently_deleted') {
      if (req.method === 'GET') {
        const snap = await adminDb.collection('recently_deleted').where('uid', '==', uid).limit(40).get();
        const now = Date.now();
        const items = snap.docs.map((d) => ({ id: d.id, ...d.data() })).filter((x) => x.expiresAtMs > now);
        return res.status(200).json({ ok: true, items });
      }
      const { op, itemType, itemId } = p;
      const col = itemType === 'story' ? 'stories' : 'posts';
      const cleanId = clean(itemId, 64);
      const delRef = adminDb.collection('recently_deleted').doc(`${col}_${cleanId}`);
      const itemRef = adminDb.collection(col).doc(cleanId);

      if (op === 'soft_delete') {
        const snap = await itemRef.get();
        if (!snap.exists || snap.data().uid !== uid) return res.status(403).json({ ok: false, error: 'Unauthorized.' });
        const d = snap.data();
        const now = Date.now();
        await itemRef.update({ isDeleted: true, status: 'recently_deleted', deletedAtMs: now });
        await delRef.set({
          uid, itemType: d.mediaType === 'video' && col === 'posts' ? 'reel' : (col === 'stories' ? 'story' : 'post'),
          itemId: cleanId, collection: col, caption: d.caption || '', mediaUrl: d.mediaUrl || d.media?.[0] || '',
          deletedAtMs: now, expiresAtMs: now + RETENTION_MS,
        });
        return res.status(200).json({ ok: true });
      }
      if (op === 'restore') {
        const dSnap = await delRef.get();
        if (!dSnap.exists || dSnap.data().uid !== uid) return res.status(404).json({ ok: false, error: 'Not found.' });
        if (dSnap.data().expiresAtMs <= Date.now()) return res.status(410).json({ ok: false, error: 'Retention period expired.' });
        await itemRef.update({ isDeleted: false, status: 'published', deletedAtMs: FieldValue.delete() });
        await delRef.delete();
        return res.status(200).json({ ok: true });
      }
      if (op === 'permanent_delete') {
        const dSnap = await delRef.get();
        if (!dSnap.exists || dSnap.data().uid !== uid) return res.status(403).json({ ok: false, error: 'Unauthorized.' });
        const mediaUrl = dSnap.data().mediaUrl;
        await itemRef.delete().catch(() => {});
        await delRef.delete();
        if (mediaUrl) await destroyCloudinaryIfUnused(adminDb, mediaUrl).catch(() => {});
        return res.status(200).json({ ok: true });
      }
    }

    // 7. YOUR ACTIVITY
    if (action === 'activity') {
      const days = Number(p.days || 30);
      const sinceMs = days > 0 ? Date.now() - days * 86400000 : 0;
      const [myPostsSnap, likedSnap, histSnap] = await Promise.all([
        adminDb.collection('posts').where('uid', '==', uid).limit(40).get(),
        adminDb.collection('posts').where('likes', 'array-contains', uid).limit(30).get(),
        adminDb.collection('users').doc(uid).collection('search_history').doc('recent').get(),
      ]);
      const filterMs = (d) => !sinceMs || (d.createdAt?.toMillis?.() || d.createdAtMs || Date.now()) >= sinceMs;
      const posts = myPostsSnap.docs.map((d) => ({ id: d.id, ...d.data() })).filter(filterMs);
      const likes = likedSnap.docs.map((d) => ({ id: d.id, ...d.data() })).filter(filterMs);
      const searches = histSnap.exists && Array.isArray(histSnap.data()?.items) ? histSnap.data().items : [];
      return res.status(200).json({
        ok: true,
        summary: { postsCount: posts.length, likesCount: likes.length, searchesCount: searches.length },
        posts: posts.slice(0, 20), likes: likes.slice(0, 20), searches,
      });
    }

    // 8. HELP CENTRE
    if (action === 'help') {
      if (req.method === 'POST' && p.op === 'feedback') {
        await adminDb.collection('help_feedback').add({
          articleId: clean(p.articleId, 40), helpful: Boolean(p.helpful), uid, createdAtMs: Date.now(),
        });
        return res.status(200).json({ ok: true });
      }
      const q = clean(p.q || '', 40).toLowerCase();
      const articles = HELP_ARTICLES.filter((a) => !q || a.title.toLowerCase().includes(q) || a.body.toLowerCase().includes(q) || a.cat.toLowerCase().includes(q));
      return res.status(200).json({ ok: true, articles });
    }

    // 9. CREATOR MONETIZATION, GIFTS & SUBSCRIPTIONS (Safe Architecture — No Fake Payouts)
    if (action === 'monetization') {
      const [uSnap, mSnap, txSnap] = await Promise.all([
        adminDb.collection('users').doc(uid).get(),
        adminDb.collection('monetization_accounts').doc(uid).get(),
        adminDb.collection('monetization_transactions').where('uid', '==', uid).limit(20).get(),
      ]);
      const u = uSnap.data() || {};
      const followers = Array.isArray(u.followers) ? u.followers.length : 0;
      const standingOk = !['suspended', 'banned'].includes(u.status);
      const providerConfigured = Boolean(process.env.RAZORPAY_KEY_ID || process.env.STRIPE_SECRET_KEY);
      return res.status(200).json({
        ok: true,
        providerConfigured,
        eligibility: { standingOk, followers, minFollowers: 1000, eligible: standingOk && followers >= 1000 },
        account: mSnap.exists ? mSnap.data() : { status: providerConfigured ? 'not_enrolled' : 'provider_not_configured', balanceMinor: 0, currency: 'INR' },
        transactions: txSnap.docs.map((d) => ({ id: d.id, ...d.data() })),
        giftCatalog: [
          { id: 'spark', name: 'Flevora Spark', coins: 10, enabled: providerConfigured },
          { id: 'crown', name: 'Creator Crown', coins: 50, enabled: providerConfigured },
          { id: 'rocket', name: 'Boost Rocket', coins: 100, enabled: providerConfigured },
        ],
      });
    }

    // 10. PRODUCT TAGGING & SHOPPING
    if (action === 'products') {
      if (req.method === 'GET') {
        const ownerUid = clean(p.ownerUid || '', 64);
        let qRef = adminDb.collection('products');
        if (ownerUid) qRef = qRef.where('ownerUid', '==', ownerUid);
        const snap = await qRef.limit(30).get();
        return res.status(200).json({ ok: true, products: snap.docs.map((d) => ({ id: d.id, ...d.data() })).filter((x) => !x.isDeleted) });
      }
      if (p.op === 'create') {
        const title = clean(p.title, 80);
        const externalUrl = clean(p.externalUrl, 240);
        if (!title || !/^https?:\/\//i.test(externalUrl)) return res.status(400).json({ ok: false, error: 'Valid title and https:// product URL required.' });
        const ref = await adminDb.collection('products').add({
          ownerUid: uid, title, priceText: clean(p.priceText, 24), imageUrl: clean(p.imageUrl, 300),
          externalUrl, inStock: p.inStock !== false, isDeleted: false, createdAtMs: Date.now(), createdAt: FieldValue.serverTimestamp(),
        });
        return res.status(201).json({ ok: true, productId: ref.id });
      }
      if (p.op === 'delete') {
        const ref = adminDb.collection('products').doc(clean(p.productId, 64));
        const s = await ref.get();
        if (!s.exists || s.data().ownerUid !== uid) return res.status(403).json({ ok: false, error: 'Unauthorized.' });
        await ref.update({ isDeleted: true });
        return res.status(200).json({ ok: true });
      }
    }

    return res.status(400).json({ ok: false, error: 'Unsupported extras action.' });
  } catch (err) {
    const code = err?.status || 500;
    return res.status(code).json({ ok: false, error: code === 401 ? err.message : 'Extras server error.' });
  }
};
