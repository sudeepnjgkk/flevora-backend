const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const rateBuckets = new Map();

function checkRateLimit(uid, maxReq = 45, windowMs = 60000) {
  const now = Date.now();
  const entry = rateBuckets.get(uid) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count += 1;
  rateBuckets.set(uid, entry);
  if (rateBuckets.size > 500) {
    for (const [k, v] of rateBuckets.entries()) {
      if (now > v.resetAt) rateBuckets.delete(k);
    }
  }
  return entry.count <= maxReq;
}

function cleanStr(val, max = 64) {
  return String(val || '').replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, max);
}

function normTag(raw) {
  const clean = cleanStr(raw, 40).toLowerCase().replace(/^#+/, '').replace(/[^a-z0-9_\u0900-\u097f]/g, '');
  return clean ? `#${clean}` : '';
}

function toMs(ts) {
  if (!ts) return 0;
  if (typeof ts === 'number') return ts;
  if (typeof ts.toMillis === 'function') return ts.toMillis();
  if (typeof ts._seconds === 'number') return ts._seconds * 1000;
  const parsed = Date.parse(String(ts));
  return Number.isNaN(parsed) ? 0 : parsed;
}

function sanitizeUser(u) {
  if (!u) return null;
  const followers = Array.isArray(u.followers) ? u.followers : [];
  const following = Array.isArray(u.following) ? u.following : [];
  return {
    id: u.id,
    uid: u.uid || u.id,
    username: u.username || '',
    fullName: u.fullName || '',
    avatarUrl: u.avatarUrl || u.profilePic || '',
    profilePic: u.profilePic || u.avatarUrl || '',
    bio: u.bio || '',
    category: u.category || '',
    isVerified: Boolean(u.isVerified),
    isPrivate: Boolean(u.isPrivate),
    followersCount: typeof u.followersCount === 'number' ? u.followersCount : followers.length,
    followingCount: typeof u.followingCount === 'number' ? u.followingCount : following.length,
  };
}

function isBlockedOrRestricted(me, other, myUid) {
  if (!myUid || !other?.id) return false;
  const myBlocks = Array.isArray(me?.blockedUsers) ? me.blockedUsers : [];
  const theirBlocks = Array.isArray(other?.blockedUsers) ? other.blockedUsers : [];
  const myRestricts = Array.isArray(me?.restrictedUsers) ? me.restrictedUsers : [];
  const theirRestricts = Array.isArray(other?.restrictedUsers) ? other.restrictedUsers : [];
  return (
    myBlocks.includes(other.id) ||
    theirBlocks.includes(myUid) ||
    myRestricts.includes(other.id) ||
    theirRestricts.includes(myUid)
  );
}

function canViewAccountServer(user, me, myUid) {
  if (!user) return false;
  const bad = ['suspended', 'deactivated', 'deleted', 'banned'];
  if (bad.includes(user.status)) return false;
  return !isBlockedOrRestricted(me, user, myUid);
}

function canViewPostServer(post, author, me, myUid) {
  if (!post) return false;
  if (post.isDeleted || post.isHidden || ['deleted', 'hidden', 'removed'].includes(post.status)) return false;
  if (post.moderationStatus === 'removed') return false;
  if (Array.isArray(me?.hiddenPosts) && me.hiddenPosts.includes(post.id)) return false;
  if (author && !canViewAccountServer(author, me, myUid)) return false;
  if (!author && isBlockedOrRestricted(me, { id: post.uid }, myUid)) return false;

  const isPrivate = Boolean(author?.isPrivate || post.isPrivate);
  if (!isPrivate) return true;
  if (post.uid === myUid) return true;
  const iFollow = Array.isArray(me?.following) && me.following.includes(post.uid);
  const inFollowers = Array.isArray(author?.followers) && author.followers.includes(myUid);
  return iFollow || inFollowers;
}

async function batchLoadAuthors(adminDb, uids) {
  const unique = [...new Set(uids.filter(Boolean))];
  const map = {};
  for (let i = 0; i < unique.length; i += 30) {
    const refs = unique.slice(i, i + 30).map((id) => adminDb.collection('users').doc(id));
    if (refs.length === 0) continue;
    const snaps = await adminDb.getAll(...refs);
    snaps.forEach((s) => {
      if (s.exists) map[s.id] = { id: s.id, ...s.data() };
    });
  }
  return map;
}

function scoreTrend(post, nowMs) {
  const likes = Array.isArray(post.likes) ? post.likes.length : (Number(post.likesCount) || 0);
  const comments = Number(post.commentsCount) || 0;
  const shares = Number(post.sharesCount) || 0;
  const views = Math.min(5000, Number(post.views) || 0);
  const engagement = likes * 1.5 + comments * 2.5 + shares * 3 + views * 0.05;
  const createdMs = toMs(post.createdAt) || Number(post.createdAtMs) || nowMs;
  const ageHours = Math.max(1, (nowMs - createdMs) / 3600000);
  return (engagement + 1) / Math.pow(ageHours + 2, 1.35);
}

function scoreForYou(post, me, nowMs) {
  let score = scoreTrend(post, nowMs) * 10;
  const myTags = new Set([
    ...(Array.isArray(me?.interests) ? me.interests : []),
    ...(Array.isArray(me?.likedTags) ? me.likedTags : []),
  ].map((t) => normTag(t)).filter(Boolean));
  const postTags = Array.isArray(post.hashtags) ? post.hashtags.map((t) => normTag(t)) : [];
  postTags.forEach((t) => { if (myTags.has(t)) score += 18; });
  const following = Array.isArray(me?.following) ? me.following : [];
  if (!following.includes(post.uid)) score += 6;
  return score;
}

function scoreSearchPost(post, qLower) {
  const cap = String(post.caption || '').toLowerCase();
  const uname = String(post.username || '').toLowerCase();
  const tags = Array.isArray(post.hashtags) ? post.hashtags.map((t) => String(t).toLowerCase()) : [];
  const loc = String(post.location || '').toLowerCase();
  const cleanQ = qLower.replace(/^[@#]/, '');
  let score = 0;
  if (uname === cleanQ) score += 100;
  else if (uname.includes(cleanQ)) score += 40;
  if (tags.includes(`#${cleanQ}`)) score += 80;
  else if (tags.some((t) => t.includes(cleanQ))) score += 35;
  if (cap.includes(qLower)) score += 30;
  if (loc && loc.includes(cleanQ)) score += 25;
  if (score === 0) return 0;
  const likes = Array.isArray(post.likes) ? post.likes.length : 0;
  const views = Number(post.views) || 0;
  const comments = Number(post.commentsCount) || 0;
  return score + Math.min(20, likes + comments + Math.floor(views / 10));
}
async function loadAuthorizedPosts(adminDb, me, uid, { reelsOnly = false, tag = '', maxFetch = 72 } = {}) {
  let qRef = adminDb.collection('posts');
  if (reelsOnly) qRef = qRef.where('mediaType', '==', 'video');
  if (tag) qRef = qRef.where('hashtags', 'array-contains', tag);
  const snap = await qRef.orderBy('createdAt', 'desc').limit(maxFetch).get();
  const raw = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
  const authors = await batchLoadAuthors(adminDb, raw.map((p) => p.uid));
  const safe = [];
  for (const p of raw) {
    const author = authors[p.uid] || null;
    if (!canViewPostServer(p, author, me, uid)) continue;
    safe.push({ ...p, author: sanitizeUser(author) });
  }
  return safe;
}

function extractTagsFromPosts(posts, filterQ = '') {
  const counts = {};
  posts.forEach((p) => {
    (Array.isArray(p.hashtags) ? p.hashtags : []).forEach((t) => {
      const nt = normTag(t);
      if (nt) counts[nt] = (counts[nt] || 0) + 1;
    });
  });
  const q = filterQ.replace(/^#/, '').toLowerCase();
  return Object.entries(counts)
    .filter(([t]) => !q || t.includes(q))
    .map(([tag, count]) => ({ tag, count }))
    .sort((a, b) => b.count - a.count);
}

async function handleFeed(adminDb, me, uid, params) {
  const tab = cleanStr(params.tab || 'for_you', 24);
  const category = normTag(params.category || '');
  const limitNum = Math.min(24, Math.max(6, Number(params.limit) || 18));
  const offset = Math.max(0, Number(params.cursor) || 0);
  const nowMs = Date.now();

  let posts = await loadAuthorizedPosts(adminDb, me, uid, {
    reelsOnly: tab === 'reels',
    tag: tab === 'category' ? category : '',
    maxFetch: 72,
  });

  if (tab === 'trending') {
    posts.sort((a, b) => scoreTrend(b, nowMs) - scoreTrend(a, nowMs));
  } else if (tab === 'for_you') {
    posts.sort((a, b) => scoreForYou(b, me, nowMs) - scoreForYou(a, me, nowMs));
    const perAuthor = {};
    posts = posts.filter((p) => {
      perAuthor[p.uid] = (perAuthor[p.uid] || 0) + 1;
      return perAuthor[p.uid] <= 2;
    });
  }

  const page = posts.slice(offset, offset + limitNum);
  const nextCursor = offset + page.length < posts.length ? String(offset + page.length) : null;
  return {
    ok: true,
    items: page,
    nextCursor,
    hasMore: Boolean(nextCursor),
    trendingTags: extractTagsFromPosts(posts).slice(0, 12),
  };
}

async function handleSearch(adminDb, me, uid, params) {
  const qRaw = cleanStr(params.q || '', 64);
  const qLower = qRaw.toLowerCase();
  const cleanQ = qLower.replace(/^[@#]/, '');
  const limitNum = Math.min(24, Math.max(6, Number(params.limit) || 18));

  const posts = await loadAuthorizedPosts(adminDb, me, uid, { maxFetch: 60 });
  const trendingTags = extractTagsFromPosts(posts).slice(0, 12);

  if (!cleanQ) {
    return {
      ok: true,
      accounts: [],
      posts: [],
      reels: [],
      hashtags: trendingTags,
      places: [],
      suggestedSearches: trendingTags.slice(0, 8).map((t) => t.tag),
    };
  }

  const prefixSnap = await adminDb
    .collection('users')
    .where('username', '>=', cleanQ)
    .where('username', '<=', cleanQ + '\uf8ff')
    .limit(limitNum)
    .get();
  const byId = {};
  prefixSnap.docs.forEach((d) => { byId[d.id] = { id: d.id, ...d.data() }; });

  const sampleSnap = await adminDb.collection('users').limit(40).get();
  sampleSnap.docs.forEach((d) => {
    if (byId[d.id]) return;
    const data = d.data();
    const u = String(data.username || '').toLowerCase();
    const f = String(data.fullName || '').toLowerCase();
    if (u.includes(cleanQ) || f.includes(cleanQ)) byId[d.id] = { id: d.id, ...data };
  });

  const accounts = Object.values(byId)
    .filter((u) => canViewAccountServer(u, me, uid))
    .sort((a, b) => {
      const au = String(a.username || '').toLowerCase();
      const bu = String(b.username || '').toLowerCase();
      const aScore = au === cleanQ ? 2 : au.startsWith(cleanQ) ? 1 : 0;
      const bScore = bu === cleanQ ? 2 : bu.startsWith(cleanQ) ? 1 : 0;
      return bScore - aScore;
    })
    .slice(0, limitNum)
    .map(sanitizeUser);

  const matchedPosts = posts
    .map((p) => ({ post: p, s: scoreSearchPost(p, qLower) }))
    .filter((x) => x.s > 0)
    .sort((a, b) => b.s - a.s)
    .map((x) => x.post);

  const placeMap = {};
  posts.forEach((p) => {
    const rawLoc = cleanStr(p.location, 80);
    if (!rawLoc || !rawLoc.toLowerCase().includes(cleanQ)) return;
    const key = rawLoc.toLowerCase();
    if (!placeMap[key]) placeMap[key] = { place: rawLoc, count: 0 };
    placeMap[key].count += 1;
  });

  return {
    ok: true,
    accounts,
    posts: matchedPosts.slice(0, limitNum),
    reels: matchedPosts.filter((p) => p.mediaType === 'video').slice(0, limitNum),
    hashtags: extractTagsFromPosts(posts, cleanQ).slice(0, 20),
    places: Object.values(placeMap).sort((a, b) => b.count - a.count).slice(0, 20),
    suggestedSearches: trendingTags.slice(0, 6).map((t) => t.tag),
  };
}

async function handleHashtags(adminDb, me, uid, params) {
  const tag = normTag(params.tag || '');
  if (!tag) return { ok: true, tag: '', count: 0, items: [], relatedTags: [], hasMore: false };
  const sort = params.sort === 'recent' ? 'recent' : 'popular';
  const limitNum = Math.min(24, Math.max(6, Number(params.limit) || 18));
  const nowMs = Date.now();
  const items = await loadAuthorizedPosts(adminDb, me, uid, { tag, maxFetch: 60 });
  if (sort === 'popular') items.sort((a, b) => scoreTrend(b, nowMs) - scoreTrend(a, nowMs));
  const relatedTags = extractTagsFromPosts(items).filter((t) => t.tag !== tag).slice(0, 8);
  return { ok: true, tag, count: items.length, items: items.slice(0, limitNum), relatedTags, hasMore: items.length > limitNum };
}

async function handleCreators(adminDb, me, uid, params) {
  const limitNum = Math.min(20, Math.max(5, Number(params.limit) || 12));
  const dismissSnap = await adminDb.collection('users').doc(uid).collection('search_history').doc('dismissed').get();
  const dismissed = new Set(Array.isArray(dismissSnap.data()?.uids) ? dismissSnap.data().uids : []);
  const following = Array.isArray(me?.following) ? me.following : [];
  const snap = await adminDb.collection('users').limit(50).get();

  const creators = snap.docs
    .map((d) => ({ id: d.id, ...d.data() }))
    .filter((u) => u.id !== uid && !following.includes(u.id) && !dismissed.has(u.id) && canViewAccountServer(u, me, uid))
    .map((u) => {
      const followers = Array.isArray(u.followers) ? u.followers : [];
      const mutuals = followers.filter((fid) => following.includes(fid)).length;
      return { ...sanitizeUser(u), mutualCount: mutuals };
    })
    .sort((a, b) => (b.mutualCount * 5 + b.followersCount) - (a.mutualCount * 5 + a.followersCount))
    .slice(0, limitNum);

  return { ok: true, creators };
}

async function handleHistory(adminDb, FieldValue, uid, method, body) {
  const ref = adminDb.collection('users').doc(uid).collection('search_history').doc('recent');
  if (method === 'GET') {
    const snap = await ref.get();
    return { ok: true, items: Array.isArray(snap.data()?.items) ? snap.data().items : [] };
  }
  const op = cleanStr(body.op || '', 24);
  if (op === 'dismiss_creator') {
    const targetUid = cleanStr(body.targetUid || '', 64);
    if (!targetUid) return { ok: false, status: 400, error: 'targetUid required' };
    await adminDb.collection('users').doc(uid).collection('search_history').doc('dismissed').set(
      { uids: FieldValue.arrayUnion(targetUid), updatedAtMs: Date.now() },
      { merge: true }
    );
    return { ok: true };
  }
  const snap = await ref.get();
  const cur = Array.isArray(snap.data()?.items) ? snap.data().items : [];
  let next = cur;
  if (op === 'add') {
    const term = cleanStr(body.term || '', 64);
    if (term) next = [term, ...cur.filter((x) => x.toLowerCase() !== term.toLowerCase())].slice(0, 15);
  } else if (op === 'remove') {
    const term = cleanStr(body.term || '', 64);
    next = cur.filter((x) => x !== term);
  } else if (op === 'clear') {
    next = [];
  }
  await ref.set({ items: next, updatedAtMs: Date.now() }, { merge: true });
  return { ok: true, items: next };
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
    const isWrite = req.method === 'POST' && (req.body?.action === 'history' || req.query?.action === 'history');
    if (!checkRateLimit(uid, isWrite ? 15 : 45)) {
      res.setHeader('Retry-After', '60');
      return res.status(429).json({ ok: false, error: 'Too many requests. Please slow down.' });
    }

    const body = req.method === 'POST' ? (typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {})) : {};
    const params = { ...(req.query || {}), ...body };
    const action = cleanStr(params.action || 'feed', 24);

    const { adminDb, FieldValue } = getAdmin();
    const meSnap = await adminDb.collection('users').doc(uid).get();
    const me = meSnap.exists ? { id: meSnap.id, ...meSnap.data() } : { id: uid };

    if (action === 'feed') return res.status(200).json(await handleFeed(adminDb, me, uid, params));
    if (action === 'search') return res.status(200).json(await handleSearch(adminDb, me, uid, params));
    if (action === 'hashtags') return res.status(200).json(await handleHashtags(adminDb, me, uid, params));
    if (action === 'creators') return res.status(200).json(await handleCreators(adminDb, me, uid, params));
    if (action === 'history') {
      const out = await handleHistory(adminDb, FieldValue, uid, req.method, params);
      return res.status(out.status || 200).json(out);
    }
    return res.status(400).json({ ok: false, error: 'Unsupported explore action.' });
  } catch (err) {
    const code = err?.status || 500;
    return res.status(code).json({ ok: false, error: code === 401 ? err.message : 'Explore server error.' });
  }
};
  
