const { getAdmin, verifyFirebaseBearer } = require('../lib/firebaseAdmin');

const EXPO_PUSH_URL = 'https://exp.host/--/api/v2/push/send';
const REPORT_REASONS = new Set([
  'spam', 'harassment', 'impersonation', 'scam', 'hate', 'ip_concern', 'dangerous', 'other',
]);

function requireAdminClaim(decoded) {
  if (decoded?.admin !== true) {
    const err = new Error('Forbidden: Admin custom claim (admin: true) required.');
    err.status = 403;
    throw err;
  }
}

async function notifyModerationPush(adminDb, FieldValue, targetUid, type, title, message, refId = '') {
  try {
    await adminDb.collection('notifications').add({
      toUid: targetUid, fromUid: targetUid, fromUsername: 'flevora', type, postId: refId,
      message, read: false, createdAt: FieldValue.serverTimestamp(),
    });
    const devSnap = await adminDb.collection('users').doc(targetUid).collection('devices').where('enabled', '==', true).get();
    const tokens = devSnap.docs.map((d) => d.data()?.token).filter((t) => typeof t === 'string' && t.startsWith('ExponentPushToken['));
    if (!tokens.length) return;
    await fetch(EXPO_PUSH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(tokens.map((to) => ({
        to, sound: 'default', title, body: message, channelId: 'default', data: { type, route: '/settings' },
      }))),
    }).catch(() => {});
  } catch {}
}

async function writeAdminLog(adminDb, FieldValue, adminUid, action, targetType, targetId, reason, extra = {}) {
  await adminDb.collection('admin_logs').add({
    adminUid, action, targetType, targetId, reason: String(reason || '').slice(0, 400),
    ...extra, createdAtMs: Date.now(), createdAt: FieldValue.serverTimestamp(),
  });
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'GET' && req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  let decoded;
  try {
    decoded = await verifyFirebaseBearer(req);
  } catch (err) {
    return res.status(err.status || 401).json({ error: err.message });
  }

  const uid = decoded.uid;
  const { adminDb, FieldValue } = getAdmin();

  if (req.method === 'GET') {
    const view = String(req.query?.view || 'accountStatus').trim();
    try {
      if (view === 'accountStatus') {
        const [uSnap, modSnap, appSnap] = await Promise.all([
          adminDb.collection('users').doc(uid).get(),
          adminDb.collection('moderation_actions').where('targetUid', '==', uid).orderBy('createdAtMs', 'desc').limit(25).get(),
          adminDb.collection('appeals').where('uid', '==', uid).orderBy('createdAtMs', 'desc').limit(25).get(),
        ]);
        const ud = uSnap.exists ? uSnap.data() : {};
        return res.status(200).json({
          ok: true,
          account: { status: ud.status || 'active', isVerified: Boolean(ud.isVerified || ud.verified), suspensionReason: ud.suspensionReason || '' },
          actions: modSnap.docs.map((d) => ({ id: d.id, ...d.data() })),
          appeals: appSnap.docs.map((d) => ({ id: d.id, ...d.data() })),
        });
      }

      if (view === 'myReports') {
        const rSnap = await adminDb.collection('reports').where('reporterUid', '==', uid).orderBy('createdAtMs', 'desc').limit(30).get();
        const reports = rSnap.docs.map((d) => {
          const r = d.data();
          return { id: d.id, targetType: r.targetType || r.type || 'content', reason: r.reason || 'other', status: r.status || 'pending', publicResolution: r.publicResolution || '', createdAtMs: r.createdAtMs || 0 };
        });
        return res.status(200).json({ ok: true, reports });
      }

      if (view === 'myExtrasReports') {
        const [vSnap, cSnap, pSnap] = await Promise.all([
          adminDb.collection('verification_requests').where('uid', '==', uid).limit(10).get(),
          adminDb.collection('copyright_reports').where('reporterUid', '==', uid).limit(20).get(),
          adminDb.collection('reports').where('reporterUid', '==', uid).limit(25).get(),
        ]);
        return res.status(200).json({
          ok: true,
          verifications: vSnap.docs.map((d) => ({ id: d.id, ...d.data() })),
          copyrights: cSnap.docs.map((d) => ({ id: d.id, ...d.data() })),
          problems: pSnap.docs.map((d) => ({ id: d.id, ...d.data() })).filter((r) => r.type === 'problem' || r.targetType === 'problem'),
        });
      }

      if (view === 'adminDashboard') {
        requireAdminClaim(decoded);
        const [repSnap, appSnap, logSnap, verSnap, copySnap] = await Promise.all([
          adminDb.collection('reports').limit(60).get(),
          adminDb.collection('appeals').limit(60).get(),
          adminDb.collection('admin_logs').orderBy('createdAtMs', 'desc').limit(40).get(),
          adminDb.collection('verification_requests').limit(40).get(),
          adminDb.collection('copyright_reports').limit(40).get(),
        ]);
        const reports = repSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
        const appeals = appSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
        const logs = logSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
        const verificationRequests = verSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
        const copyrightReports = copySnap.docs.map((d) => ({ id: d.id, ...d.data() }));
        return res.status(200).json({
          ok: true,
          summary: {
            totalReports: reports.length,
            pendingReports: reports.filter((r) => !r.status || r.status === 'pending').length,
            underReviewReports: reports.filter((r) => r.status === 'under_review').length,
            openAppeals: appeals.filter((a) => !a.status || ['pending', 'submitted', 'under_review', 'more_info_requested'].includes(a.status)).length,
          },
          reports, appeals, logs, verificationRequests, copyrightReports,
        });
      }

      return res.status(400).json({ error: 'Invalid view.' });
    } catch (err) {
      return res.status(err.status || 500).json({ error: err.message || 'Moderation fetch error.' });
    }
  }
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
  const action = String(body.action || '').trim();

  try {
    if (action === 'submitReport') {
      const targetType = String(body.targetType || '').trim();
      const targetId = String(body.targetId || '').trim();
      const reason = String(body.reason || 'other').trim();
      const description = String(body.description || '').trim().slice(0, 500);
      if (!['post', 'reel', 'comment', 'story', 'user', 'product'].includes(targetType) || !targetId) {
        return res.status(400).json({ error: 'Valid targetType and targetId are required.' });
      }
      if (!REPORT_REASONS.has(reason)) return res.status(400).json({ error: 'Invalid report reason.' });
      const dup = await adminDb.collection('reports').where('reporterUid', '==', uid).where('targetId', '==', targetId).where('status', 'in', ['pending', 'under_review']).limit(1).get();
      if (!dup.empty) return res.status(200).json({ ok: true, reportId: dup.docs[0].id, deduplicated: true });
      const ref = await adminDb.collection('reports').add({
        reporterUid: uid, reportedBy: uid, targetType, type: targetType, targetId,
        targetOwnerUid: String(body.targetOwnerUid || ''), reason, description,
        status: 'pending', createdAtMs: Date.now(), createdAt: FieldValue.serverTimestamp(),
      });
      return res.status(201).json({ ok: true, reportId: ref.id });
    }

    if (action === 'requestVerification') {
      const fullName = String(body.fullName || '').trim().slice(0, 80);
      const category = String(body.category || 'Creator').trim().slice(0, 40);
      const knownAs = String(body.knownAs || '').trim().slice(0, 80);
      const evidenceUrl = String(body.evidenceUrl || '').trim().slice(0, 240);
      if (!fullName || !knownAs) return res.status(400).json({ error: 'Full name and known-as name required.' });
      const dup = await adminDb.collection('verification_requests').where('uid', '==', uid).where('status', '==', 'pending').limit(1).get();
      if (!dup.empty) return res.status(409).json({ error: 'A verification request is already pending.' });
      const ref = await adminDb.collection('verification_requests').add({
        uid, fullName, category, knownAs, evidenceUrl, status: 'pending',
        createdAtMs: Date.now(), createdAt: FieldValue.serverTimestamp(),
      });
      return res.status(201).json({ ok: true, requestId: ref.id });
    }

    if (action === 'submitCopyright') {
      const targetType = String(body.targetType || 'post').trim();
      const targetId = String(body.targetId || '').trim().slice(0, 80);
      const claimantName = String(body.claimantName || '').trim().slice(0, 80);
      const originalWorkUrl = String(body.originalWorkUrl || '').trim().slice(0, 240);
      const description = String(body.description || '').trim().slice(0, 500);
      if (!targetId || !claimantName || body.declarationAccepted !== true) {
        return res.status(400).json({ error: 'Content reference, claimant name, and legal declaration are required.' });
      }
      const ref = await adminDb.collection('copyright_reports').add({
        reporterUid: uid, targetType, targetId, claimantName, claimantEmail: decoded.email || '',
        originalWorkUrl, description, status: 'pending',
        createdAtMs: Date.now(), createdAt: FieldValue.serverTimestamp(),
      });
      return res.status(201).json({ ok: true, reportId: ref.id });
    }

    if (action === 'submitAppeal') {
      const moderationActionId = String(body.moderationActionId || '').trim();
      const explanation = String(body.explanation || '').trim().slice(0, 800);
      if (!explanation) return res.status(400).json({ error: 'Appeal explanation is required.' });
      const dup = await adminDb.collection('appeals').where('uid', '==', uid).where('moderationActionId', '==', moderationActionId).where('status', 'in', ['submitted', 'under_review', 'more_info_requested', 'pending']).limit(1).get();
      if (!dup.empty) return res.status(409).json({ error: 'An active appeal already exists for this item.' });
      const ref = await adminDb.collection('appeals').add({
        uid, email: decoded.email || '', moderationActionId, message: explanation, reason: explanation,
        status: 'submitted', createdAtMs: Date.now(), createdAt: FieldValue.serverTimestamp(),
      });
      return res.status(201).json({ ok: true, appealId: ref.id, status: 'submitted' });
    }

    if (action === 'respondAppealInfo') {
      const appealId = String(body.appealId || '').trim();
      const replyText = String(body.replyText || '').trim().slice(0, 800);
      if (!appealId || !replyText) return res.status(400).json({ error: 'appealId and replyText required.' });
      const ref = adminDb.collection('appeals').doc(appealId);
      const snap = await ref.get();
      if (!snap.exists || snap.data().uid !== uid) return res.status(404).json({ error: 'Appeal not found.' });
      if (snap.data().status !== 'more_info_requested') return res.status(409).json({ error: 'No additional info requested.' });
      await ref.update({ additionalInfo: replyText, status: 'under_review', updatedAtMs: Date.now() });
      return res.status(200).json({ ok: true, status: 'under_review' });
    }

    requireAdminClaim(decoded);
    const reason = String(body.reason || 'Policy enforcement').trim().slice(0, 400);
    const now = Date.now();

    if (action === 'updateReportStatus') {
      const { reportId, status } = body;
      if (!reportId || !['under_review', 'action_taken', 'dismissed', 'escalated', 'resolved'].includes(status)) {
        return res.status(400).json({ error: 'Invalid reportId or status.' });
      }
      await adminDb.collection('reports').doc(String(reportId)).update({ status, publicResolution: reason, reviewedBy: uid, updatedAtMs: now });
      await writeAdminLog(adminDb, FieldValue, uid, `report_${status}`, 'report', reportId, reason);
      return res.status(200).json({ ok: true });
    }

    if (action === 'reviewVerification') {
      const { requestId, decision } = body;
      if (!requestId || !['approved', 'rejected'].includes(decision)) return res.status(400).json({ error: 'Invalid requestId or decision.' });
      const vRef = adminDb.collection('verification_requests').doc(String(requestId));
      const vSnap = await vRef.get();
      if (!vSnap.exists) return res.status(404).json({ error: 'Request not found.' });
      const vd = vSnap.data();
      await vRef.update({ status: decision, reviewedBy: uid, reviewedAtMs: now, reason });
      if (vd.uid) {
        const isV = decision === 'approved';
        await adminDb.collection('users').doc(vd.uid).update({ isVerified: isV, verified: isV });
        await notifyModerationPush(adminDb, FieldValue, vd.uid, 'verification_updated', 'Verification Update', isV ? 'Your Verified Badge is approved!' : `Verification rejected: ${reason}`);
      }
      await writeAdminLog(adminDb, FieldValue, uid, `verification_${decision}`, 'verification', requestId, reason);
      return res.status(200).json({ ok: true });
    }

    if (action === 'reviewCopyright') {
      const { reportId, status } = body;
      if (!reportId || !['under_review', 'action_taken', 'dismissed'].includes(status)) return res.status(400).json({ error: 'Invalid copyright review.' });
      await adminDb.collection('copyright_reports').doc(String(reportId)).update({ status, reviewedBy: uid, updatedAtMs: now, resolution: reason });
      await writeAdminLog(adminDb, FieldValue, uid, `copyright_${status}`, 'copyright', reportId, reason);
      return res.status(200).json({ ok: true });
    }

    if (action === 'removeContent' || action === 'restoreContent') {
      const { targetType, targetId, postId } = body;
      const isRemove = action === 'removeContent';
      let targetOwnerUid = String(body.targetOwnerUid || '');
      if (targetType === 'post' || targetType === 'reel') {
        const ref = adminDb.collection('posts').doc(String(targetId));
        const s = await ref.get();
        if (s.exists) {
          targetOwnerUid = s.data().uid || targetOwnerUid;
          await ref.update({ isDeleted: isRemove, status: isRemove ? 'removed_by_moderation' : 'published', moderationReason: isRemove ? reason : '', updatedAt: FieldValue.serverTimestamp() });
        }
      } else if (targetType === 'comment' && postId) {
        const ref = adminDb.collection('posts').doc(String(postId)).collection('comments').doc(String(targetId));
        const s = await ref.get();
        if (s.exists) {
          targetOwnerUid = s.data().uid || targetOwnerUid;
          await ref.update({ isHidden: isRemove, hidden: isRemove, hiddenBy: isRemove ? 'admin' : '' });
        }
      } else if (targetType === 'story') {
        const ref = adminDb.collection('stories').doc(String(targetId));
        if (isRemove) await ref.delete();
      }
      if (targetOwnerUid) {
        await adminDb.collection('moderation_actions').add({
          targetUid: targetOwnerUid, targetType, targetId: String(targetId), action: isRemove ? 'removed' : 'restored',
          reason, appealEligible: isRemove, status: isRemove ? 'active' : 'restored', createdAtMs: now, createdAt: FieldValue.serverTimestamp(),
        });
        await notifyModerationPush(adminDb, FieldValue, targetOwnerUid, isRemove ? 'content_removed' : 'content_restored', isRemove ? 'Content Removed' : 'Content Restored', isRemove ? `Your ${targetType} was removed: ${reason}` : `Your ${targetType} has been restored.`);
      }
      await writeAdminLog(adminDb, FieldValue, uid, action, targetType, targetId, reason);
      return res.status(200).json({ ok: true });
    }

    if (['suspendAccount', 'unsuspendAccount', 'banAccount', 'grantVerified', 'removeVerified'].includes(action)) {
      const targetUid = String(body.targetUid || '').trim();
      if (!targetUid) return res.status(400).json({ error: 'targetUid required.' });
      const uRef = adminDb.collection('users').doc(targetUid);
      if (action === 'suspendAccount' || action === 'banAccount') {
        const st = action === 'banAccount' ? 'banned' : 'suspended';
        await uRef.update({ status: st, suspensionReason: reason, isOnline: false });
        await adminDb.collection('moderation_actions').add({
          targetUid, targetType: 'account', targetId: targetUid, action: st, reason,
          appealEligible: true, status: 'active', createdAtMs: now, createdAt: FieldValue.serverTimestamp(),
        });
        await notifyModerationPush(adminDb, FieldValue, targetUid, `account_${st}`, `Account ${st}`, `Your account is ${st}: ${reason}`);
      } else if (action === 'unsuspendAccount') {
        await uRef.update({ status: 'active', suspensionReason: '' });
        await notifyModerationPush(adminDb, FieldValue, targetUid, 'account_restored', 'Account Restored', 'Your account suspension has been lifted.');
      } else if (action === 'grantVerified' || action === 'removeVerified') {
        const v = action === 'grantVerified';
        await uRef.update({ isVerified: v, verified: v });
        await notifyModerationPush(adminDb, FieldValue, targetUid, 'verification_updated', 'Verification Updated', v ? 'Verified badge granted!' : 'Verified badge removed.');
      }
      await writeAdminLog(adminDb, FieldValue, uid, action, 'user', targetUid, reason);
      return res.status(200).json({ ok: true });
    }

    if (action === 'reviewAppeal') {
      const { appealId, decision } = body;
      if (!appealId || !['approved', 'rejected', 'more_info_requested', 'under_review', 'closed'].includes(decision)) {
        return res.status(400).json({ error: 'Invalid appealId or decision.' });
      }
      const aRef = adminDb.collection('appeals').doc(String(appealId));
      const aSnap = await aRef.get();
      if (!aSnap.exists) return res.status(404).json({ error: 'Appeal not found.' });
      const ad = aSnap.data();
      await aRef.update({ status: decision, decisionReason: reason, reviewedBy: uid, reviewedAtMs: now });
      if (decision === 'approved' && ad.uid) {
        await adminDb.collection('users').doc(ad.uid).update({ status: 'active', suspensionReason: '' }).catch(() => {});
        if (ad.moderationActionId) {
          const mSnap = await adminDb.collection('moderation_actions').doc(ad.moderationActionId).get();
          if (mSnap.exists && (mSnap.data().targetType === 'post' || mSnap.data().targetType === 'reel')) {
            await adminDb.collection('posts').doc(mSnap.data().targetId).update({ isDeleted: false, status: 'published' }).catch(() => {});
            await mSnap.ref.update({ status: 'restored' }).catch(() => {});
          }
        }
      }
      if (ad.uid) await notifyModerationPush(adminDb, FieldValue, ad.uid, 'appeal_updated', 'Appeal Update', `Your appeal status is now: ${decision}. ${reason}`);
      await writeAdminLog(adminDb, FieldValue, uid, `appeal_${decision}`, 'appeal', appealId, reason);
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: 'Unsupported action.' });
  } catch (err) {
    return res.status(err.status || 500).json({ error: err.message || 'Moderation action failed.' });
  }
};
        
