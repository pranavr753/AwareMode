import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signInWithRedirect,
  getRedirectResult,
  signOut as fbSignOut,
  onAuthStateChanged,
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-auth.js';
import {
  initializeFirestore,
  persistentLocalCache,
  persistentMultipleTabManager,
  doc,
  getDoc,
  setDoc,
  onSnapshot,
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-firestore.js';

const firebaseConfig = {
  apiKey: 'AIzaSyBekwIgQIvEbJ8uX72olp6hnvmz6XdlFpE',
  authDomain: 'aware-mode.firebaseapp.com',
  projectId: 'aware-mode',
  storageBucket: 'aware-mode.firebasestorage.app',
  messagingSenderId: '1033237232031',
  appId: '1:1033237232031:web:d8d49cdb8304d5950c65aa',
  measurementId: 'G-T35S55DY1G',
};

const CLIENT_ID = Math.random().toString(36).slice(2, 10);
const PRE_SYNC_KEY = 'attackmode.preSync.v1';

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
let db;
try {
  db = initializeFirestore(app, {
    localCache: persistentLocalCache({ tabManager: persistentMultipleTabManager() }),
  });
} catch (e) {
  db = initializeFirestore(app, {});
}

const provider = new GoogleAuthProvider();
provider.setCustomParameters({ prompt: 'select_account' });

let currentUser = null;
let unsubSnap = null;
let pushTimer = null;
let pushing = false;
let needsFollowUpPush = false;
let lastPushedTs = 0;

const status = {
  ready: true,
  state: 'signed_out', // signed_out | syncing | synced | offline | error
  user: null,
  lastSyncedAt: null,
  error: '',
};

const hooks = () => window.AW_SYNC_HOOKS || null;

function emitStatus(patch = {}) {
  Object.assign(status, patch);
  if (!navigator.onLine && status.user) status.state = 'offline';
  hooks()?.onSyncStatus?.({ ...status });
}

function stateDocRef(uid) {
  return doc(db, 'users', uid, 'awareMode', 'state');
}

function parseRemote(docData) {
  if (!docData || typeof docData.payload !== 'string') return null;
  try {
    const parsed = JSON.parse(docData.payload);
    if (!parsed || typeof parsed !== 'object') return null;
    return { state: parsed, updatedAt: Number(docData.updatedAt || parsed._ts || 0), updatedBy: docData.updatedBy || '' };
  } catch (e) {
    console.warn('Invalid remote payload', e);
    return null;
  }
}

async function pushNow() {
  if (!currentUser || !hooks()) return;
  if (pushing) {
    needsFollowUpPush = true;
    return;
  }
  const { state, ts } = hooks().getState();
  const effectiveTs = ts || Date.now();
  if (!navigator.onLine) {
    emitStatus({ state: 'offline' });
    return;
  }
  pushing = true;
  emitStatus({ state: 'syncing', error: '' });
  try {
    const ref = stateDocRef(currentUser.uid);
    await setDoc(ref, {
      payload: JSON.stringify(state),
      updatedAt: effectiveTs,
      updatedBy: CLIENT_ID,
    });
    lastPushedTs = effectiveTs;
    emitStatus({ state: 'synced', lastSyncedAt: Date.now(), error: '' });
  } catch (e) {
    console.warn('Cloud push failed', e);
    emitStatus({ state: navigator.onLine ? 'error' : 'offline', error: e.message || 'Sync failed' });
  } finally {
    pushing = false;
    if (needsFollowUpPush) {
      needsFollowUpPush = false;
      pushNow();
    }
  }
}

function schedulePush() {
  if (!currentUser) return;
  clearTimeout(pushTimer);
  emitStatus({ state: navigator.onLine ? 'syncing' : 'offline' });
  pushTimer = setTimeout(() => {
    pushTimer = null;
    pushNow();
  }, 600);
}

function applyRemoteSnapshot(remote, localTs) {
  const h = hooks();
  if (!h || !remote) return false;
  try {
    const cur = h.getState().state;
    if (h.hasUserData(cur)) {
      localStorage.setItem(PRE_SYNC_KEY, JSON.stringify(cur));
    }
  } catch (_) {}
  h.applyRemote(remote.state, remote.updatedAt);
  lastPushedTs = remote.updatedAt;
  emitStatus({ state: 'synced', lastSyncedAt: Date.now(), error: '' });
  return true;
}

async function reconcile() {
  if (!currentUser || !hooks()) return;
  emitStatus({ state: navigator.onLine ? 'syncing' : 'offline', error: '' });
  try {
    const ref = stateDocRef(currentUser.uid);
    const snap = await getDoc(ref);
    const { state: localState, ts: localTs } = hooks().getState();
    const localHasData = hooks().hasUserData(localState);

    if (!snap.exists()) {
      await pushNow();
      return;
    }

    const remote = parseRemote(snap.data());
    if (!remote) {
      await pushNow();
      return;
    }

    const remoteHasData = hooks().hasUserData(remote.state);
    if (!localHasData && remoteHasData) {
      applyRemoteSnapshot(remote, localTs);
    } else if (remote.updatedAt > localTs && remoteHasData) {
      applyRemoteSnapshot(remote, localTs);
    } else if (localTs > remote.updatedAt || (localHasData && !remoteHasData)) {
      await pushNow();
    } else {
      emitStatus({ state: 'synced', lastSyncedAt: Date.now(), error: '' });
    }
  } catch (e) {
    console.warn('Reconcile failed', e);
    emitStatus({ state: navigator.onLine ? 'error' : 'offline', error: e.message || 'Could not reach cloud' });
  }
}

function attachListener(uid) {
  if (unsubSnap) { unsubSnap(); unsubSnap = null; }
  const ref = stateDocRef(uid);
  unsubSnap = onSnapshot(ref, (snap) => {
    if (!snap.exists() || snap.metadata.hasPendingWrites || !hooks()) return;
    if (pushTimer || pushing) return;
    const remote = parseRemote(snap.data());
    if (!remote || remote.updatedBy === CLIENT_ID) return;
    const { ts: localTs } = hooks().getState();
    if (remote.updatedAt > Math.max(localTs || 0, lastPushedTs)) {
      applyRemoteSnapshot(remote, localTs);
    }
  }, (err) => {
    console.warn('Snapshot listener error', err);
    emitStatus({ state: navigator.onLine ? 'error' : 'offline', error: err.message || 'Listener error' });
  });
}

async function signIn() {
  emitStatus({ state: 'syncing', error: '' });
  try {
    await signInWithPopup(auth, provider);
  } catch (e) {
    if (e?.code === 'auth/popup-blocked' || e?.code === 'auth/operation-not-supported-in-this-environment') {
      await signInWithRedirect(auth, provider);
      return;
    }
    if (e?.code !== 'auth/popup-closed-by-user' && e?.code !== 'auth/cancelled-popup-request') {
      console.warn('Sign in error', e);
      emitStatus({ state: 'error', error: e.message || 'Sign in failed' });
    } else {
      emitStatus({ state: currentUser ? 'synced' : 'signed_out', error: '' });
    }
  }
}

async function signOut() {
  clearTimeout(pushTimer);
  pushTimer = null;
  if (unsubSnap) { unsubSnap(); unsubSnap = null; }
  await fbSignOut(auth);
}

async function syncNow() {
  if (!currentUser) return;
  if (pushTimer) {
    clearTimeout(pushTimer);
    pushTimer = null;
    await pushNow();
  } else {
    await reconcile();
  }
}

getRedirectResult(auth).catch((e) => {
  if (e) console.warn('Redirect sign-in error', e);
});

onAuthStateChanged(auth, async (user) => {
  currentUser = user;
  if (unsubSnap) { unsubSnap(); unsubSnap = null; }
  if (!user) {
    emitStatus({ state: 'signed_out', user: null, error: '' });
    return;
  }
  emitStatus({
    state: navigator.onLine ? 'syncing' : 'offline',
    user: { uid: user.uid, email: user.email || '', name: user.displayName || '', photo: user.photoURL || '' },
    error: '',
  });
  await reconcile();
  attachListener(user.uid);
});

document.addEventListener('visibilitychange', () => {
  if (!currentUser) return;
  if (document.hidden) {
    if (pushTimer) {
      clearTimeout(pushTimer);
      pushTimer = null;
      pushNow();
    }
  } else {
    syncNow();
  }
});

window.addEventListener('pagehide', () => {
  if (currentUser && pushTimer) {
    clearTimeout(pushTimer);
    pushTimer = null;
    pushNow();
  }
});

window.addEventListener('online', () => {
  if (currentUser) syncNow();
});
window.addEventListener('offline', () => {
  if (currentUser) emitStatus({ state: 'offline' });
});

window.AW_SYNC = {
  signIn,
  signOut,
  syncNow,
  schedulePush,
  getStatus: () => ({ ...status }),
  getToken: () => (currentUser ? currentUser.getIdToken() : Promise.resolve(null)),
};
