/*
 * Netlify Function: POST /.netlify/functions/issue-token   body: {"orderId":"..."}
 * Header: Authorization: Bearer <Firebase ID token milik pelanggan (login anonim)>
 * Variabel lingkungan (Netlify > Site configuration > Environment variables):
 *   PAM_MASTER_KEY            = kunci induk (hex, minimal 32 karakter)
 *   FIREBASE_SERVICE_ACCOUNT  = isi file JSON service account (satu baris)
 */
const admin = require("firebase-admin");
const TokenCore = require("./token_core.js");
const { terbitkan, GalatHttp, petakanGalat } = require("./penerbitan.js");

function balas(status, obj) { return { statusCode: status, headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) }; }

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") return balas(405, { error: "Gunakan metode POST" });
  try {
    if (!process.env.PAM_MASTER_KEY) throw new GalatHttp(500, "PAM_MASTER_KEY belum diisi di Netlify");
    if (!process.env.FIREBASE_SERVICE_ACCOUNT) throw new GalatHttp(500, "FIREBASE_SERVICE_ACCOUNT belum diisi di Netlify");
    if (!admin.apps.length) admin.initializeApp({ credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });

    const header = event.headers.authorization || event.headers.Authorization || "";
    const idToken = header.replace(/^Bearer\s+/i, "");
    if (!idToken) throw new GalatHttp(401, "Tidak ada token login");
    let uid;
    try { uid = (await admin.auth().verifyIdToken(idToken)).uid; } catch (e) { throw new GalatHttp(401, "Token login tidak valid"); }

    let body = {};
    try { body = JSON.parse(event.body || "{}"); } catch (e) { throw new GalatHttp(400, "Body harus JSON"); }

    const r = await terbitkan({
      db: admin.firestore(), serverTime: () => admin.firestore.FieldValue.serverTimestamp(),
      kInduk: TokenCore.hexToBytes(process.env.PAM_MASTER_KEY), uid, orderId: body.orderId,
    });
    return balas(200, { ok: true, token: r.token, seq: r.seq });
  } catch (e) {
    const g = petakanGalat(e);
    return balas(g.status, { error: g.message });
  }
};
