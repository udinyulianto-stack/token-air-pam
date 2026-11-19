/*
 * Logika penerbitan token (dipisah dari Firebase supaya bisa diuji).
 * db = objek mirip Firestore (collection().doc(), runTransaction), serverTime = fungsi penanda waktu.
 */
const TokenCore = require("./token_core.js");

class GalatHttp extends Error { constructor(status, pesan) { super(pesan); this.status = status; } }

function bulanIni(now = new Date()) { return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`; }

function petakanGalat(e) {
  if (e instanceof GalatHttp) return e;
  const m = e && e.message ? e.message : String(e);
  if (/sudah diproses/.test(m)) return new GalatHttp(409, m);
  if (/belum terdaftar/.test(m)) return new GalatHttp(404, m);
  if (/belum dikonfirmasi/.test(m)) return new GalatHttp(429, m);
  if (/habis|Kredit|harus/.test(m)) return new GalatHttp(400, m);
  return new GalatHttp(500, m);
}

async function terbitkan({ db, serverTime, kInduk, uid, orderId, bulan }) {
  if (!orderId || typeof orderId !== "string" || orderId.length > 100 || orderId.includes("/")) throw new GalatHttp(400, "orderId tidak valid");
  try {
    return await db.runTransaction(async (t) => {
      const orderRef = db.collection("purchases").doc(orderId);
      const o = await t.get(orderRef);
      if (!o.exists) throw new GalatHttp(404, "Pesanan tidak ditemukan.");
      const od = o.data();
      if (od.uid !== uid) throw new GalatHttp(403, "Pesanan ini bukan milik Anda.");
      const meterRef = db.collection("meters").doc(od.meter_id);
      const m = await t.get(meterRef);
      const r = await TokenCore.susunPenerbitan(od, m.exists ? m.data() : null, kInduk, bulan || bulanIni(), 30);
      t.update(meterRef, r.meterUpdate);
      t.update(orderRef, { ...r.orderUpdate, diterbitkan_pada: serverTime(), diterbitkan_oleh: "otomatis" });
      t.set(db.collection("tokens").doc(), { meter_id: od.meter_id, jumlah_liter: od.jumlah_liter, serial: r.seq, token: r.token, order_id: orderId, dibuat_pada: serverTime() });
      return r;
    });
  } catch (e) { throw petakanGalat(e); }
}

module.exports = { terbitkan, GalatHttp, petakanGalat, bulanIni };
