/*
 * token_core.js - Penerbit token sisi admin (browser) / Node. Sesuai Dokumen C3.
 * Format & algoritma IDENTIK dengan token_issuer.py dan firmware:
 *   Token 20 digit = SEQ(4) | KREDIT(5, liter) | MAC(11)
 *   m = ID_meter(2B) | SEQ(2B) | KREDIT(4B) | versi(1B)  (big-endian)
 *   K_alat = HKDF-SHA256(K_induk, salt, info = ID 4 digit ASCII), 32 byte
 *   MAC = (5 byte pertama HMAC-SHA256(K_alat, m) sebagai bilangan 40 bit) mod 10^11
 * K_induk TIDAK boleh tertanam di kode halaman; admin memasukkannya saat sesi.
 */
(function (root) {
  const subtle = (root.crypto || require("crypto").webcrypto).subtle;
  const enc = new TextEncoder();
  const VERSI_FORMAT = 1;
  const SALT = enc.encode("PAM-TOKEN-HKDF-SALT-v1");

  function hexToBytes(hex) {
    hex = hex.trim().toLowerCase();
    if (!/^[0-9a-f]+$/.test(hex) || hex.length % 2) throw new Error("Kunci induk harus heksadesimal (genap)");
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function bytesToHex(b) { return Array.from(new Uint8Array(b)).map(x => x.toString(16).padStart(2, "0")).join(""); }

  async function hmac(keyBytes, msgBytes) {
    const k = await subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, msgBytes));
  }

  async function hkdfKAlat(kInduk, meterId) {
    const prk = await hmac(SALT, kInduk);                       // Extract: HMAC(salt, IKM)
    const info = enc.encode(String(meterId).padStart(4, "0"));
    const t1msg = new Uint8Array(info.length + 1); t1msg.set(info); t1msg[info.length] = 1;
    return hmac(prk, t1msg);                                    // Expand: T(1), 32 byte
  }

  function pesan(meterId, seq, kredit) {
    const m = new Uint8Array(9), dv = new DataView(m.buffer);
    dv.setUint16(0, meterId, false); dv.setUint16(2, seq, false);
    dv.setUint32(4, kredit, false); m[8] = VERSI_FORMAT;
    return m;
  }

  async function hitungMac(kAlat, meterId, seq, kredit) {
    const t = await hmac(kAlat, pesan(meterId, seq, kredit));
    let v = 0n;
    for (let i = 0; i < 5; i++) v = (v << 8n) | BigInt(t[i]);
    return v % 100000000000n;                                   // mod 10^11
  }

  async function buatToken(kAlat, meterId, seq, kredit) {
    if (!(meterId >= 0 && meterId <= 9999)) throw new Error("meter_id harus 0-9999");
    if (!(seq >= 1 && seq <= 9999)) throw new Error("SEQ harus 1-9999 (nomor urut token habis?)");
    if (!(kredit >= 1 && kredit <= 99999)) throw new Error("Kredit harus 1-99999 liter");
    const mac = await hitungMac(kAlat, meterId, seq, kredit);
    return String(seq).padStart(4, "0") + String(kredit).padStart(5, "0") + mac.toString().padStart(11, "0");
  }


  // Logika penerbitan murni (tanpa Firestore) -> mudah diuji. od = data pesanan, md = data meter.
  async function susunPenerbitan(od, md, kInduk, bulanIni, batasBelumDikonfirmasi) {
    const BATAS = batasBelumDikonfirmasi || 30;           // lebar jendela 32 -> sisakan margin
    if (!od || od.status_bayar !== "menunggu") throw new Error("Pesanan ini sudah diproses.");
    if (!md) throw new Error("Nomor meteran " + (od && od.meter_id) + " belum terdaftar.");
    const lastSerial = md.lastSerial || 0;
    const seq = lastSerial + 1;
    if (seq > 9999) throw new Error("Nomor urut token meter ini sudah habis (9999).");
    const belum = lastSerial - (md.serialDikonfirmasi || 0);
    if (belum >= BATAS) throw new Error("Ada " + belum + " token yang belum dikonfirmasi terpakai (batas " + BATAS + "). Konfirmasi dulu di tabel pelanggan agar tidak melewati jendela anti-replay 32.");
    const idNum = parseInt(od.meter_id, 10);
    const kAlat = await hkdfKAlat(kInduk, idNum);
    const token = await buatToken(kAlat, idNum, seq, od.jumlah_liter);
    const tarif = md.tarif_per_m3 ?? 1500;                  // Rp per m3
    const persen = md.abonemen_persen ?? 10;            // abonemen = persen dari biaya pemakaian
    const hargaPemakaian = Math.round((od.jumlah_liter / 1000) * tarif);
    const biayaLayanan = Math.round((hargaPemakaian * persen) / 100);
    return { seq, token, idNum, meterUpdate: { lastSerial: seq },
      orderUpdate: { status_bayar: "sukses", token, serial: seq, harga_pemakaian: hargaPemakaian,
                     biaya_abonemen: biayaLayanan, abonemen_persen: persen, total_harga: hargaPemakaian + biayaLayanan } };
  }

  const api = { hexToBytes, bytesToHex, hkdfKAlat, buatToken, hitungMac, pesan, susunPenerbitan };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.TokenCore = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
