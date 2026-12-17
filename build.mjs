// Builds index.html: the slides (src/slides.html) encrypted under one random content key,
// which is wrapped under each access code in src/codes.json.
//   node build.mjs              rebuild with the codes in src/codes.json
//   node build.mjs add <label>  add a new random code for <label>, then rebuild
//   node build.mjs remove <label>  revoke a label's code, then rebuild
// src/ is never published (.gitignore).
import { readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";

const { subtle } = globalThis.crypto;
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const b64 = (u) => Buffer.from(u).toString("base64");
const ITER = 600000;
const ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789";
const CODES = "src/codes.json";

const norm = (s) => s.toUpperCase().replace(/[^A-Z0-9]/g, "");
function newCode() {
  let chars = "";
  while (chars.length < 16) {
    for (const b of rand(32)) if (b < 240 && chars.length < 16) chars += ALPHABET[b % 30];
  }
  return chars.match(/.{4}/g).join("-");
}

let codes = existsSync(CODES) ? JSON.parse(await readFile(CODES, "utf8")) : [];
const [cmd, label] = process.argv.slice(2);
if (cmd === "add") {
  if (!label) throw new Error("usage: node build.mjs add <label>");
  if (codes.some((c) => c.label === label)) throw new Error(`label ${label} exists`);
  codes.push({ label, code: newCode(), added: new Date().toISOString().slice(0, 10) });
  await writeFile(CODES, JSON.stringify(codes, null, 2) + "\n");
  console.log(`Added a code for "${label}" to ${CODES}.`);
} else if (cmd === "remove") {
  const before = codes.length;
  codes = codes.filter((c) => c.label !== label);
  if (codes.length === before) throw new Error(`no label ${label}`);
  await writeFile(CODES, JSON.stringify(codes, null, 2) + "\n");
  console.log(`Removed "${label}".`);
}
if (!codes.length) throw new Error(`no codes: run node build.mjs add <label>`);

const html = await readFile("src/slides.html", "utf8");
const contentKey = rand(32);
const ck = await subtle.importKey("raw", contentKey, "AES-GCM", false, ["encrypt"]);
const iv = rand(12);
const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, ck, new TextEncoder().encode(html)));

const salt = rand(16);
const keys = [];
for (const { code } of codes) {
  const base = await subtle.importKey("raw", new TextEncoder().encode(norm(code)), "PBKDF2", false, ["deriveKey"]);
  const kek = await subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const wiv = rand(12);
  keys.push({ iv: b64(wiv), ct: b64(new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: wiv }, kek, contentKey))) });
}
// Shuffle so the order of wrapped keys says nothing about the labels.
keys.sort(() => rand(1)[0] - 128);

const payload = { v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct), keys };
const template = await readFile("template.html", "utf8");
await writeFile("index.html", template.replace("__PAYLOAD__", JSON.stringify(payload)));
console.log(`index.html built: ${codes.length} code(s), ${html.length} chars of slides encrypted.`);
