"use strict";
// Browser-only teaching model. It does not call the Python backend or send data.
const $ = (id) => document.getElementById(id);
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const MAX_FILE = 2 * 1024 * 1024;
const sessionKeys = (async () => {
  if (!window.isSecureContext || !crypto.subtle) throw new Error("Нужен HTTPS или localhost и поддержка Web Crypto.");
  return {
    encryption: await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]),
    identity: await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"])
  };
})();
function toBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 16384) binary += String.fromCharCode(...bytes.subarray(i, i + 16384));
  return btoa(binary);
}
function fromBase64(value) { return Uint8Array.from(atob(value), c => c.charCodeAt(0)); }
function hex(bytes) { return [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join(""); }
function size(object) { return encoder.encode(JSON.stringify(object)).length; }
async function pseudonym(field, value, key) { return hex(await crypto.subtle.sign("HMAC", key, encoder.encode(`${field}:${value}`))); }
async function seal(data, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({name:"AES-GCM", iv}, key, encoder.encode(JSON.stringify(data)));
  return {iv:toBase64(iv), ciphertext:toBase64(new Uint8Array(ciphertext))};
}
async function openSeal(sealed, key) {
  const plain = await crypto.subtle.decrypt({name:"AES-GCM", iv:fromBase64(sealed.iv)}, key, fromBase64(sealed.ciphertext));
  return JSON.parse(decoder.decode(plain));
}
function showFacts(id, rows) {
  const list = $(id);
  list.replaceChildren();
  for (const [label, value, tone] of rows) {
    const term = document.createElement("dt"), detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = String(value);
    if (tone) detail.className = tone;
    list.append(term, detail);
  }
}
function download(blob, name) {
  const url = URL.createObjectURL(blob), link = document.createElement("a");
  link.href = url; link.download = name; document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function run(protectedMode) {
  for (const id of ["run-raw", "run-secure"]) $(id).disabled = true;
  try {
    const keys = await sessionKeys;
    const source = {
      packet_id: crypto.randomUUID().slice(0, 10),
      device_id: $("device").value,
      timestamp: new Date().toISOString(),
      car_number: "DEMO123",
      owner_iin: "000000000001",
      owner_phone: "+70001234567",
      location: {lat: 52.2873, lon: 76.9671}
    };
    const started = performance.now();
    const transformed = protectedMode ? {
      packet_id:source.packet_id, device_id:source.device_id, timestamp:source.timestamp,
      car_number_hmac: await pseudonym("car_number", source.car_number, keys.identity),
      owner_iin_hmac: await pseudonym("iin", source.owner_iin, keys.identity),
      owner_phone_masked: source.owner_phone.slice(0,4) + "*".repeat(source.owner_phone.length-8) + source.owner_phone.slice(-4),
      encrypted_location: await seal(source.location, keys.encryption)
    } : source;
    const duration = performance.now() - started;
    const wire = {mode:"packet", protected:protectedMode, data:transformed};
    const receivedLocation = protectedMode ? await openSeal(transformed.encrypted_location, keys.encryption) : transformed.location;
    const loc = x => `${x.lat}, ${x.lon}`;
    showFacts("source", [["ИИН",source.owner_iin],["Телефон",source.owner_phone],["Госномер",source.car_number],["Координаты",loc(source.location)]]);
    showFacts("observed", protectedMode ? [
      ["ИИН","HMAC: "+transformed.owner_iin_hmac.slice(0,16)+"…","safe"],
      ["Телефон",transformed.owner_phone_masked,"safe"],
      ["Госномер","HMAC: "+transformed.car_number_hmac.slice(0,16)+"…","safe"],
      ["Координаты","Зашифрованы AES-GCM","safe"],
      ["Метаданные","ID устройства и время видны"]
    ] : [["ИИН",source.owner_iin,"open"],["Телефон",source.owner_phone,"open"],["Госномер",source.car_number,"open"],["Координаты",loc(source.location),"open"],["Метаданные","ID устройства и время видны"]]);
    showFacts("received", [["Координаты",loc(receivedLocation),protectedMode?"safe":""],["ИИН и госномер",protectedMode?"HMAC не расшифровывается":"Получены открыто"],["Модель","Обработка выполнена в этой вкладке"]]);
    $("bytes").textContent = size(wire);
    $("duration").textContent = duration.toFixed(3);
    $("json").textContent = JSON.stringify(wire, null, 2);
    $("status").textContent = protectedMode ? "Готово: в модели наблюдатель видит псевдонимы, маску и шифротекст." : "Готово: в модели наблюдатель видит исходные поля.";
  } catch (error) { $("status").textContent = `Не удалось выполнить опыт: ${error.message}`; }
  finally { for (const id of ["run-raw", "run-secure"]) $(id).disabled = false; }
}
$("run-raw").addEventListener("click", () => run(false));
$("run-secure").addEventListener("click", () => run(true));
$("encrypt-file").addEventListener("click", async () => {
  try {
    const file = $("file").files[0];
    if (!file) throw new Error("Выберите учебный файл.");
    if (file.size > MAX_FILE) throw new Error("Файл больше 2 МиБ.");
    const keys = await sessionKeys;
    const sealed = await seal({filename:file.name, content:toBase64(new Uint8Array(await file.arrayBuffer()))}, keys.encryption);
    const container = {format:"EdgeShield-browser-demo-v1", ...sealed};
    download(new Blob([JSON.stringify(container)],{type:"application/json"}), "edgeshield-protected.edgeweb");
    $("file-status").textContent = "Готово. Восстановите файл в этой же вкладке, не перезагружая её.";
  } catch (error) { $("file-status").textContent = `Ошибка: ${error.message}`; }
});
$("decrypt-file").addEventListener("click", async () => {
  try {
    const file = $("restore-file").files[0];
    if (!file || file.size > 4*1024*1024) throw new Error("Выберите файл .edgeweb размером не более 4 МиБ.");
    const keys = await sessionKeys;
    const container = JSON.parse(await file.text());
    if (container.format !== "EdgeShield-browser-demo-v1") throw new Error("Неподходящий формат.");
    const restored = await openSeal(container, keys.encryption);
    const name = String(restored.filename).split(/[\\/]/).pop() || "restored";
    download(new Blob([fromBase64(restored.content)],{type:"application/octet-stream"}), name);
    $("file-status").textContent = "Файл восстановлен в текущей вкладке; AES-GCM проверил целостность.";
  } catch (_) { $("file-status").textContent = "Не удалось восстановить файл: неверный ключ, повреждённый или неподходящий файл."; }
});
