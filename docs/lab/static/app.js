"use strict";
// Browser-only teaching model: the map and all "nodes" exist in this tab.
const $ = id => document.getElementById(id);
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", {fatal: true});
const LIMIT = 2 * 1024 * 1024;
let mode = "packet", busy = false, lastToken = null, keyPromise;

const notify = (event, detail = {}) => document.dispatchEvent(new CustomEvent("edge:" + event, {detail}));
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const sleep = ms => new Promise(resolve => setTimeout(resolve, reducedMotion() ? 0 : ms));
const fmt = n => Number(n).toLocaleString("ru-RU", {maximumFractionDigits: 4});
const preview = value => {
  if (typeof value === "string" && value.length > 180) return value.slice(0, 180) + "… (предпросмотр)";
  if (Array.isArray(value)) return value.map(preview);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, preview(v)]));
  return value;
};
const show = (id, value) => $(id).textContent = typeof value === "string" ? value : JSON.stringify(preview(value), null, 2);
function log(text) {
  const p = document.createElement("p");
  p.textContent = `[${new Date().toLocaleTimeString("ru-RU")}] ${text}`;
  $("log").prepend(p);
}
function keys() {
  if (!keyPromise) keyPromise = (async () => {
    if (!window.isSecureContext || !globalThis.crypto?.subtle) throw Error("Для Web Crypto нужен HTTPS или localhost.");
    return {
      encryption: await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]),
      identity: await crypto.subtle.generateKey({name: "HMAC", hash: "SHA-256", length: 256}, false, ["sign"])
    };
  })();
  return keyPromise;
}
function toB64(bytes) {
  let result = "";
  for (let i = 0; i < bytes.length; i += 16384) result += String.fromCharCode(...bytes.subarray(i, i + 16384));
  return btoa(result);
}
const fromB64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
const jsonBytes = value => encoder.encode(JSON.stringify(value));
async function sign(field, value, key) {
  return hex(await crypto.subtle.sign("HMAC", key, encoder.encode(`${field}:${value}`)));
}
async function seal(value, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({name: "AES-GCM", iv}, key, jsonBytes(value));
  return {iv: toB64(iv), ciphertext: toB64(new Uint8Array(encrypted))};
}
async function unseal(value, key) {
  const plaintext = await crypto.subtle.decrypt({name: "AES-GCM", iv: fromB64(value.iv)}, key, fromB64(value.ciphertext));
  return JSON.parse(decoder.decode(plaintext));
}
function safeName(value) {
  return String(value || "file").split(/[\\/]/).pop().slice(0, 200) || "file";
}
async function makeModel(body) {
  const key = await keys();
  let source, wire, token = null;
  if (body.mode === "packet") {
    const raw = {
      packet_id: crypto.randomUUID().slice(0, 10), device_id: body.device,
      timestamp: new Date().toISOString(), car_number: "DEMO123",
      owner_iin: "000000000001", owner_phone: "+70001234567",
      location: {lat: 52.2873, lon: 76.9671}
    };
    source = {mode: "packet", protected: false, data: raw};
  } else {
    source = {mode: "file", protected: false, filename: safeName(body.filename), content_b64: body.content_b64};
  }
  // This wall-clock interval includes asynchronous browser crypto, but not key generation or decoding.
  const started = performance.now();
  if (body.mode === "packet") {
    const raw = source.data;
    const data = body.protected ? {
      packet_id: raw.packet_id, device_id: raw.device_id, timestamp: raw.timestamp,
      car_number_hash: await sign("car_number", raw.car_number, key.identity),
      owner_iin_hash: await sign("iin", raw.owner_iin, key.identity),
      owner_phone_masked: raw.owner_phone.slice(0, 4) + "*".repeat(raw.owner_phone.length - 8) + raw.owner_phone.slice(-4),
      encrypted_payload: await seal({location: raw.location}, key.encryption)
    } : raw;
    wire = {mode: "packet", protected: body.protected, data};
  } else if (body.protected) {
    const encrypted = await seal({filename: source.filename, content: source.content_b64}, key.encryption);
    const container = {format: "EdgeShield-browser-demo-v1", ...encrypted};
    token = JSON.stringify(container);
    wire = {mode: "file", protected: true, encrypted_file: container};
  } else {
    wire = source;
  }
  const processingMs = performance.now() - started;
  const encoded = jsonBytes(wire);
  const digest = hex(await crypto.subtle.digest("SHA-256", encoded));
  const receiver = {protected: body.protected};
  if (body.mode === "packet") {
    receiver.data = body.protected ? await unseal(wire.data.encrypted_payload, key.encryption) : {location: source.data.location};
  } else {
    const content = body.protected ? await unseal(wire.encrypted_file, key.encryption) : {filename: source.filename, content: source.content_b64};
    receiver.filename = content.filename;
    receiver.file_bytes = fromB64(content.content).length;
  }
  return {
    source, observer: {payload: wire, bytes: encoded.length, sha256: digest}, receiver,
    metrics: {raw_bytes: jsonBytes(source).length, wire_bytes: encoded.length, processing_ms: processingMs},
    download_token: token
  };
}
async function restoreFile(file) {
  if (file.size > 4 * 1024 * 1024) throw Error("Файл больше 4 МиБ.");
  const container = JSON.parse(await file.text());
  if (container.format !== "EdgeShield-browser-demo-v1") throw Error("Неподходящий формат.");
  const value = await unseal(container, (await keys()).encryption);
  if (typeof value.filename !== "string" || typeof value.content !== "string") throw Error("Неподходящий контейнер.");
  return {filename: safeName(value.filename), bytes: fromB64(value.content)};
}
function download(bytes, name) {
  const url = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function updateMode() {
  $("packetMode").classList.toggle("selected", mode === "packet");
  $("fileMode").classList.toggle("selected", mode === "file");
  $("fileControls").hidden = mode !== "file";
}
function protection() {
  const on = $("protect").checked;
  show("switchText", on ? "Защита активна" : "Защита отключена");
  show("edgeLabel", on ? "Защита включена" : "Без обработки");
  $("edgeNode").classList.toggle("off", !on);
}
$("packetMode").onclick = () => { mode = "packet"; updateMode(); };
$("fileMode").onclick = () => { mode = "file"; updateMode(); };
$("protect").onchange = protection;
$("device").onchange = () => show("deviceName", $("device").value);
$("file").onchange = () => {
  const file = $("file").files[0];
  show("filename", file ? `${file.name} · ${fmt(file.size)} байт` : "Файл не выбран");
  lastToken = null; $("download").disabled = true;
};
function lock(on) {
  busy = on;
  for (const id of ["send", "compare", "reset", "packetMode", "fileMode", "device", "protect", "file", "restore", "download"]) $(id).disabled = on;
  if (!on) $("download").disabled = !lastToken;
  notify("lock", {on});
}
function status(text, color = "#41e1b0") { show("mapStatus", "● " + text); $("mapStatus").style.color = color; }
function activate(id, index) {
  document.querySelectorAll(".node").forEach(node => node.classList.toggle("active", node.id === id));
  [...$("steps").children].forEach((node, i) => node.classList.toggle("done", i <= index));
}
function position(element, x, y) { element.setAttribute("transform", `translate(${x} ${y})`); }
async function move(element, x1, y1, x2, y2, duration) {
  position(element, x1, y1); element.setAttribute("visibility", "visible");
  if (reducedMotion()) { position(element, x2, y2); return; }
  await new Promise(resolve => {
    const start = performance.now();
    function frame(t) {
      const f = Math.min(1, (t - start) / duration), eased = f * f * (3 - 2 * f);
      position(element, x1 + (x2 - x1) * eased, y1 + (y2 - y1) * eased);
      if (f < 1) requestAnimationFrame(frame); else resolve();
    }
    requestAnimationFrame(frame);
  });
}
function clearVisual() {
  notify("clear");
  ["sourceData", "captureData", "receiverData"].forEach(id => show(id, "Ожидание…"));
  ["rawBytes", "wireBytes", "procMs", "netMs"].forEach(id => show(id, "—"));
  show("captureBadge", "—"); $("captureBadge").className = "indicator";
  $("packet").setAttribute("visibility", "hidden"); $("copyPacket").setAttribute("visibility", "hidden");
  lastToken = null; $("download").disabled = true;
  activate("", -1); status("ОЖИДАНИЕ"); $("route").style.stroke = "#698899";
}
async function bodyFor(on) {
  const body = {protected: on, mode, device: $("device").value};
  if (mode === "file") {
    const file = $("file").files[0];
    if (!file) throw Error("Сначала выберите тестовый файл.");
    if (file.size > LIMIT) throw Error("Файл должен быть не больше 2 МиБ.");
    body.filename = file.name; body.content_b64 = toB64(new Uint8Array(await file.arrayBuffer()));
  }
  return body;
}
async function perform(on) {
  clearVisual(); $("protect").checked = on; protection();
  const body = await bodyFor(on);
  status("ВЫЧИСЛЕНИЕ В БРАУЗЕРЕ");
  log(`Модель: ${body.device}, ${on ? "защита включена" : "без защиты"}.`);
  const r = await makeModel(body), packet = $("packet"), copy = $("copyPacket");
  packet.style.color = "#ff8b6c"; status("ВОСПРОИЗВЕДЕНИЕ");
  activate("sourceNode", 0); show("sourceData", r.source); show("rawBytes", fmt(r.metrics.raw_bytes));
  notify("stage", {stage: "source", on, mode, r});
  await move(packet, 105, 212, 254, 212, 650);
  activate("edgeNode", 1); notify("stage", {stage: "edge", on, mode, r});
  status(on ? "ОБРАБОТКА В МОДЕЛИ" : "БЕЗ ЗАЩИТЫ", on ? "#41e1b0" : "#ffad77");
  log(on ? (mode === "packet" ? "HMAC-SHA-256 → маскирование → AES-GCM." : "AES-GCM: зашифрованы имя и содержимое файла.") : "Данные оставлены без обработки.");
  show("procMs", fmt(r.metrics.processing_ms)); show("wireBytes", fmt(r.metrics.wire_bytes));
  await sleep(1200);
  packet.style.color = on ? "#41e1b0" : "#ff8b6c"; $("route").style.stroke = packet.style.color;
  await move(packet, 254, 212, 475, 212, 850);
  activate("relayNode", 2); await move(copy, 475, 212, 475, 91, 500);
  activate("spyNode", 2); show("captureData", r.observer.payload);
  notify("stage", {stage: "observer", on, mode, r});
  show("captureBadge", on ? "PROTECTED" : "EXPOSED"); $("captureBadge").className = "indicator " + (on ? "green" : "orange");
  status("КОПИЯ В МОДЕЛИ", "#ffad77"); log(`Условная копия: ${r.observer.bytes} байт JSON. Реальной передачи не было.`);
  await sleep(1200); copy.setAttribute("visibility", "hidden");
  await move(packet, 475, 212, 686, 212, 850);
  activate("serverNode", 3); show("receiverData", r.receiver);
  notify("stage", {stage: "server", on, mode, r});
  status("ОПЫТ ЗАВЕРШЁН"); packet.setAttribute("visibility", "hidden");
  log("Получатель смоделирован в этой же вкладке; сеть не измерялась.");
  if (r.download_token) { lastToken = r.download_token; }
  return r;
}
async function run(compare) {
  if (busy) return false;
  lock(true); show("error", ""); $("comparison").hidden = true;
  try {
    if (compare) {
      const a = await perform(false); await sleep(500); const b = await perform(true);
      $("compareRows").replaceChildren();
      for (const [label, r] of [["Без защиты", a], ["EdgeShield", b]]) {
        const tr = document.createElement("tr");
        for (const v of [label, r.metrics.wire_bytes, r.metrics.processing_ms, "не измеряется"]) {
          const td = document.createElement("td"); td.textContent = typeof v === "number" ? fmt(v) : v; tr.append(td);
        }
        $("compareRows").append(tr);
      }
      $("comparison").hidden = false; notify("comparison", {a, b});
    } else {
      const r = await perform($("protect").checked);
      notify("complete", {r, on: $("protect").checked, mode});
    }
    return true;
  } catch (error) {
    show("error", error.message); status("ОШИБКА", "#ff9d92");
    log("Ошибка: " + error.message); notify("error", {message: error.message}); return false;
  } finally { lock(false); }
}
$("send").onclick = () => run(false);
$("compare").onclick = () => run(true);
$("reset").onclick = () => {
  clearVisual(); $("comparison").hidden = true; show("error", "");
  $("log").replaceChildren(); log("Визуализация сброшена.");
};
$("download").onclick = () => { if (lastToken) download(encoder.encode(lastToken), "edgeshield-protected.edgeweb"); };
$("restore").onchange = async () => {
  const file = $("restore").files[0];
  if (!file) return;
  lock(true);
  try {
    const r = await restoreFile(file);
    download(r.bytes, r.filename);
    show("restoreStatus", `Восстановлен: ${r.filename}. Целостность проверена AES-GCM.`);
    log("Файл восстановлен в текущей вкладке, целостность проверена.");
    notify("restored", {r});
  } catch (_) {
    show("restoreStatus", "Не удалось восстановить файл: неверный ключ, повреждённый или неподходящий файл.");
    notify("error", {message: "Не удалось восстановить файл в текущей вкладке."});
  } finally { $("restore").value = ""; lock(false); }
};
updateMode(); protection();
