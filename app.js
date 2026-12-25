"use strict";

/* =========================================================================
   OP Summary report
   Reads Kavach LOCO_POS .bin logs, decodes the Loco Regular packets and
   builds: Availability Report, Operational Availability and
   Mode Transitions & Failures.
   ========================================================================= */

/* ---------- Station names (from the section database) ---------- */

let STATIONS = {};
let DB_LOADED = false;

const stationCode = id => (STATIONS[id] !== undefined ? STATIONS[id] : String(id));

function setStations(stations) {
  STATIONS = stations;
  DB_LOADED = true;
}

function readStations(db) {
  let table;
  try {
    table = db.getTable("Stations").getData();
  } catch (e) {
    table = [];
  }
  const toInt = v => {
    const n = parseInt(String(v).replace(/"/g, "").trim(), 10);
    return isNaN(n) ? 0 : n;
  };
  const toText = v => (v == null ? "" : String(v).replace(/^"|"$/g, ""));
  const stations = {};
  for (const row of table) {
    stations[toInt(row.StationId)] = toText(row.StationCode);
  }
  return { stations, count: table.length };
}

/* ---------- Log decoding ---------- */

/* Every frame type found in the logs. All are needed to step over frames
   correctly; only LOCO_POSITION is decoded. */
const FRAME_TYPES = new Set([17, 18, 19, 20, 21, 22, 23, 24, 25, 32, 33, 64]);
const LONG_ID_TYPES = [24, 25, 32, 64];
const LOCO_POSITION = 18;
const LOCO_REGULAR = 10;

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ -306674912 : c >>> 1;
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf, start, end) {
  let c = 0;
  for (let i = start; i < end; i++) c = ((c >>> 8) ^ CRC_TABLE[(c ^ buf[i]) & 255]) >>> 0;
  return c;
}

function readUint(buf, start, length) {
  let v = 0;
  for (let i = 0; i < length; i++) v = v * 256 + buf[start + i];
  return v;
}

function toBits(buf, start, end) {
  let s = "";
  for (let i = start; i < end; i++) s += buf[i].toString(2).padStart(8, "0");
  return s;
}

/* Splits a log file into CRC-checked frames. */
function decodeFrames(buf) {
  const frames = [];
  const two = v => String(v).padStart(2, "0");
  let i = 0;
  while (i < buf.length - 5) {
    const marker = (buf[i] === 0xaa && buf[i + 1] === 0xaa) || (buf[i] === 0xbb && buf[i + 1] === 0xbb);
    if (!marker || !FRAME_TYPES.has(buf[i + 2])) {
      i++;
      continue;
    }
    const length = (buf[i + 3] << 8) | buf[i + 4];
    const end = i + length + 2;
    if (end > buf.length) break;
    if (length < 18 || crc32(buf, i + 2, end - 4) !== readUint(buf, end - 4, 4)) {
      i += 2;
      continue;
    }
    const type = buf[i + 2];
    let p = i + 5;
    const seq = (buf[p] << 8) | buf[p + 1];
    p += 2;
    const idBytes = LONG_ID_TYPES.includes(type) ? 3 : 2;
    const id = readUint(buf, p, idBytes);
    p += idBytes + 3; // id, NMS id (2), system version (1)
    const day = buf[p], month = buf[p + 1], year = buf[p + 2] + 2000;
    const date = year + "-" + two(month) + "-" + two(day);
    const time = two(buf[p + 3]) + ":" + two(buf[p + 4]) + ":" + two(buf[p + 5]);
    p += 6;
    if (type === 17 || type === LOCO_POSITION) p++; // radio / ethernet port
    frames.push({ type, seq, id, date, time, start: p, end });
    i = end;
  }
  return frames;
}

const DIRECTIONS = ["Invalid", "Nominal", "Reverse"];
const MODES = ["None", "StandBy", "StaffResponsible", "LimitedSupervision", "FullSupervision", "OverRide", "OnSight",
  "Trip", "PostTrip", "Reverse", "Shunting", "NonLeading", "SystemFailure", "Isolation"];
const BRAKES = ["NoBrake", "OverSpeed", "NSB", "FSB", "EB"];
const enumName = (list, v) => (list[v] !== undefined ? list[v] : String(v));

/* Returns the Loco Regular fields of a frame, or null if it carries something else. */
function decodeLocoRegular(buf, frame) {
  try {
    let p = frame.start;
    if (buf[p] === 0xa5 && buf[p + 1] === 0xc3) p += 2;
    if (frame.end - p <= 4) return null;
    const packetType = buf[p] >> 4;
    const lengthBits = packetType === 9 ? 10 : 7;
    const length = parseInt(toBits(buf, p, p + 2).substr(4, lengthBits), 2);
    if (length > 255) return null;
    const size = length + 1;
    if (p + size > frame.end || crc32(buf, p, p + size - 4) !== readUint(buf, p + size - 4, 4)) return null;
    if (packetType !== LOCO_REGULAR) return null;

    const bits = toBits(buf, p, p + 21);
    let pos = 0;
    const take = n => {
      const v = parseInt(bits.substr(pos, n), 2);
      pos += n;
      return v;
    };
    const skip = n => { pos += n; };

    skip(4 + 7 + 17); // packet type, length, frame number
    const loco = String(take(20));
    skip(3); // loco version
    const abs = String(take(23));
    skip(9 + 9 + 2 + 11); // doubt over/under, integrity, train length
    const speed = String(take(9));
    const dir = enumName(DIRECTIONS, take(2));
    skip(3); // emergency status
    const mode = enumName(MODES, take(4));
    const rfid = String(take(10));
    skip(1 + 3); // tag type, tag link info
    const tin = String(take(9));
    const brake = enumName(BRAKES, take(3));
    return { loco, dir, mode, brake, abs, rfid, tin, speed };
  } catch (e) {
    return null; // truncated packet
  }
}

/* ---------- OP Summary calculation ---------- */

const normalise = v => String(v == null ? "" : v).toLowerCase().replace(/[^a-z0-9]/g, "");
const hasValue = v => String(v == null ? "" : v).trim() !== "" && String(v).trim() !== "-";
const hasTimeAndLocation = r => hasValue(r.time) && hasValue(r.abs);
const isSupervised = r => {
  const m = normalise(r.mode);
  return m === "fullsupervision" || m === "onsight";
};

function hhmmss(seconds) {
  if (!seconds || seconds <= 0) return "00:00:00";
  const two = v => String(v).padStart(2, "0");
  return two(Math.floor(seconds / 3600)) + ":" + two(Math.floor((seconds % 3600) / 60)) + ":" + two(Math.floor(seconds % 60));
}

/* A trail is cut where the loco stood in StandBy/Isolation for more than an hour. */
function splitTrails(rows) {
  const trails = [];
  let current = [];
  let i = 0;
  while (i < rows.length) {
    current.push(rows[i]);
    const mode = normalise(rows[i].mode);
    const speed = parseFloat(rows[i].speed) || 0;
    if ((mode === "standby" || mode === "isolation") && speed === 0) {
      let next = -1;
      for (let j = i + 1; j < rows.length; j++) {
        if (normalise(rows[j].mode) === "fullsupervision") {
          next = j;
          break;
        }
      }
      if (next !== -1 && Math.abs(rows[next].secs - rows[i].secs) > 3600) {
        for (let k = i + 1; k < next; k++) current.push(rows[k]);
        trails.push(current);
        current = [];
        i = next;
        continue;
      }
    }
    i++;
  }
  if (current.length) trails.push(current);
  return trails;
}

/* Drops the unsupervised rows at the start and end of a trail. */
function trimTrail(trail) {
  const usable = r => isSupervised(r) && hasTimeAndLocation(r);
  let first = 0;
  let last = trail.length - 1;
  while (first <= last && !usable(trail[first])) first++;
  while (last >= first && !usable(trail[last])) last--;
  return first <= last ? trail.slice(first, last + 1) : trail;
}

/* Down time and distance: from the last supervised point before a loss of
   FS/OS until OnSight is regained. */
function measureDownTime(trail, dir) {
  let downTime = 0;
  let downDistance = 0;
  let i = 0;
  let atStart = true;
  while (i < trail.length) {
    const mode = normalise(trail[i].mode);
    if (mode === "fullsupervision" || mode === "onsight" || mode === "") {
      if (mode !== "") atStart = false;
      i++;
      continue;
    }
    // SB, SR etc. before the first FS or OS of the log is not down time or distance
    if (atStart) {
      i++;
      continue;
    }
    let from = i;
    for (let j = i - 1; j >= 0; j--) {
      if (isSupervised(trail[j]) && hasTimeAndLocation(trail[j])) {
        from = j;
        break;
      }
    }
    let regained = -1;
    for (let j = i + 1; j < trail.length; j++) {
      if (normalise(trail[j].mode) === "onsight" && hasTimeAndLocation(trail[j])) {
        regained = j;
        break;
      }
    }
    const to = regained !== -1 ? regained : trail.length - 1;
    const fromAbs = parseFloat(trail[from].abs);
    const toAbs = parseFloat(trail[to].abs);
    const hereAbs = parseFloat(trail[i].abs);
    const station = String(trail[i].stn || "").trim().toUpperCase();
    // Section rule: Staff Responsible while reversing at VR is not counted.
    const exempt = mode === "staffresponsible" && station === "VR" && dir.toLowerCase() === "reverse" &&
      !isNaN(hereAbs) && hereAbs >= 57000 && hereAbs <= 59455;
    if (!exempt) {
      downTime += Math.abs(trail[to].secs - trail[from].secs);
      if (!isNaN(fromAbs) && !isNaN(toAbs)) downDistance += Math.abs(toAbs - fromAbs);
    }
    i = regained !== -1 ? regained : trail.length;
  }
  return { downTime, downDistance };
}

function summariseTrail(trail, loco, dir, timeLabel) {
  const head = trail[0];
  const tail = trail[trail.length - 1];
  const startStation = String(head.stn || "N/A").trim();
  const endStation = String(tail.stn || "N/A").trim();

  let min = Infinity, max = -Infinity, firstAbs = NaN, lastAbs = NaN, count = 0;
  for (const r of trail) {
    const abs = parseFloat(r.abs);
    if (isNaN(abs)) continue;
    if (isNaN(firstAbs)) firstAbs = abs;
    lastAbs = abs;
    count++;
    if (abs < min) min = abs;
    if (abs > max) max = abs;
  }
  const distance = count ? max - min : 0;

  const { downTime, downDistance } = measureDownTime(trail, dir);
  const duration = Math.abs(tail.secs - head.secs);
  const netTime = Math.max(0, duration - downTime);
  const netDistance = Math.max(0, distance - downDistance);
  const availTime = duration > 0 ? netTime / duration : 0;
  const availDistance = distance > 0 ? netDistance / distance : 0;
  const orDash = v => (isNaN(v) ? "-" : v);
  const tinRow = trail.find(r => hasValue(r.tin));

  return {
    date: head.date,
    time: head.time,
    loco,
    dir,
    s0: head.secs,
    s1: tail.secs,
    tin: (tinRow || {}).tin || "",
    total: distance,
    firstAbs,
    lastAbs,
    startStation,
    endStation,
    startTime: timeLabel(head),
    endTime: timeLabel(tail),
    downTime,
    downDistance,
    duration,
    availTime,
    availDistance,
    summary: null,
    cells: [loco, dir, startStation + " - " + endStation, orDash(firstAbs) + " - " + orDash(lastAbs),
      timeLabel(head) + " - " + timeLabel(tail), hhmmss(downTime), Math.round(downDistance), hhmmss(netTime),
      Math.round(netDistance), (availTime * 100).toFixed(1) + "%", (availDistance * 100).toFixed(1) + "%"]
  };
}

const MODE_CODES = { limitedsupervision: "LS", onsight: "OS", staffresponsible: "SR", standby: "SB", fullsupervision: "FS" };
const modeCode = m => MODE_CODES[normalise(m)] || m;

/* Unexpected mode changes and brake applications of one loco + direction. */
function findFailures(rows, loco, dir, timeLabel) {
  const failures = [];
  const add = (type, start, end, previous, current) => {
    const a = rows[start];
    const b = rows[end - 1];
    const noPrefix = normalise(previous) === "nobrake" || normalise(previous) === "releasednormal";
    failures.push({
      date: a.date,
      time: a.time,
      loco,
      dir,
      from: noPrefix ? "" : modeCode(previous),
      mode: modeCode(current),
      secs: a.secs,
      type,
      station: String(a.stn || "").trim(),
      startTime: timeLabel(a),
      abs: a.abs,
      to: current,
      cells: [type, a.date, loco, dir, (noPrefix ? "" : modeCode(previous) + "-") + modeCode(current),
        timeLabel(a) + " - " + timeLabel(b), Math.abs(b.secs - a.secs), String(a.stn || ""),
        String(a.abs || "-") + " - " + String(b.abs || "-"), String(a.rfid || ""), String(a.tin || "")]
    });
  };

  for (let i = 0; i < rows.length; i++) {
    const mode = String(rows[i].mode || "").trim();
    if (!mode || mode === "-") continue;
    let previous = "Start of Log";
    let isFirst = true;
    for (let j = i - 1; j >= 0; j--) {
      const m = String(rows[j].mode || "").trim();
      if (m && m !== "-") {
        previous = m;
        isFirst = false;
        break;
      }
    }
    if (isFirst && mode.toLowerCase() === "staffresponsible") previous = "staffresponsible";
    if (mode === previous) continue;
    let end = i;
    while (end < rows.length && String(rows[end].mode || "").trim() === mode) end++;
    const from = previous.toLowerCase();
    const to = mode.toLowerCase();
    const expected = to === "fullsupervision" ||
      (from === "staffresponsible" && to === "onsight") ||
      (from === "trip" && to === "posttrip") ||
      from === "posttrip" ||
      from === "staffresponsible" ||
      (normalise(previous) === "limitedsupervision" && normalise(mode) === "onsight");
    if (!expected) add("Mode Change", i, end, previous, mode);
  }

  const brakeOf = r => String(r.brake || "").trim().toUpperCase();
  for (let i = 0; i < rows.length; i++) {
    const brake = brakeOf(rows[i]);
    if (!["EB", "FSB", "NSB"].includes(brake)) continue;
    let previous = "Released / Normal";
    for (let j = i - 1; j >= 0; j--) {
      const b = brakeOf(rows[j]);
      if (b && b !== "-" && b !== "NAN") {
        previous = b;
        break;
      }
    }
    if (brake === previous) continue;
    let end = i;
    while (end < rows.length && brakeOf(rows[end]) === brake) end++;
    add("Brake Application", i, end, previous, brake);
  }
  return failures;
}

/* The 21-column row of the Availability Report. */
function availabilityRow(t, loco, dir, failures) {
  const inTrail = failures.filter(f => f.secs >= t.s0 && f.secs <= t.s1);
  const modeChanges = inTrail.filter(f => f.type === "Mode Change");
  const brakes = inTrail.filter(f => f.type === "Brake Application");
  const unique = list => [...new Set(list)];
  const join = list => list.join(", ");
  const d = /^(\d{4})-(\d{2})-(\d{2})/.exec(t.date);
  const shortDate = d ? d[3] + "/" + d[2] + "/" + d[1].slice(2) : t.date;
  const shortDir = /^up$/i.test(dir) ? "UP" : /^(down|dn)$/i.test(dir) ? "DN" : dir;
  return [shortDate, t.tin, loco, shortDir,
    t.startStation, t.startTime, isNaN(t.firstAbs) ? "-" : t.firstAbs,
    t.endStation, t.endTime, isNaN(t.lastAbs) ? "-" : t.lastAbs,
    (t.total / 1000).toFixed(3), hhmmss(t.duration), hhmmss(t.downTime), Math.round(t.downDistance),
    (t.availTime * 100).toFixed(2) + "%", (t.availDistance * 100).toFixed(2) + "%",
    join(unique(modeChanges.map(f => f.station))), join(modeChanges.map(f => f.startTime)), join(modeChanges.map(f => f.abs)),
    join(unique(brakes.map(f => f.to))), join(brakes.map(f => f.abs))];
}

function analyse(records) {
  const dates = new Set(records.map(r => r.date));
  const timeLabel = r => (dates.size > 1 ? r.date + " " + r.time : r.time);
  records.sort((a, b) => {
    const x = String(a.loco).trim();
    const y = String(b.loco).trim();
    return x !== y ? x.localeCompare(y) : a.secs - b.secs;
  });

  const groups = new Map();
  for (const r of records) {
    const loco = String(r.loco).trim();
    const dir = String(r.dir).trim();
    if (!loco || loco === "-" || !dir || dir === "-") continue;
    const key = loco + ":::" + dir;
    let group = groups.get(key);
    if (!group) groups.set(key, (group = { loco, dir, rows: [] }));
    group.rows.push(r);
  }

  const trails = [];
  const failures = [];
  for (const { loco, dir, rows } of groups.values()) {
    const own = splitTrails(rows).map(t => summariseTrail(trimTrail(t), loco, dir, timeLabel));
    const ownFailures = findFailures(rows, loco, dir, timeLabel);
    for (const t of own) {
      t.summary = availabilityRow(t, loco, dir, ownFailures);
      trails.push(t);
    }
    for (const f of ownFailures) failures.push(f);
  }
  failures.sort((a, b) => String(a.loco).localeCompare(String(b.loco)) || String(a.cells[5]).localeCompare(String(b.cells[5])));
  return { trails, failures };
}

/* ---------- Report sheets ---------- */

const SUMMARY_SHEET = "Availability Report";
const AVAIL_SHEET = "Operational Availability";
const FAIL_SHEET = "Mode Transitions & Failures";

const COLUMNS = {
  [SUMMARY_SHEET]: ["Date", "Train No", "Loco ID", "Direction", "From", "Start Time", "Start Chainage", "To", "End Time",
    "End Chainage", "Total distance traveled", "Run Duration", "Down time", "Down distance in Meter",
    "Operational Availability as per time", "Operational Availability as per Distance", "Mode change STATION",
    "Mode change TIME", "Mode change Abs. Location", "Type of Brake",
    "Brake intervention Abs. Location"],
  [AVAIL_SHEET]: ["Loco Id", "Direction", "Station", "Start/End Abs Loc", "Start/End Time", "Down Time", "Down Distance",
    "Net Trail Duration", "Net Trail Distance", "% Op Availability (Time)", "% Op Availability (Distance)"],
  [FAIL_SHEET]: ["Type", "Date", "Loco Id", "Direction", "Mode change", "Mode Change/End Time", "Duration (s)", "Station",
    "From/To Abs Loc", "RFID", "TIN"]
};
/* "All" shows the Operational Availability rows. */
const columnsOf = sheet => COLUMNS[sheet] || COLUMNS[AVAIL_SHEET];

/* A table row is { date, time, sheet, cells }. */
function buildSheets(records) {
  const { trails, failures } = analyse(records);
  const row = (src, sheet, cells) => ({ date: src.date, time: src.time, sheet, cells });
  return {
    summary: trails.map(t => row(t, SUMMARY_SHEET, t.summary)),
    avail: trails.map(t => row(t, AVAIL_SHEET, t.cells)),
    failures: failures.map(f => row(f, FAIL_SHEET, f.cells))
  };
}

/* ---------- User interface ---------- */

function startUI() {
  const $ = id => document.getElementById(id);
  const esc = v => String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

  const REPORT_NAME = "OP Summary";
  const LOG_PREFIX = "LOCO_POS";
  const MAX_ROWS = 2500000;
  const MAX_XLSX_ROWS = 200000;

  let config = { rows: 200, saveTitle: "", printTitle: "", freeze: 0 };
  const state = { rows: [], sheets: new Map(), sheet: "All", page: 1, hidden: {}, colf: {}, sort: {}, view: null, dist: null, chk: new Set() };
  let logFiles = [];
  let busy = false;
  let liveDir = null; // folder handle from "Live folder…", re-read before every automatic send

  const status = text => { $("status").textContent = text; };

  function loader(show, text) {
    const el = $("loader");
    if (!el) return;
    if (show) el.querySelector(".ltxt").textContent = text || "Working…";
    el.style.display = show ? "flex" : "none";
  }
  const withLoader = (text, task) => {
    loader(true, text);
    return Promise.resolve().then(task).finally(() => loader(false));
  };

  /* ----- files and database ----- */

  const prefixOf = name => name.replace(/\.bin$/i, "").replace(/[_-]?\d{4}-\d{2}-\d{2}.*$/, "").toUpperCase();
  const withSeconds = v => ((v || "").length === 16 ? v + ":00" : v || "");

  function filesInRange(from, to) {
    const first = from.slice(0, 10);
    const last = to.slice(0, 10);
    return logFiles
      .filter(f => f.pre === LOG_PREFIX && (!f.day || ((!first || f.day >= first) && (!last || f.day <= last))))
      .sort((a, b) => (a.day + a.name).localeCompare(b.day + b.name));
  }
  const currentRange = () => [withSeconds($("from").value), withSeconds($("to").value)];

  function renderTab() {
    const tab = document.createElement("button");
    tab.textContent = REPORT_NAME;
    tab.className = "on";
    const count = filesInRange(...currentRange()).length;
    if (count) {
      const small = document.createElement("small");
      small.textContent = count + (count > 1 ? " files" : " file");
      tab.appendChild(small);
    }
    $("tabs").replaceChildren(tab);
  }

  function fillStations(extraIds) {
    const selected = $("stn").value;
    const ids = new Set(Object.keys(STATIONS).map(Number));
    for (const id of extraIds || []) ids.add(id);
    $("stn").innerHTML = "<option value=\"\">All</option>" + [...ids].sort((a, b) => a - b)
      .map(id => "<option value=\"" + id + "\">" + esc(stationCode(id)) + " (" + id + ")</option>").join("");
    $("stn").value = selected;
  }

  function clearResults() {
    state.rows = [];
    state.sheets = new Map();
    state.view = null;
    state.dist = null;
    state.chk = new Set();
  }

  function dayOf(parts, name) {
    const folder = parts.find(p => /^\d{4}-\d{2}-\d{2}$/.test(p));
    if (folder) return folder;
    const m = /(\d{4}-\d{2}-\d{2})/.exec(name);
    return m ? m[1] : "";
  }

  function filesChanged(rootName) {
    const days = [...new Set(logFiles.map(f => f.day).filter(Boolean))].sort();
    $("day").innerHTML = "<option value=\"\">Pick day…</option>" + days.slice().reverse().map(d => "<option>" + d + "</option>").join("");
    if (days.length) {
      const newest = days[days.length - 1];
      $("from").value = newest + "T00:00:00";
      $("to").value = newest + "T23:59:59";
    }
    $("loaded").textContent = (rootName || "Log") + ": " + logFiles.length.toLocaleString() + " files" +
      (days.length ? ", " + days.length + " day" + (days.length > 1 ? "s" : "") + " (" + days[0] + " … " + days[days.length - 1] + ")" : "");
    status("Log folder indexed. Pick the date range and press Generate.");
    clearResults();
    renderTab();
    fillStations();
    render();
  }

  function addFolder(list) {
    const bins = Array.from(list).filter(f => /\.bin$/i.test(f.name));
    if (!bins.length) {
      status("No .bin files found in that folder.");
      return;
    }
    const root = (bins[0].webkitRelativePath || "").split("/")[0] || "selected files";
    liveDir = null;
    logFiles = logFiles.filter(f => f.root !== root);
    for (const file of bins) {
      const path = file.webkitRelativePath || file.name;
      logFiles.push({ name: file.name, file, day: dayOf(path.split("/"), file.name), pre: prefixOf(file.name), root });
    }
    filesChanged(root);
  }

  async function openLiveFolder() {
    if (!window.showDirectoryPicker) {
      status("Live folder needs Chrome or Edge (File System Access). Use Log folder… on a copied folder instead.");
      return;
    }
    let dir;
    try {
      dir = await window.showDirectoryPicker({ mode: "read" });
    } catch (e) {
      status(e && e.name === "AbortError" ? "Live folder cancelled." : "Live folder is blocked here (" + ((e && e.name) || "error") + "). Open the tool in its own browser tab, or copy the folder and use Log folder….");
      return;
    }
    status("indexing " + dir.name + "…");
    let found;
    try {
      found = await scanFolder(dir);
    } catch (e) {
      status("Could not read that folder: " + ((e && e.name) || "error"));
      return;
    }
    if (!found.length) {
      status("No .bin files found in that folder.");
      return;
    }
    liveDir = dir;
    logFiles = logFiles.filter(f => f.root !== dir.name).concat(found);
    filesChanged(dir.name);
  }

  async function scanFolder(dir) {
    const found = [];
    async function walk(handle, path, depth) {
      for await (const [name, entry] of handle.entries()) {
        if (entry.kind === "directory") {
          if (depth < 4) await walk(entry, path.concat(name), depth + 1);
        } else if (/\.bin$/i.test(name)) {
          found.push({ name, file: null, handle: entry, day: dayOf(path, name), pre: prefixOf(name), root: dir.name });
        }
      }
    }
    await walk(dir, [], 0);
    return found;
  }

  async function loadDatabase(bytes, fileName) {
    status("Reading database…");
    await sleep(20);
    try {
      const { stations, count } = readStations(new MDBReader(MDBBuffer.from(bytes)));
      if (!count) {
        status("That database has no Stations table.");
        return false;
      }
      setStations(stations);
      const info = count + " stations";
      $("dbname").textContent = "Database: " + fileName;
      $("dbname").title = info;
      clearResults();
      fillStations();
      render();
      renderTab();
      status("Database loaded: " + info + ". Press Generate to apply it.");
      return true;
    } catch (e) {
      status("Could not read database: " + e.message);
      return false;
    }
  }
  const openDatabaseFile = file => withLoader("Reading database…", async () => loadDatabase(new Uint8Array(await file.arrayBuffer()), file.name));

  /* Reads in 4 MB slices: fallback for files arrayBuffer() cannot read. */
  function readInSlices(file) {
    return new Promise((resolve, reject) => {
      const STEP = 4194304;
      const parts = [];
      let offset = 0;
      const reader = new FileReader();
      const next = () => reader.readAsArrayBuffer(file.slice(offset, offset + STEP));
      reader.onerror = () => reject(reader.error || new Error("read error"));
      reader.onload = () => {
        parts.push(new Uint8Array(reader.result));
        offset += STEP;
        if (offset < file.size) {
          next();
          return;
        }
        const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
        let at = 0;
        for (const p of parts) {
          all.set(p, at);
          at += p.length;
        }
        resolve(all);
      };
      if (!file.size) resolve(new Uint8Array(0));
      else next();
    });
  }

  async function readLog(entry) {
    let error;
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        const file = entry.handle ? await entry.handle.getFile() : entry.file;
        try {
          return new Uint8Array(await file.arrayBuffer());
        } catch (e) {
          error = e;
          return await readInSlices(file);
        }
      } catch (e) {
        error = e;
        await sleep((attempt + 1) * 250);
      }
    }
    throw new Error((error && (error.name || "") + " " + (error.message || "")).trim() || "unreadable");
  }

  /* ----- generate ----- */

  const unreadNote = list => list.length ? " — " + list.length + " file(s) could not be read (" + list.slice(0, 3).join(", ") + (list.length > 3 ? "…" : "") + "). The browser lost access to the file (still being written by the logger, locked, moved or renamed since the folder was picked). Copy the day folder to a fixed location (e.g. Desktop), then pick it again with Log folder…" : "";

  const report = text => status(REPORT_NAME + ": " + text);

  /* Loco Regular records of the given files, inside the time range and station filter. */
  async function readRecords(files, from, to, stationId, progress) {
    const records = [];
    const seen = new Set();
    const ids = new Set();
    const unread = [];
    let limited = false;
    for (let n = 0; n < files.length && !limited; n++) {
      progress("reading " + (n + 1) + "/" + files.length + ": " + files[n].name);
      await sleep(0);
      let buf;
      try {
        buf = await readLog(files[n]);
      } catch (e) {
        unread.push(files[n].name + " [" + ((e && e.message) || "read error") + "]");
        continue;
      }
      for (const frame of decodeFrames(buf)) {
        const stamp = frame.date + "T" + frame.time;
        if (frame.type !== LOCO_POSITION || (stationId && frame.id != stationId) || (from && stamp < from) || (to && stamp > to)) continue;
        ids.add(frame.id);
        const loco = decodeLocoRegular(buf, frame);
        if (!loco) continue;
        const key = frame.date + frame.time + "|" + loco.loco + "|" + frame.seq;
        if (seen.has(key)) continue;
        seen.add(key);
        records.push(Object.assign(loco, {
          date: frame.date,
          time: frame.time,
          secs: Date.parse(stamp + "Z") / 1000,
          stn: stationCode(frame.id)
        }));
      }
      limited = records.length >= MAX_ROWS;
    }
    return { records, ids, unread, limited };
  }

  async function runReport() {
    const [from, to] = currentRange();
    const stationId = $("stn").value;
    const started = performance.now();
    const files = filesInRange(from, to);
    if (!files.length) {
      report("no log files in the selected date range.");
      return;
    }
    const { records, ids, unread, limited } = await readRecords(files, from, to, stationId, report);
    if (!records.length && unread.length) {
      report("nothing generated, earlier results kept" + unreadNote(unread));
      return;
    }
    report("building OP summary…");
    await sleep(0);
    const input = records.length;
    const result = buildSheets(records);
    state.rows = result.avail;
    state.sheets = new Map([[SUMMARY_SHEET, result.summary], [AVAIL_SHEET, result.avail], [FAIL_SHEET, result.failures]]);
    state.sheet = SUMMARY_SHEET;
    state.page = 1;
    state.colf = {};
    state.sort = {};
    state.view = null;
    state.dist = null;
    state.chk = new Set();
    fillStations([...ids]);
    report(result.avail.length.toLocaleString() + " rows in " + ((performance.now() - started) / 1000).toFixed(1) + " s" +
      (limited ? " — row limit reached, narrow the date range" : "") + " — files read " + files.length +
      ", loco rows " + input.toLocaleString() + ", missions " + result.avail.length + ", failure events " + result.failures.length +
      unreadNote(unread));
    renderTab();
    render();
  }

  async function generate() {
    if (!logFiles.length) {
      status("Select the log folder first.");
      return;
    }
    if (!DB_LOADED) {
      status("Load the section database (.mdb) first.");
      return;
    }
    if (busy) {
      status(REPORT_NAME + " is still being generated — it will finish by itself; run it again after that.");
      return;
    }
    busy = true;
    try {
      await runReport();
    } catch (e) {
      console.error(e);
      report("stopped — " + ((e && e.message) || e));
    } finally {
      busy = false;
    }
  }

  /* ----- automatic send to Google Sheets ----- */

  // Minutes between sends, as typed by the user (1 to 1440, otherwise 20).
  const sendMinutes = () => {
    const m = Math.round(Number($("gsEvery").value));
    return m >= 1 && m <= 1440 ? m : 20;
  };
  let nextSend = 0; // 0 = stopped
  let sending = false;
  let stopAsked = false;
  let lastDay = "";

  const sheetStatus = text => { $("gsStatus").textContent = text; };
  const clock = ms => new Date(ms).toTimeString().slice(0, 5);

  /* ----- what can be sent: [id, label, default column, number format, value, header colour, header text] ----- */

  const lines = list => list.join("\n");
  const BLUE = "#4a86e8", TEAL = "#d0e0e3", PINK = "#ead1dc", SKY = "#a4c2f4", ROSE = "#d5a6bd", GREEN = "#6aa84f", GREY = "#d9d9d9";

  /* Consecutive mode changes at one station read as one chain: BIM(FS-LS-SR) */
  function modeChains(failures) {
    const chains = [];
    for (const f of failures.filter(x => x.type === "Mode Change")) {
      const last = chains[chains.length - 1];
      if (last && last.station === f.station && last.end === f.from) {
        last.modes.push(f.mode);
        last.end = f.mode;
      } else {
        const from = f.from === "Start of Log" ? "" : f.from; // not wanted in the sheet
        chains.push({ station: f.station, abs: f.abs, end: f.mode, modes: from ? [from, f.mode] : [f.mode] });
      }
    }
    return chains;
  }

  const cellsAsFields = (sheet, formats, values) => COLUMNS[sheet].map((name, i) =>
    ["c" + i, name, i + 1, formats[name] || "@", x => values(x)[i], GREY]);

  const REPORTS = {
    avail: {
      name: SUMMARY_SHEET,
      tab: "{month}",
      fields: [
        ["date", "Date", 1, "date", null, BLUE],
        ["loco", "Loco ID", 2, "0", x => x.t.loco, TEAL],
        ["dir", "Direction", 3, "@", x => x.dir, PINK],
        ["from", "From", 4, "@", x => x.t.startStation, PINK],
        ["stime", "Start Time", 5, "hh:mm:ss", x => x.t.startTime, PINK],
        ["sch", "Start Chainage", 6, "0", x => x.t.summary[6], PINK],
        ["to", "To", 7, "@", x => x.t.endStation, PINK],
        ["etime", "End Time", 8, "hh:mm:ss", x => x.t.endTime, PINK],
        ["ech", "End Chainage", 9, "0", x => x.t.summary[9], PINK],
        ["mloc", "Mode change Location", 10, "@", x => lines(x.chains.map(c => c.station + "(" + c.modes.join("-") + ")")), SKY],
        ["mabs", "Mode change Abs. Location", 11, "@", x => lines(x.chains.map(c => c.abs)), SKY],
        ["bstn", "Brake: Station", 16, "@", x => (x.brake ? x.brake.station : ""), GREEN, "Brake intervention Station and Reason"],
        ["btype", "Brake: Type", 17, "@", x => (x.brake ? x.brake.to : ""), GREEN, "Type of Brake"],
        ["babs", "Brake: Abs. Location", 18, "@", x => (x.brake ? x.brake.abs : ""), GREEN, "Brake intervention Abs. Location"],
        ["train", "Train No", 0, "0", x => x.t.tin, GREY],
        ["mtime", "Mode change Time", 0, "@", x => lines(x.t.summary[17].split(", ")), GREY],
        ["km", "Total distance traveled (km)", 0, "0.000", x => x.t.summary[10], GREY],
        ["run", "Run Duration", 0, "[hh]:mm:ss", x => x.t.summary[11], GREY],
        ["down", "Down time", 0, "[hh]:mm:ss", x => x.t.summary[12], GREY],
        ["downm", "Down distance in Meter", 0, "0", x => x.t.summary[13], GREY],
        ["pct", "Operational Availability as per time", 0, "0.00%", x => x.t.summary[14], GREY],
        ["pcd", "Operational Availability as per Distance", 0, "0.00%", x => x.t.summary[15], GREY]
      ],
      manual: [[12, "Brake intervention Station and Reason", ROSE], [13, "Type of Brake", ROSE],
        [14, "Brake intervention Abs. Location", ROSE], [15, "No of Undesirable Brake", ROSE]]
    }
  };

  /* ----- column setter ----- */

  const columnName = n => (n > 26 ? String.fromCharCode(64 + Math.floor((n - 1) / 26)) : "") + String.fromCharCode(65 + ((n - 1) % 26));
  let setup = { dirs: { Nominal: "DN", Reverse: "UP" }, tabs: {}, cols: {} };
  try {
    setup = Object.assign(setup, JSON.parse(localStorage.getItem("kd_map") || "{}"));
  } catch (e) {}

  const columnOf = (report, field) => {
    const own = setup.cols[report] || {};
    return own[field[0]] !== undefined ? own[field[0]] : field[2];
  };
  const tabOf = report => setup.tabs[report] || REPORTS[report].tab;

  function fillSetter(defaults) {
    const report = $("mapReport").value;
    $("mapTab").value = defaults ? REPORTS[report].tab : tabOf(report);
    $("mapRows").innerHTML = REPORTS[report].fields.map(f => {
      const chosen = defaults ? f[2] : columnOf(report, f);
      let options = "<option value=\"0\">— not sent —</option>";
      for (let n = 1; n <= 40; n++) options += "<option value=\"" + n + "\"" + (n === chosen ? " selected" : "") + ">" + columnName(n) + "</option>";
      return "<label for=\"map_" + f[0] + "\">" + esc(f[1]) + "</label><select id=\"map_" + f[0] + "\" data-f=\"" + f[0] + "\">" + options + "</select>";
    }).join("");
    $("mapError").textContent = "";
  }

  function openSetter() {
    $("mapNominal").value = setup.dirs.Nominal;
    $("mapReverse").value = setup.dirs.Reverse;
    fillSetter(false);
    $("dlgMap").showModal();
  }

  /* Saves the report shown in the setter. Returns false if two fields share a column. */
  function saveSetter() {
    const report = $("mapReport").value;
    const cols = {};
    const used = new Map();
    for (const select of document.querySelectorAll("#mapRows select")) {
      const n = +select.value;
      const field = REPORTS[report].fields.find(f => f[0] === select.dataset.f);
      cols[field[0]] = n;
      if (!n) continue;
      if (used.has(n)) {
        $("mapError").textContent = "Column " + columnName(n) + " is chosen twice: " + used.get(n) + " and " + field[1] + ".";
        return false;
      }
      used.set(n, field[1]);
    }
    if (!REPORTS[report].fields.some(f => cols[f[0]] && !["date", "loco", "dir", "c2", "c3"].includes(f[0]))) {
      $("mapError").textContent = "Choose a column for at least one value besides date, loco and direction.";
      return false;
    }
    setup.cols[report] = cols;
    setup.tabs[report] = $("mapTab").value.trim();
    setup.dirs = { Nominal: $("mapNominal").value.trim() || "Nominal", Reverse: $("mapReverse").value.trim() || "Reverse" };
    try {
      localStorage.setItem("kd_map", JSON.stringify(setup));
    } catch (e) {}
    $("mapError").textContent = "Saved.";
    return true;
  }

  /* ----- building and posting ----- */

  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  /* Each computer reads one section. It sends that section's trails; the sheet
     script joins the trails of one loco that run on from section to section. */
  const VISIT_GAP = 1200; // seconds without data = the loco left this section

  /* The day's trails, one visit to the section at a time. */
  function sectionSegments(records) {
    const locos = new Map();
    for (const r of records) {
      const loco = String(r.loco).trim();
      if (!locos.has(loco)) locos.set(loco, []);
      locos.get(loco).push(r);
    }
    const segments = [];
    for (const own of locos.values()) {
      own.sort((a, b) => a.secs - b.secs);
      let start = 0;
      for (let i = 1; i <= own.length; i++) {
        if (i < own.length && own[i].secs - own[i - 1].secs <= VISIT_GAP) continue;
        addVisit(own.slice(start, i), segments);
        start = i;
      }
    }
    return segments.sort((a, b) => a.s0 - b.s0);
  }

  function addVisit(rows, segments) {
    const analysis = analyse(rows.slice());
    const trails = analysis.trails.slice().sort((a, b) => a.s0 - b.s0);
    if (!trails.length) return;
    const located = rows.filter(r => parseFloat(r.abs) > 0);
    const final = trails.reduce((a, b) => (b.s1 > a.s1 ? b : a));
    for (const t of trails) {
      const own = analysis.failures.filter(f => f.loco === t.loco && f.dir === t.dir && f.secs >= t.s0 && f.secs <= t.s1);
      const x = { t, dir: setup.dirs[t.dir] || t.dir, chains: modeChains(own), brake: null };
      const value = (field, data) => {
        const v = field[4](data);
        return v === "-" || v == null ? "" : v;
      };
      const values = {};
      const brakeValues = brake => {
        const out = {};
        for (const field of REPORTS.avail.fields.filter(f => BRAKE_FIELDS.includes(f[0]))) out[field[0]] = value(field, Object.assign({}, x, { brake }));
        return out;
      };
      for (const field of REPORTS.avail.fields) {
        if (field[0] !== "date" && !BRAKE_FIELDS.includes(field[0])) values[field[0]] = value(field, x);
      }
      // where the loco was first and last heard, used to match the next section
      const first = t === trails[0] && located[0];
      const last = t === final && located[located.length - 1];
      segments.push({
        id: t.loco + "|" + t.s0, loco: t.loco, rawDir: t.dir, s0: t.s0, s1: t.s1,
        seen0: first ? first.secs : t.s0, abs0: first ? parseFloat(first.abs) : t.firstAbs,
        seen1: last ? last.secs : t.s1, abs1: last ? parseFloat(last.abs) : t.lastAbs,
        dist: t.total, down: t.downTime, downm: t.downDistance, values,
        brakes: own.filter(f => f.type === "Brake Application").map(brakeValues)
      });
    }
  }

  const BRAKE_FIELDS = ["bstn", "btype", "babs"];

  function payloadFor(day, segments) {
    const def = REPORTS.avail;
    const columns = def.fields.map(f => ({ id: f[0], c: columnOf("avail", f), name: f[6] || f[1], color: f[5], format: f[3] })).filter(m => m.c);
    const manual = def.manual.filter(([c]) => !columns.some(m => m.c === c)).map(([c, name, color]) => ({ c, name, color }));
    return { section: $("gsSection").value, date: day, tab: tabOf("avail"), columns, manual, segments };
  }

  function sheetTarget() {
    const url = $("gsUrl").value.trim();
    const key = $("gsKey").value.trim();
    const reports = Object.keys(REPORTS);
    if (!/^https:\/\/script\.google\.com\/.+\/exec$/.test(url)) throw new Error("paste the Web app URL (starts https://script.google.com/ and ends /exec)");
    if (!$("gsSection").value) throw new Error("choose which Section (A, B or C) this computer reads");
    if (!key) throw new Error("enter the same key as in the sheet script");
    if (!reports.length) throw new Error("tick at least one report to send");
    if (!DB_LOADED) throw new Error("load the section database (.mdb) first");
    if (!logFiles.length) throw new Error("select the log folder first");
    return { url, key, reports };
  }

  async function post(target, payload) {
    const response = await fetch(target.url, {
      method: "POST",
      headers: { "Content-Type": "text/plain;charset=utf-8" }, // avoids a CORS preflight
      body: JSON.stringify(Object.assign({ key: target.key }, payload))
    });
    const reply = await response.json().catch(() => null);
    if (reply && ((reply.ok && reply.version !== 3) || reply.error === "no rows" || reply.error === "nothing to write")) throw new Error("the sheet still has the old script — paste the new one and deploy a New version");
    if (!reply || !reply.ok) throw new Error("the sheet did not accept the data: " + ((reply && reply.error) || "check the deployment access is \"Anyone\""));
    return reply;
  }

  /* Sends one day of every ticked report, without touching what is on screen. */
  async function sendDay(target, day) {
    const from = day + "T00:00:00";
    const to = day + "T23:59:59";
    const files = filesInRange(from, to);
    const { records, unread, limited } = await readRecords(files, from, to, $("stn").value, sheetStatus);
    // never replace a complete day in the sheet with a partial one
    if (unread.length) throw new Error(unread.length + " file(s) could not be read, so " + day + " was not sent" + unreadNote(unread));
    if (limited) throw new Error("row limit reached for " + day + ", so it was not sent");
    const segments = sectionSegments(records);
    if (!segments.length || stopAsked) return [];
    sheetStatus("sending Section " + $("gsSection").value + "…");
    const reply = await post(target, payloadFor(day, segments));
    return ["Section " + $("gsSection").value + ": " + segments.length + " trail(s); runs joined across sections: " + reply.joined];
  }

  async function sendToSheet() {
    if (sending || busy) return false; // the timer tries again shortly
    sending = busy = true;
    stopAsked = false;
    try {
      const target = sheetTarget();
      if (liveDir) {
        const found = await scanFolder(liveDir); // picks up new files and new day folders
        logFiles = logFiles.filter(f => f.root !== liveDir.name).concat(found);
        renderTab();
      }
      const days = [...new Set(filesInRange("", "").map(f => f.day).filter(Boolean))].sort();
      if (!days.length) throw new Error("no dated LOCO_POS files found");
      const day = days[days.length - 1];
      // after midnight, send the previous day once more so its last minutes are not lost
      if (lastDay && lastDay !== day && days.includes(lastDay)) await sendDay(target, lastDay);
      const done = await sendDay(target, day);
      lastDay = day;
      sheetStatus((stopAsked ? "Stopped. " : "") + (done.length ? "Sent for " + day + " at " + clock(Date.now()) + ": " + done.join(", ") : "Nothing sent for " + day) +
        (liveDir ? "" : " — use Live folder… to pick up new log data"));
    } catch (e) {
      console.error(e);
      sheetStatus("Not sent at " + clock(Date.now()) + ": " + (e && e.message === "Failed to fetch" ? "no connection to Google, or the deployment access is not \"Anyone\"" : (e && e.message) || e));
    } finally {
      sending = busy = false;
    }
    if (nextSend) $("gsStatus").textContent += " · next at " + clock(nextSend);
    return true;
  }

  function autoTick() {
    if (!nextSend || Date.now() < nextSend || sending || busy) return;
    nextSend = Date.now() + sendMinutes() * 60000;
    sendToSheet();
  }

  function showRunning() {
    $("gsStart").disabled = !!nextSend;
    $("gsStop").disabled = !nextSend;
    $("gsStart").textContent = nextSend ? "● Running" : "▶ Start";
  }

  function startSending() {
    try {
      sheetTarget();
      if (!liveDir) throw new Error("pick the log folder with Live folder… so new data can be read");
    } catch (e) {
      sheetStatus("Cannot start: " + e.message);
      return;
    }
    nextSend = Date.now();
    showRunning();
    autoTick();
  }

  function stopSending() {
    nextSend = 0;
    stopAsked = true;
    showRunning();
    sheetStatus("Stopped. Nothing more will be sent until you press Start.");
  }

  function saveTarget() {
    try {
      localStorage.setItem("kd_sheet", JSON.stringify({ url: $("gsUrl").value.trim(), key: $("gsKey").value.trim(), every: sendMinutes(), section: $("gsSection").value }));
    } catch (e) {}
  }
  try {
    const saved = JSON.parse(localStorage.getItem("kd_sheet") || "{}");
    $("gsUrl").value = saved.url || "";
    $("gsKey").value = saved.key || "";
    $("gsEvery").value = saved.every || 20;
    $("gsSection").value = saved.section || "";
  } catch (e) {}

  /* ----- table ----- */

  const sheetRows = (name = state.sheet) => (name === "All" ? state.rows : state.sheets.get(name) || []);
  const visibleColumns = (sheet = state.sheet) => {
    const hidden = state.hidden[sheet] || {};
    const cols = columnsOf(sheet);
    return cols.map((c, i) => i).filter(i => !hidden[cols[i]]);
  };

  function sortRows(rows, { col, dir }) {
    // dd/mm/yy sorts as yymmdd
    const sortable = v => {
      const m = /^(\d{2})\/(\d{2})\/(\d{2})(.*)$/.exec(v);
      return m ? m[3] + m[2] + m[1] + m[4] : v;
    };
    const sign = dir === "desc" ? -1 : 1;
    return rows.map(r => {
      const text = String(r.cells[col] == null ? "" : r.cells[col]).trim();
      return { r, v: sortable(text), n: /^-?\d+(\.\d+)?%?$/.test(text) ? parseFloat(text) : NaN };
    }).sort((a, b) => {
      let c;
      if (!isNaN(a.n) && !isNaN(b.n)) c = a.n - b.n;
      else if (a.v === "" || b.v === "") c = a.v === b.v ? 0 : (a.v === "" ? 1 : -1) * sign;
      else c = a.v.localeCompare(b.v, undefined, { numeric: true });
      return c * sign;
    }).map(x => x.r);
  }

  function filteredRows() {
    let rows = sheetRows();
    const query = $("q").value.trim().toLowerCase();
    const filters = Object.entries(state.colf).filter(([, set]) => set);
    if (query || filters.length) {
      rows = rows.filter(r =>
        (!query || (JSON.stringify(r.cells) + " " + r.sheet).toLowerCase().includes(query)) &&
        filters.every(([col, set]) => set.has(String(r.cells[col]))));
    }
    const sort = state.sort[state.sheet];
    return sort ? sortRows(rows.slice(), sort) : rows;
  }

  /* Colours the availability percentages. */
  function cellStyle(column, value) {
    if (column.indexOf("% Op Availability") !== 0 && column.indexOf("Operational Availability as per") !== 0) return "";
    const pct = parseFloat(value) || 0;
    return " style=\"font-weight:700;color:var(" + (pct >= 95 ? "--ok" : pct >= 80 ? "--warn" : "--bad") + ")\"";
  }

  const FILTER_ICON = "<svg viewBox=\"0 0 16 16\" width=\"12\" height=\"12\" aria-hidden=\"true\"><path d=\"M1.5 2h13l-5 6v5l-3 1.5V8z\" fill=\"currentColor\"/></svg>";
  let selection = null;
  let dragging = false;
  let pageRows = [];

  function render() {
    closePopup();
    selection = null;
    const hasRows = state.rows.length > 0;
    const option = (name, n) => "<option value=\"" + esc(name) + "\">" + esc(name) + " (" + n.toLocaleString() + ")</option>";
    $("sheetSel").innerHTML = !hasRows ? "<option>-</option>" : option("All", state.rows.length) +
      [...state.sheets.entries()].sort((a, b) => b[1].length - a[1].length).map(([name, rows]) => option(name, rows.length)).join("");
    if (!hasRows) {
      $("hd").innerHTML = "";
      $("bd").innerHTML = "";
      $("empty").style.display = "block";
      $("empty").textContent = logFiles.length ? "Press Generate to build the " + REPORT_NAME + " report." : "Select the log folder (KAVACH_NMS_LOG) and the section database to begin.";
      $("pinfo").textContent = "";
      $("range").textContent = "- To -";
      $("pgNo").value = 1;
      $("pgTot").textContent = "-";
      return;
    }
    $("sheetSel").value = state.sheet;
    $("empty").style.display = "none";

    const columns = columnsOf(state.sheet);
    const rows = filteredRows();
    state.view = rows;
    const pages = Math.max(1, Math.ceil(rows.length / config.rows));
    state.page = Math.min(state.page, pages);
    const offset = (state.page - 1) * config.rows;
    pageRows = rows.slice(offset, offset + config.rows);
    const visible = visibleColumns();
    const checkable = state.sheet === SUMMARY_SHEET;
    const sort = state.sort[state.sheet];
    const frozen = i => (i < config.freeze ? "fz" : "");

    $("hd").innerHTML = "<tr>" +
      (checkable ? "<th class=\"ck\"><input type=\"checkbox\" id=\"rkAll\" title=\"Select / unselect every row of this report\"" + (rows.length && rows.every(r => state.chk.has(r)) ? " checked" : "") + "></th>" : "") +
      visible.map((c, i) => "<th class=\"" + frozen(i) + "\"><span>" + esc(columns[c]) + (sort && sort.col === c ? (sort.dir === "desc" ? " ▼" : " ▲") : "") +
        "</span><button class=\"fb" + (state.colf[c] ? " on" : "") + "\" data-c=\"" + c + "\" title=\"Filter\">" + FILTER_ICON + "</button></th>").join("") +
      "</tr>";
    $("bd").innerHTML = pageRows.map((r, n) => "<tr>" +
      (checkable ? "<td class=\"ck\"><input type=\"checkbox\" class=\"rk\" data-i=\"" + n + "\"" + (state.chk.has(r) ? " checked" : "") + "></td>" : "") +
      visible.map((c, i) => "<td class=\"" + frozen(i) + "\"" + cellStyle(columns[c], r.cells[c]) + ">" + esc(r.cells[c]) + "</td>").join("") +
      "</tr>").join("");

    $("pgNo").value = state.page;
    $("pgNo").max = pages;
    $("pgTot").textContent = pages.toLocaleString();
    $("pinfo").textContent = rows.length.toLocaleString() + " rows" + (rows.length !== sheetRows().length ? " (filtered)" : "") +
      " · showing " + (rows.length ? offset + 1 : 0).toLocaleString() + "–" + (offset + pageRows.length).toLocaleString();
    const first = pageRows[0];
    const last = pageRows[pageRows.length - 1];
    $("range").textContent = first ? first.date + " " + first.time + "  To  " + last.date + " " + last.time : "- To -";
    document.querySelectorAll("#hd .fb").forEach(button => {
      button.onclick = e => {
        e.stopPropagation();
        openFilter(+button.dataset.c, button);
      };
    });
  }

  /* ----- column filter popup ----- */

  let popup = null;
  function closePopup() {
    if (popup) {
      popup.remove();
      popup = null;
    }
  }

  function distinctValues(col) {
    const key = state.sheet + "|" + col;
    state.dist = state.dist || {};
    if (!state.dist[key]) {
      state.dist[key] = [...new Set(sheetRows().map(r => String(r.cells[col])))].sort((a, b) =>
        a !== "" && b !== "" && !isNaN(+a) && !isNaN(+b) ? +a - +b : a.localeCompare(b));
    }
    return state.dist[key];
  }

  function openFilter(col, anchor) {
    closePopup();
    status("Reading column values…");
    setTimeout(() => {
      const values = distinctValues(col);
      const chosen = new Set(state.colf[col] || values);
      let search = "";
      let shown = [];
      const el = document.createElement("div");
      el.className = "fpop";
      el.innerHTML = "<div class=\"fr1 fsort\"><a data-a=\"asc\">▲ Sort A → Z</a><a data-a=\"desc\">▼ Sort Z → A</a><a data-a=\"nosort\">Clear sort</a></div><div class=\"fr1\"><a data-a=\"all\">Select All</a><a data-a=\"none\">Select None</a></div><div class=\"fsr\"><svg viewBox=\"0 0 16 16\" width=\"14\" height=\"14\"><circle cx=\"6.5\" cy=\"6.5\" r=\"4.5\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\"/><path d=\"M10 10l4.5 4.5\" stroke=\"currentColor\" stroke-width=\"1.8\"/></svg><input type=\"search\" placeholder=\"search\"></div><div class=\"fl\"></div><div class=\"fn2\"></div><div class=\"fr2\"><a data-a=\"ok\">Ok</a><a data-a=\"cancel\">Cancel</a></div>";
      document.body.appendChild(el);
      popup = el;
      const rect = anchor.getBoundingClientRect();
      el.style.left = Math.max(6, Math.min(rect.left, innerWidth - el.offsetWidth - 8)) + "px";
      el.style.top = Math.min(rect.bottom + 4, Math.max(6, innerHeight - el.offsetHeight - 8)) + "px";
      const listEl = el.querySelector(".fl");
      const noteEl = el.querySelector(".fn2");
      const matching = () => values.filter(v => !search || v.toLowerCase().includes(search.toLowerCase()));
      const draw = () => {
        const list = matching();
        shown = list.slice(0, 400);
        listEl.innerHTML = shown.map((v, i) => "<label><input type=\"checkbox\" data-i=\"" + i + "\" " + (chosen.has(v) ? "checked" : "") + "> " + esc(v === "" ? "(blank)" : v) + "</label>").join("");
        noteEl.textContent = list.length > shown.length ? "Showing " + shown.length + " of " + list.length.toLocaleString() + " - type to narrow" : values.length.toLocaleString() + " values";
      };
      draw();
      status("");
      listEl.onchange = e => {
        const i = e.target.dataset.i;
        if (i === undefined) return;
        if (e.target.checked) chosen.add(shown[+i]);
        else chosen.delete(shown[+i]);
      };
      el.querySelector("input[type=search]").oninput = e => {
        search = e.target.value;
        draw();
      };
      el.addEventListener("click", e => {
        const action = e.target.dataset && e.target.dataset.a;
        if (!action) return;
        if (action === "all" || action === "none") {
          for (const v of matching()) {
            if (action === "all") chosen.add(v);
            else chosen.delete(v);
          }
          draw();
          return;
        }
        if (action === "cancel") {
          closePopup();
          return;
        }
        if (action === "asc" || action === "desc") state.sort[state.sheet] = { col, dir: action };
        else if (action === "nosort") delete state.sort[state.sheet];
        else if (chosen.size === values.length) delete state.colf[col];
        else state.colf[col] = new Set(chosen);
        state.page = 1;
        render();
      });
      el.querySelector("input[type=search]").focus();
    }, 20);
  }

  /* ----- cell selection and copy ----- */

  function bounds() {
    const { a, b } = selection;
    return { r0: Math.min(a.r, b.r), r1: Math.max(a.r, b.r), c0: Math.min(a.c, b.c), c1: Math.max(a.c, b.c) };
  }

  function paintSelection() {
    const box = selection ? bounds() : { r0: -1, r1: -1, c0: -1, c1: -1 };
    [...$("bd").rows].forEach((row, r) => {
      [...row.cells].forEach((cell, c) => {
        if (!cell.classList.contains("ck")) cell.classList.toggle("sel", r >= box.r0 && r <= box.r1 && c >= box.c0 && c <= box.c1);
      });
    });
  }

  const cellAt = e => {
    const td = e.target.closest && e.target.closest("#bd td:not(.ck)");
    return td ? { r: td.parentNode.sectionRowIndex, c: td.cellIndex } : null;
  };
  const clean = v => String(v == null ? "" : v).replace(/[\t\r\n]+/g, " ");

  function selectedText() {
    if (!selection) return "";
    const rows = $("bd").rows;
    const { r0, r1, c0, c1 } = bounds();
    const lines = [];
    for (let r = r0; r <= r1 && r < rows.length; r++) {
      lines.push([...rows[r].cells].slice(c0, c1 + 1).filter(c => !c.classList.contains("ck")).map(c => clean(c.textContent)).join("\t"));
    }
    return lines.join("\r\n");
  }

  async function toClipboard(text, message) {
    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch (e) {}
    if (!ok) {
      try {
        const area = document.createElement("textarea");
        area.value = text;
        area.style.cssText = "position:fixed;left:-9999px;top:0";
        document.body.appendChild(area);
        area.select();
        ok = document.execCommand("copy");
        area.remove();
      } catch (e) {}
    }
    status(ok ? message : "Copy was blocked by the browser — select the cells and press Ctrl+C.");
  }

  function copyRows(rows, message) {
    const columns = columnsOf(state.sheet);
    const visible = visibleColumns();
    const lines = [visible.map(c => clean(columns[c])).join("\t")];
    for (const r of rows) lines.push(visible.map(c => clean(r.cells[c])).join("\t"));
    toClipboard(lines.join("\r\n"), message);
  }

  /* ----- export ----- */

  function download(blob, name) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 500);
  }

  const safeName = v => String(v).replace(/[^\w\- ]+/g, "_");
  const baseName = () => safeName(config.saveTitle || REPORT_NAME);

  function sheetData(sheet, rows) {
    const columns = columnsOf(sheet);
    const visible = visibleColumns(sheet);
    return { head: visible.map(c => columns[c]), data: rows.map(r => visible.map(c => r.cells[c])) };
  }

  function csv(head, data) {
    const quote = v => "\"" + String(v).replace(/"/g, "\"\"") + "\"";
    return ["\ufeff" + head.map(quote).join(",")].concat(data.map(row => row.map(quote).join(","))).join("\r\n");
  }

  function tabName(name, used) {
    const base = String(name).replace(/[\\\/\?\*\[\]:]/g, "_").trim().slice(0, 31) || "Report";
    let result = base;
    for (let n = 2; used.has(result.toLowerCase()); n++) result = base.slice(0, 31 - ("~" + n).length) + "~" + n;
    used.add(result.toLowerCase());
    return result;
  }

  const xlsxBlob = book => new Blob([XLSX.write(book, { bookType: "xlsx", type: "array" })], { type: "application/octet-stream" });

  function saveSheet() {
    const rows = state.view;
    if (!rows || !rows.length) {
      status("Nothing to save.");
      return;
    }
    const { head, data } = sheetData(state.sheet, rows);
    const name = baseName() + "_" + safeName(state.sheet);
    const saved = "Saved " + data.length.toLocaleString() + " rows (all pages, one sheet) — " + name;
    if (typeof XLSX !== "undefined" && data.length <= MAX_XLSX_ROWS) {
      try {
        const book = XLSX.utils.book_new();
        XLSX.utils.book_append_sheet(book, XLSX.utils.aoa_to_sheet([head, ...data]), tabName(state.sheet, new Set()));
        download(xlsxBlob(book), name + ".xlsx");
        status(saved + ".xlsx");
        return;
      } catch (e) {
        console.error(e);
      }
    }
    download(new Blob([csv(head, data)], { type: "text/csv" }), name + ".csv");
    status(saved + ".csv" + (typeof XLSX === "undefined" ? "" : " (too many rows for .xlsx)"));
  }

  /* Minimal uncompressed ZIP writer, used when a report is too big for .xlsx. */
  function zipStore(files) {
    const crcZip = data => {
      let c = 0xffffffff;
      for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 255] ^ (c >>> 8);
      return (c ^ -1) >>> 0;
    };
    const u16 = v => [v & 255, (v >> 8) & 255];
    const u32 = v => [v & 255, (v >> 8) & 255, (v >> 16) & 255, (v >>> 24) & 255];
    const now = new Date();
    const dosTime = (now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1);
    const dosDate = ((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate();
    const body = [];
    const directory = [];
    let offset = 0;
    for (const file of files) {
      const name = new TextEncoder().encode(file.name);
      const common = [...u16(dosTime), ...u16(dosDate), ...u32(crcZip(file.data)), ...u32(file.data.length), ...u32(file.data.length), ...u16(name.length)];
      const local = new Uint8Array([80, 75, 3, 4, 20, 0, 0, 8, 0, 0, ...common, 0, 0]);
      body.push(local, name, file.data);
      directory.push(new Uint8Array([80, 75, 1, 2, 20, 0, 20, 0, 0, 8, 0, 0, ...common, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...u32(offset)]), name);
      offset += local.length + name.length + file.data.length;
    }
    const size = directory.reduce((n, part) => n + part.length, 0);
    const end = new Uint8Array([80, 75, 5, 6, 0, 0, 0, 0, ...u16(files.length), ...u16(files.length), ...u32(size), ...u32(offset), 0, 0]);
    return new Blob([...body, ...directory, end], { type: "application/zip" });
  }

  function saveAll() {
    const sheets = [...state.sheets.entries()].sort((a, b) => b[1].length - a[1].length);
    if (!sheets.length) {
      status("Nothing to save.");
      return;
    }
    const total = sheets.reduce((n, [, rows]) => n + rows.length, 0);
    const name = baseName() + "_AllReports";
    const saved = "Saved all " + sheets.length + " reports (" + total.toLocaleString() + " rows)";
    if (typeof XLSX !== "undefined" && total <= MAX_XLSX_ROWS) {
      try {
        const book = XLSX.utils.book_new();
        const used = new Set();
        for (const [sheet, rows] of sheets) {
          const { head, data } = sheetData(sheet, rows);
          XLSX.utils.book_append_sheet(book, XLSX.utils.aoa_to_sheet([head, ...data]), tabName(sheet, used));
        }
        download(xlsxBlob(book), name + ".xlsx");
        status(saved + ", one sheet each — " + name + ".xlsx");
        return;
      } catch (e) {
        console.error(e);
      }
    }
    const files = sheets.map(([sheet, rows]) => {
      const { head, data } = sheetData(sheet, rows);
      return { name: safeName(sheet).trim() + ".csv", data: new TextEncoder().encode(csv(head, data)) };
    });
    download(zipStore(files), name + ".zip");
    status(saved + " as one .zip with a .csv per report — " + name + ".zip");
  }

  /* ----- settings ----- */

  function openSettings() {
    $("sRows").value = config.rows;
    $("sSave").value = config.saveTitle;
    $("sPrint").value = config.printTitle;
    $("sFreeze").value = config.freeze;
    const hidden = state.hidden[state.sheet] || {};
    $("sCols").innerHTML = state.rows.length
      ? columnsOf(state.sheet).map(c => "<label><input type=\"checkbox\" data-n=\"" + esc(c) + "\" " + (hidden[c] ? "" : "checked") + "> " + esc(c) + "</label>").join("")
      : "<p class=\"sub\">Generate a report to list its columns.</p>";
    $("dlgSet").showModal();
  }

  function saveSettings() {
    config.rows = Math.max(10, Math.min(5000, +$("sRows").value || 200));
    config.saveTitle = $("sSave").value;
    config.printTitle = $("sPrint").value;
    config.freeze = Math.max(0, Math.min(8, +$("sFreeze").value || 0));
    if (state.rows.length) {
      const hidden = {};
      document.querySelectorAll("#sCols input").forEach(box => {
        if (!box.checked) hidden[box.dataset.n] = 1;
      });
      state.hidden[state.sheet] = hidden;
    }
    try {
      localStorage.setItem("kd_cfg", JSON.stringify(config));
    } catch (e) {}
    $("dlgSet").close();
    render();
  }

  try {
    const saved = JSON.parse(localStorage.getItem("kd_cfg") || "{}");
    if (saved && saved.rows) config = Object.assign(config, saved);
  } catch (e) {}

  /* ----- events ----- */

  $("bd").addEventListener("mousedown", e => {
    const cell = !e.button && cellAt(e);
    if (!cell) return;
    if (e.shiftKey && selection) selection.b = cell;
    else selection = { a: cell, b: cell };
    dragging = true;
    paintSelection();
    e.preventDefault();
  });
  $("bd").addEventListener("mouseover", e => {
    const cell = dragging && selection && cellAt(e);
    if (cell && (cell.r !== selection.b.r || cell.c !== selection.b.c)) {
      selection.b = cell;
      paintSelection();
    }
  });
  document.addEventListener("mouseup", () => { dragging = false; });
  $("bd").addEventListener("dblclick", e => {
    const cell = cellAt(e);
    if (!cell) return;
    selection = { a: { r: cell.r, c: 0 }, b: { r: cell.r, c: $("bd").rows[cell.r].cells.length - 1 } };
    paintSelection();
  });
  $("hd").addEventListener("click", e => {
    if (e.target.closest(".fb")) return;
    const th = e.target.closest("th:not(.ck)");
    const count = $("bd").rows.length;
    if (!th || !count) return;
    selection = { a: { r: 0, c: th.cellIndex }, b: { r: count - 1, c: th.cellIndex } };
    paintSelection();
  });

  const typing = () => document.activeElement && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
  document.addEventListener("copy", e => {
    if (!selection || typing()) return;
    e.clipboardData.setData("text/plain", selectedText());
    e.preventDefault();
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") closePopup();
    if (typing()) return;
    const count = $("bd").rows.length;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a" && count) {
      selection = { a: { r: 0, c: 0 }, b: { r: count - 1, c: $("bd").rows[0].cells.length - 1 } };
      paintSelection();
      e.preventDefault();
    } else if (e.key === "Escape" && selection) {
      selection = null;
      paintSelection();
    }
  });
  document.addEventListener("mousedown", e => {
    if (popup && !popup.contains(e.target) && (!e.target.closest || !e.target.closest(".fb"))) closePopup();
  });

  $("bd").addEventListener("change", e => {
    if (!e.target.classList.contains("rk")) return;
    const row = pageRows[+e.target.dataset.i];
    if (!row) return;
    if (e.target.checked) state.chk.add(row);
    else state.chk.delete(row);
    const checked = state.view.filter(r => state.chk.has(r)).length;
    status(checked + " row(s) checked");
    if ($("rkAll")) $("rkAll").checked = !!state.view.length && checked === state.view.length;
  });
  $("hd").addEventListener("change", e => {
    if (e.target.id !== "rkAll") return;
    for (const r of state.view || []) {
      if (e.target.checked) state.chk.add(r);
      else state.chk.delete(r);
    }
    render();
  });

  $("bCopy").onclick = () => {
    if (!selection) {
      status("Select cells first: drag, Shift+click, double-click a row, or click a column title.");
      return;
    }
    const text = selectedText();
    toClipboard(text, "Copied " + (text ? text.split("\r\n").length : 0).toLocaleString() + " row(s) of selected cells.");
  };
  $("bCopyChk").onclick = () => {
    if (!state.view) {
      status("Tick the check boxes of the rows first.");
      return;
    }
    const rows = state.view.filter(r => state.chk.has(r));
    if (!rows.length) {
      status("No rows are checked — tick the check box of each row to copy.");
      return;
    }
    copyRows(rows, "Copied " + rows.length.toLocaleString() + " checked row(s) with headers.");
  };
  $("bCopyAll").onclick = () => {
    if (!state.rows.length || !state.view) {
      status("Nothing to copy — generate a report first.");
      return;
    }
    copyRows(state.view, "Copied " + state.view.length.toLocaleString() + " row(s) with headers.");
  };
  $("bSave").onclick = () => {
    if (!state.view) {
      status("Nothing to save.");
      return;
    }
    status("Saving…");
    setTimeout(saveSheet, 30);
  };
  $("bSaveAll").onclick = () => {
    if (!state.rows.length) {
      status("Nothing to save.");
      return;
    }
    status("Saving all reports…");
    setTimeout(saveAll, 30);
  };
  $("bPrint").onclick = () => {
    document.body.dataset.pt = config.printTitle || REPORT_NAME;
    window.print();
  };

  $("gsUrl").onchange = $("gsKey").onchange = $("gsSection").onchange = saveTarget;
  $("gsEvery").onchange = () => {
    $("gsEvery").value = sendMinutes();
    saveTarget();
    if (!nextSend) return;
    nextSend = Date.now() + sendMinutes() * 60000;
    sheetStatus("Now sending every " + sendMinutes() + " min · next at " + clock(nextSend));
  };
  $("gsStart").onclick = startSending;
  $("gsStop").onclick = stopSending;
  $("gsMap").onclick = openSetter;
  $("mapReport").onchange = () => fillSetter(false);
  $("mapReset").onclick = () => fillSetter(true);
  $("mapSave").onclick = saveSetter;
  $("mapClose").onclick = () => $("dlgMap").close();
  showRunning();
  $("gsNow").onclick = async () => {
    if (!(await sendToSheet())) sheetStatus("Busy generating — try again in a moment.");
  };
  setInterval(autoTick, 15000);

  $("btnGen").onclick = () => withLoader("Generating report…", generate);
  $("btnClr").onclick = () => {
    $("stn").value = "";
    $("q").value = "";
    state.colf = {};
    state.sheet = "All";
    state.page = 1;
    render();
  };
  $("sheetSel").onchange = () => {
    state.sheet = $("sheetSel").value;
    state.colf = {};
    state.page = 1;
    render();
  };
  let searchTimer;
  $("q").oninput = () => {
    state.page = 1;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(render, 250);
  };

  const goToPage = page => {
    if (!state.view) return;
    state.page = Math.max(1, Math.min(Math.ceil(state.view.length / config.rows) || 1, page));
    render();
  };
  $("pf").onclick = () => goToPage(1);
  $("pp").onclick = () => goToPage(state.page - 1);
  $("pn").onclick = () => goToPage(state.page + 1);
  $("pl").onclick = () => goToPage(Infinity);
  $("pgNo").onchange = () => goToPage(+$("pgNo").value || 1);

  $("th").onclick = () => {
    const root = document.documentElement;
    const theme = root.dataset.theme || (matchMedia("(prefers-color-scheme:dark)").matches ? "dark" : "light");
    root.dataset.theme = theme === "dark" ? "light" : "dark";
  };
  $("btnSet").onclick = openSettings;
  $("sOk").onclick = saveSettings;
  $("sCancel").onclick = () => $("dlgSet").close();
  $("btnHelp").onclick = () => $("dlgHelp").showModal();
  $("hClose").onclick = () => $("dlgHelp").close();

  $("btnLive").onclick = openLiveFolder;
  $("btnDir").onclick = () => $("dir").click();
  $("btnFiles").onclick = () => $("in").click();
  $("dir").onchange = $("in").onchange = e => {
    addFolder(e.target.files);
    e.target.value = "";
  };
  $("btnDb").onclick = () => $("mdb").click();
  $("mdb").onchange = async e => {
    const file = e.target.files[0];
    if (file) await openDatabaseFile(file);
    e.target.value = "";
  };
  $("day").onchange = () => {
    const day = $("day").value;
    if (!day) return;
    $("from").value = day + "T00:00:00";
    $("to").value = day + "T23:59:59";
    renderTab();
  };
  $("from").onchange = $("to").onchange = renderTab;
  document.addEventListener("dragover", e => e.preventDefault());
  document.addEventListener("drop", e => {
    e.preventDefault();
    const dropped = [...e.dataTransfer.files];
    const bins = dropped.filter(f => /\.bin$/i.test(f.name));
    if (bins.length) {
      addFolder(bins);
      return;
    }
    const db = dropped.find(f => /\.(mdb|accdb)$/i.test(f.name));
    if (db) openDatabaseFile(db);
  });

  renderTab();
  fillStations();
  render();
  status("Select the log folder (and the section database) to begin.");
}

startUI();
