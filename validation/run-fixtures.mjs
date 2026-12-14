// Synthetic expectations only. No engine, packet transmission or system changes.
import { readFileSync } from "node:fs";
const read = path => readFileSync(new URL(path, import.meta.url), "utf8");

const { tests } = JSON.parse(read("./fixtures/synthetic.json"));
const xml = read("../rules/experimental/wazuh.xml");
const local = read("../rules/wazuh/local_rules.xml");
const sensor = read("../rules/experimental/icmp.rules");
const original = read("../rules/suricata/local.rules");

// Read a limited subset of the checked-in settings. XML syntax is checked in Python.
const number = (s, pattern) => Number(s.match(pattern)[1]);
const rule = id => xml.split('id="' + id + '"')[1].split("</rule>")[0];
const parent = s => number(s, /<if_sid>(\d+)</);
const period = id => number(rule(id), /timeframe="(\d+)"/);
const minimum = number(rule(100210), /frequency="(\d+)"/);
const count = number(sensor, /count (\d+)/);
const seconds = number(sensor, /seconds (\d+)/);

function field(id, name, value) {
  // These file and image patterns use only the PCRE2 subset shared with JS.
  const pattern = rule(id).split('name="' + name + '" type="pcre2">')[1].split("<")[0];
  return new RegExp(pattern.replace(/^\(\?i\)/, ""), pattern.startsWith("(?i)") ? "i" : "").test(value);
}

function compare([a, b]) {
  const keys = ["host", "time", "pid", "account", "srcip", "port", "outcome"];
  if (keys.some(k => a[k] == null || b[k] == null)) return ["incomplete"];
  return [keys.every(k => a[k] === b[k]) ? "candidate" : "distinct"];
}

function sequence(rows) {
  // One reporting host per fixture. Count records, even if two rows look alike.
  const failures = new Map(), cluster = new Map(), alerts = [];
  let last = -1;
  for (const [time, ip, sid] of rows) {
    if (time < last) throw Error("Expected ordered input");
    last = time;
    if (sid === parent(rule(100210))) {
      const recent = (failures.get(ip) || []).filter(t => time - t <= period(100210));
      recent.push(time);
      failures.set(ip, recent);
      if (recent.length === minimum) {
        alerts.push(100210);
        cluster.set(ip, time);
      }
    } else if (sid === parent(rule(100211)) && cluster.has(ip) &&
               time - cluster.get(ip) <= period(100211)) {
      alerts.push(100211);
    }
  }
  return alerts;
}

function rate(x) {
  if (!x.home || x.type !== number(sensor, /itype:(\d+)/) ||
      x.code !== number(sensor, /icode:(\d+)/)) return [];
  const buckets = new Map(), alerts = [];
  x.times.forEach((t, i) => {
    const ip = i === x.times.length - 1 ? x.lastSource : x.srcip;
    let bucket = buckets.get(ip);
    if (!bucket || t - bucket.start >= seconds) {
      bucket = { start: t, hits: 0 };
      buckets.set(ip, bucket);
    }
    if (++bucket.hits === count) alerts.push(number(sensor, /sid:(\d+)/));
  });
  return alerts;
}

function evaluate({ type, input: x }) {
  switch (type) {
    case "source":
      return x.parent === parent(local) && x.srcip === local.match(/<srcip>([^<]+)/)[1] ? [100200] : [];
    case "compare": return compare(x);
    case "sequence": return sequence(x);
    case "process":
      return x.eventID === 1 && field(100212, "win.eventdata.parentImage", x.parentImage) &&
        field(100212, "win.eventdata.image", x.image) ? [100212] : [];
    case "file": {
      const sid = { added: 554, modified: 550, deleted: 553 }[x.event];
      return [100213, 100214, 100215].filter(id => parent(rule(id)) === sid && field(id, "file", x.path));
    }
    case "icmp":
      return x.home && x.type === number(original, /itype:(\d+)/) ? [number(original, /sid:(\d+)/)] : [];
    case "rate": return rate(x);
    default: throw Error("Unknown fixture type " + type);
  }
}

const seen = new Set(), failures = [];
for (const test of tests) {
  if (!test.id || seen.has(test.id)) throw Error("Missing or repeated fixture ID");
  seen.add(test.id);
  const actual = evaluate(test);
  if (JSON.stringify(actual) !== JSON.stringify(test.expect)) {
    failures.push({ id: test.id, expected: test.expect, actual });
  }
}
// Keep a green run from silently losing a documented control.
for (const [prefix, last] of Object.entries({ S: 3, D: 4, A: 10, P: 6, F: 8, I: 4, R: 8 })) {
  for (let i = 1; i <= last; i++) {
    if (!seen.has(prefix + i)) throw Error("Missing fixture " + prefix + i);
  }
}
if (!seen.size || failures.length) throw Error("FAIL | " + JSON.stringify(failures));
console.log("PASS | " + seen.size + " synthetic expectations | no native engine");
