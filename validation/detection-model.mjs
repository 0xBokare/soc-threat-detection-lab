// A small contract for the checked-in synthetic data. No decoding or native rule selection.
// ElementTree checks actual XML syntax in check_evidence.py.
function one(text, pattern) {
  const hits = [...text.matchAll(pattern)];
  if (hits.length !== 1) throw Error("Expected one " + pattern);
  return hits[0][1];
}

function wazuh(xml, id) {
  const entries = [...xml.replace(/<!--[^]*?-->/g, "").matchAll(/<rule\b([^>]*)>([^]*?)<\/rule>/g)];
  const found = entries.filter(([, attrs]) => Number(one(attrs, /\bid="(\d+)"/g)) === id);
  if (found.length !== 1) throw Error("Missing or repeated rule " + id);
  const [, attrs, body] = found[0];
  if (/<global_frequency\b/.test(body)) throw Error("Unsupported global frequency");
  const parent = Number(one(body, /<if_sid>\s*(\d+)\s*<\/if_sid>/g));
  if (id === 100200) return { id, parent, ip: one(body, /<srcip>([^<]+)<\/srcip>/g) };
  if (id === 100210 || id === 100211) {
    const frequency = Number(one(attrs, /\bfrequency="(\d+)"/g));
    const timeframe = Number(one(attrs, /\btimeframe="(\d+)"/g));
    const history = Number(one(body, /<if_matched_sid>\s*(\d+)\s*<\/if_matched_sid>/g));
    if (frequency < 2 || !timeframe) throw Error("Invalid correlation window");
    return { id, parent, history, frequency, timeframe, sameIP: /<same_srcip\s*\/>/.test(body) };
  }

  // Limited to the case flag and regex syntax shared by these patterns and JS.
  const fields = [...body.matchAll(/<field name="([^"]+)" type="pcre2">([^<]+)<\/field>/g)];
  if (!fields.length || fields.length !== (body.match(/<field\b/g) || []).length) {
    throw Error("Unsupported field syntax in " + id);
  }
  const checks = fields.map(([, name, pattern]) => {
    const regex = new RegExp(pattern.replace(/^\(\?i\)/, ""), pattern.startsWith("(?i)") ? "i" : "");
    return values => typeof values[name] === "string" && regex.test(values[name]);
  });
  return { id, parent, matches: values => checks.every(test => test(values)) };
}

function suricata(line, rate) {
  if (!/^alert icmp any any -> \$HOME_NET any \([^\n]+\)$/.test(line.trim())) {
    throw Error("Unsupported sensor header");
  }
  const sid = Number(one(line, /\bsid:(\d+);/g));
  const type = Number(one(line, /\bitype:(\d+);/g));
  const code = line.includes("icode:") ? Number(one(line, /\bicode:(\d+);/g)) : null;
  const matches = x => x.home === true && x.type === type && (code === null || x.code === code);
  if (!rate && !line.includes("threshold:")) return { sid, matches };
  const limit = line.match(/threshold:type both,\s*track by_src,\s*count (\d+),\s*seconds (\d+);/);
  if (!rate || !limit || !Number(limit[1]) || !Number(limit[2])) {
    throw Error("Unsupported threshold mode, key or size");
  }
  return { sid, matches, count: Number(limit[1]), seconds: Number(limit[2]) };
}

function ordered(values) {
  if (values.some((t, i) => !Number.isFinite(t) || t < 0 || (i && t < values[i - 1]))) {
    throw Error("Expected nondecreasing elapsed seconds");
  }
}

function sequence(rows, rules) {
  ordered(rows.map(row => row[0]));
  const history = [], alerts = [];
  // Each trial targets the first qualifying sequence per rule and key.
  // Overlapping firings, consumed matches and service resets require logtest.
  const triggered = new Set();
  for (const [time, ip, sid, host = "single-agent"] of rows) {
    if (!host || !ip) throw Error("Missing reporting agent or source");
    const current = { time, ip, host, sid };
    const emitted = [];
    for (const rule of rules) {
      if (sid !== rule.parent) continue;
      const key = JSON.stringify([rule.id, host, rule.sameIP ? ip : null]);
      const prior = history.filter(e => e.sid === rule.history && e.host === host &&
        (!rule.sameIP || e.ip === ip) && time - e.time <= rule.timeframe);
      if (prior.length + 1 >= rule.frequency && !triggered.has(key)) {
        triggered.add(key);
        alerts.push(rule.id);
        emitted.push({ ...current, sid: rule.id });
      }
    }
    history.push(current, ...emitted); // Never count the current row as its own history.
  }
  return alerts;
}

function rate(x, rule) {
  ordered(x.times);
  const buckets = new Map(), alerts = [];
  if (!rule.matches(x)) return [];
  x.times.forEach((time, i) => {
    const ip = i === x.times.length - 1 ? x.lastSource : x.srcip;
    if (!ip) throw Error("Missing sender");
    let bucket = buckets.get(ip);
    // Suricata 8.0.6 TYPE_BOTH includes the end instant of the first-packet window.
    if (!bucket || time - bucket.start > rule.seconds) {
      bucket = { start: time, hits: 0 };
      buckets.set(ip, bucket);
    }
    if (++bucket.hits === rule.count) alerts.push(rule.sid);
  });
  return alerts;
}

function compare([a, b]) {
  // Original D fixtures compare seven synthetic keys only. Use reconcile_ssh.py on exports.
  const keys = ["host", "time", "pid", "account", "srcip", "port", "outcome"];
  if (keys.some(k => a[k] == null || b[k] == null)) return ["incomplete"];
  return [keys.every(k => a[k] === b[k]) ? "candidate" : "distinct"];
}

export function compile({ xml, local, original, sensor }) {
  const source = wazuh(local, 100200);
  const ssh = [100210, 100211].map(id => wazuh(xml, id));
  const process = wazuh(xml, 100212);
  const files = [100213, 100214, 100215].map(id => wazuh(xml, id));
  const ping = suricata(original, false), burst = suricata(sensor, true);

  return function evaluate({ type, input: x }) {
    switch (type) {
      case "source": return x.parent === source.parent && x.srcip === source.ip ? [source.id] : [];
      case "compare": return compare(x);
      case "sequence": return sequence(x, ssh);
      case "process": {
        const fields = { "win.eventdata.parentImage": x.parentImage, "win.eventdata.image": x.image };
        // Explicit upstream assumptions for synthetic inputs, independent of the child XML.
        const parent = x.parent ?? (x.eventID === 1 ? 61603 : null);
        return x.eventID === 1 && process.parent === parent && process.matches(fields) ? [process.id] : [];
      }
      case "file": {
        const parent = { added: 554, modified: 550, deleted: 553 }[x.event];
        return files.filter(r => r.parent === parent && r.matches({ file: x.path })).map(r => r.id);
      }
      case "icmp": return ping.matches(x) ? [ping.sid] : [];
      case "rate": return rate(x, burst);
      default: throw Error("Unknown fixture type " + type);
    }
  };
}
