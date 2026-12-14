// Runs original fixtures, boundary regressions and in-memory mutations. No engine or network.
import { readFileSync } from "node:fs";
import { compile } from "./detection-model.mjs";
const read = path => readFileSync(new URL(path, import.meta.url), "utf8");
const sources = {
  xml: read("../rules/experimental/wazuh.xml"),
  local: read("../rules/wazuh/local_rules.xml"),
  sensor: read("../rules/experimental/icmp.rules"),
  original: read("../rules/suricata/local.rules"),
};
const { tests } = JSON.parse(read("./fixtures/synthetic.json"));
const evaluate = compile(sources);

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

const byID = Object.fromEntries(tests.map(test => [test.id, test]));
const { A1, R1, P1, F1 } = byID;
const sender = A1.input[0][1];
const cluster = A1.input;
const firstFour = cluster.slice(0, 4);
const at = time => [time, sender, 5760];
const success = time => [time, sender, 5715];
const packetTimes = R1.input.times;
let regressions = 0;
function check(type, input, expect) {
  const actual = evaluate({ type, input });
  if (JSON.stringify(actual) !== JSON.stringify(expect)) {
    throw Error("Regression " + JSON.stringify({ type, input, expect, actual }));
  }
  regressions++;
}
function rejects(fn, pattern) {
  try { fn(); } catch (error) {
    if (pattern.test(error.message)) return;
    throw error;
  }
  throw Error("Expected rejection " + pattern);
}

check("sequence", [...firstFour, at(120)], [100210]);
check("sequence", [...firstFour, at(120.001)], []);
check("sequence", [...cluster, success(360)], [100210, 100211]);
check("sequence", [...cluster, success(360.001)], [100210]);
check("sequence", [...firstFour, [...at(60), "other-agent"]], []);
check("sequence", [...cluster, [...success(61), "other-agent"]], [100210]);
check("sequence", [...cluster, ...cluster.map(row => [...row, "agent-b"])]
  .sort((a, b) => a[0] - b[0]), [100210, 100210]);
check("sequence", [...firstFour, at(121), at(122)], [100210]); // stale first row expires
check("sequence", [success(62)], []); // new trial has no retained cluster
check("sequence", [...firstFour, success(60)], []);
check("rate", { ...R1.input, times: [...packetTimes.slice(0, 9), 60] }, [1000002]);
check("rate", { ...R1.input, times: [...packetTimes.slice(0, 9), 60.001] }, []);
check("rate", { ...R1.input, times: [...packetTimes, 60, ...packetTimes.map(t => t + 61)] },
  [1000002, 1000002]);
check("process", { ...P1.input, parent: 61605 }, []);
check("process", { ...P1.input, parentImage: null }, []);
check("process", { ...P1.input, image: P1.input.image + ".bak" }, []);
check("file", { ...F1.input, event: "unknown" }, []);
check("file", { ...F1.input, path: "/var/lib/soc-lab/critical/policyXconf" }, []);
rejects(() => evaluate({ type: "sequence", input: [at(10), at(9)] }), /nondecreasing/);
rejects(() => evaluate({ type: "rate", input: { ...R1.input, times: [2, 1] } }), /nondecreasing/);
console.log("PASS | " + regressions + " boundary and isolation checks | 2 input guards");

// Each supported mutation must change a designated fixture result. An exception is a failure.
// Changes to unsupported modes must instead stop the model with a specific diagnostic.
const mutations = [
  ["local", "10.39.148.10", "192.0.2.9", "S1"],
  ["original", "itype:8", "itype:0", "I1"],
  [100210, 'frequency="5"', 'frequency="6"', "A1"],
  [100210, 'timeframe="120"', 'timeframe="59"', "A1"],
  [100210, "<if_sid>5760", "<if_sid>5716", "A1"],
  [100210, "<if_matched_sid>5760", "<if_matched_sid>5716", "A1"],
  [100210, "<same_srcip />", "", "A3"],
  [100211, 'frequency="2"', 'frequency="3"', "A5"],
  [100211, 'timeframe="300"', 'timeframe="29"', "A5"],
  [100211, "<if_sid>5715", "<if_sid>5714", "A5"],
  [100211, "<if_matched_sid>100210", "<if_matched_sid>5716", "A5"],
  [100211, "<same_srcip />", "", "A6"],
  [100212, "<if_sid>61603", "<if_sid>61605", "P1"],
  [100212, "winword", "wordpad", "P1"],
  [100212, "powershell|pwsh", "other|pwsh", "P1"],
  [100212, "parentImage", "otherField", "P1"],
  [100213, "<if_sid>554", "<if_sid>550", "F1"],
  [100214, "<if_sid>550", "<if_sid>553", "F3"],
  [100215, "<if_sid>553", "<if_sid>554", "F5"],
  [100213, "critical", "other", "F1"],
  [100214, "critical", "other", "F3"],
  [100215, "critical", "other", "F5"],
  ["sensor", "count 10", "count 11", "R1"],
  ["sensor", "seconds 60", "seconds 17", "R1"],
  ["sensor", "itype:8", "itype:0", "R1"],
  ["sensor", "icode:0", "icode:1", "R1"],
];
for (const [target, from, to, id] of mutations) {
  const key = typeof target === "number" ? "xml" : target;
  const text = sources[key];
  const start = key === "xml" ? text.indexOf('id="' + target + '"') : 0;
  const end = key === "xml" ? text.indexOf("</rule>", start) : text.length;
  const block = text.slice(start, end);
  if (start < 0 || block.split(from).length !== 2) throw Error("Ambiguous mutation " + from);
  const mutant = text.slice(0, start) + block.replace(from, to) + text.slice(end);
  const changed = compile({ ...sources, [key]: mutant })(byID[id]);
  if (JSON.stringify(changed) === JSON.stringify(byID[id].expect)) {
    throw Error("Surviving mutation " + [target, from, to, id].join(" / "));
  }
}
for (const [from, to] of [["type both", "type limit"], ["by_src", "by_dst"]]) {
  rejects(() => compile({ ...sources, sensor: sources.sensor.replace(from, to) }), /Unsupported threshold/);
}
console.log("PASS | " + mutations.length + " mutations detected | 2 unsupported modes rejected");
