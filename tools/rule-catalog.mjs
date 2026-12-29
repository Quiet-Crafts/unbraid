// Run with Node and the GitHub CLI. Only tree metadata goes into the app.
//   node tools/rule-catalog.mjs
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";

const lines = ["# Made by tools/rule-catalog.mjs. Byte counts follow the header order. A dash or missing column means no file."];
const limit = 4 * 1024 * 1024;

function tree(repo, ref, recursive) {
  const path = `repos/${repo}/git/trees/${ref}${recursive ? "?recursive=1" : ""}`;
  const result = JSON.parse(execFileSync("gh", ["api", path], { maxBuffer: 8 * 1024 * 1024 }));
  if (result.truncated !== false) throw Error(`Incomplete tree for ${repo} at ${ref}`);
  return result;
}

function source(repo, branch, directory = "") {
  // MetaCubeX's ASN tree alone truncates a recursive request at the root.
  const root = tree(repo, branch, !directory);
  lines.push(`# ${repo} ${branch} ${root.sha}`);
  const files = directory ? tree(repo, root.tree.find(e => e.path === directory).sha, true).tree : root.tree;
  return { base: `${repo}/${branch}/${directory && directory + "/"}`, files };
}

const sites = source("SagerNet/sing-geosite", "rule-set");
const ips = source("SagerNet/sing-geoip", "rule-set");
const runet = source("runetfreedom/russia-v2ray-rules-dat", "release");
const iran = source("Chocolate4U/Iran-sing-box-rules", "rule-set");
const hiddify = source("hiddify/hiddify-geo", "rule-set");
const meta = source("MetaCubeX/meta-rules-dat", "sing", "geo");

for (const kind of ["geosite", "geoip"]) {
  const columns = [
    [kind === "geosite" ? sites : ips, `${kind}-`],
    [runet, `sing-box/rule-set-${kind}/${kind}-`],
    [iran, `${kind}-`],
    [hiddify, `country/${kind}-`],
    [hiddify, `block/${kind}-`],
    [meta, `${kind}/`],
  ];
  const rows = new Map();
  for (const [i, [src, prefix]] of columns.entries()) {
    const lists = src.files.filter(f => f.type === "blob" && f.path.startsWith(prefix) && f.path.endsWith(".srs"));
    if (!lists.length) throw Error(`No lists under ${src.base}${prefix}`);
    for (const { path, size } of lists) {
      const tag = path.slice(prefix.length, -4);
      // Hiddify copies Iran's domains to af and br, and Russian government domains to id and tr.
      if (src === hiddify && prefix === "country/geosite-" && ["af", "br", "id", "tr"].includes(tag)) continue;
      if (!/^[a-z0-9.!@_-]+$/.test(tag) || !Number.isSafeInteger(size) || size <= 0) throw Error(`Check ${path}`);
      // Keep publisher choices. Add MetaCubeX for tags the other families don't offer.
      if (size > limit || (src === meta && rows.has(tag))) continue;
      const sizes = rows.get(tag) ?? [];
      sizes[i] = size;
      rows.set(tag, sizes);
    }
  }
  lines.push(`@${kind} ` + columns.map(([src, prefix]) => src.base + prefix).join(" "));
  for (const tag of [...rows.keys()].sort()) lines.push([tag, ...Array.from(rows.get(tag), n => n ?? "-")].join(" "));
}
writeFileSync(new URL("../app/src/main/resources/rule_lists.txt", import.meta.url), lines.join("\n") + "\n");
