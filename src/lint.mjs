// Zero-dependency ERC-7730 Clear Signing descriptor static linter.
// Pure Node.js >= 22 built-ins only. Read-only, deterministic, no network calls.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const VALID_FORMATS = new Set([
  "raw",
  "amount",
  "tokenAmount",
  "nftName",
  "date",
  "duration",
  "unit",
  "enum",
  "addressName",
  "interoperableAddressName",
  "calldata",
  "chainId",
  "tokenTicker"
]);

const TYPO_KEYS = new Map([
  ["deployment", "deployments"],
  ["chain_id", "chainId"],
  ["contract_address", "address"],
  ["metaData", "metadata"],
  ["legal_name", "legalName"],
  ["interpolated_intent", "interpolatedIntent"],
  ["interplatedIntent", "interpolatedIntent"],
  ["exluded", "excluded"],
  ["exculded", "excluded"],
  ["visable", "visible"],
  ["token_amount", "tokenAmount"],
  ["tokenAmout", "tokenAmount"],
  ["amount_token", "tokenAmount"],
  ["addres", "addressName"],
  ["address_name", "addressName"],
  ["addressname", "addressName"]
]);

const VAGUE_INTENT_RE =
  /^(?:interact(?:\s+with\s+contract)?|execute(?:\s+transaction)?|call\s+function|custom\s+call|sign\s+transaction|transaction|contract\s+call|approve)$/i;

const ETH_ADDR_RE = /^0x[a-fA-F0-9]{40}$/;
const SIG_RE = /^[a-zA-Z_][a-zA-Z0-9_]*\([^)]*\)$/;
const EIP712_TYPE_RE = /^[A-Z][a-zA-Z0-9_]*$/;
const OUT_FIELD_RE = /(?:tokenOut|outputToken|receiveToken|tokenToReceive|toToken|destToken|amountOut)/i;
const DEST_CHAIN_RE = /(?:destChain|destinationChain|dstChain|toChain|targetChain|outputChain)/i;

function scanKeyTypos(obj, prefix, addIssue) {
  if (!obj || typeof obj !== "object") return;
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => scanKeyTypos(item, `${prefix}[${idx}]`, addIssue));
    return;
  }
  for (const [key, val] of Object.entries(obj)) {
    const loc = prefix ? `${prefix}.${key}` : key;
    if (key === "format" && prefix === "display") {
      addIssue("HIGH", "TYPO_KEY", loc, 'Misspelled key "display.format".', 'Rename "display.format" to "display.formats".');
    } else if (key !== "format" && TYPO_KEYS.has(key)) {
      addIssue("MEDIUM", "TYPO_KEY", loc, `Possible typo or non-standard key "${key}".`, `Use canonical ERC-7730 key "${TYPO_KEYS.get(key)}".`);
    }
    scanKeyTypos(val, loc, addIssue);
  }
}

function hasExclusiveVisibility(a, b) {
  const va = a?.visible;
  const vb = b?.visible;
  if (!va || !vb || va === "always" || vb === "always") return false;
  if (typeof va !== "object" || typeof vb !== "object") return false;

  // Classic ERC-7730 bug (#3334): two fields both using `ifNotIn` against different lists
  // will BOTH render whenever the value is absent from both lists.
  if (va.ifNotIn && vb.ifNotIn) return false;

  // Two mutually exclusive `mustMatch` values on the same path/label are safe.
  if (va.mustMatch && vb.mustMatch) {
    const sa = JSON.stringify(va.mustMatch);
    const sb = JSON.stringify(vb.mustMatch);
    return sa !== sb;
  }

  // One `ifNotIn` paired with `mustMatch` whose values match the exclusion list is safe.
  if (va.mustMatch?.in && vb.ifNotIn) {
    const inList = Array.isArray(va.mustMatch.in) ? va.mustMatch.in : [];
    const notList = Array.isArray(vb.ifNotIn) ? vb.ifNotIn : [];
    return inList.length > 0 && inList.every((v) => notList.includes(v));
  }
  if (vb.mustMatch?.in && va.ifNotIn) {
    const inList = Array.isArray(vb.mustMatch.in) ? vb.mustMatch.in : [];
    const notList = Array.isArray(va.ifNotIn) ? va.ifNotIn : [];
    return inList.length > 0 && inList.every((v) => notList.includes(v));
  }

  return false;
}

export function lintErc7730(doc, sourceLabel = "descriptor.json") {
  const issues = [];
  const addIssue = (severity, code, pathStr, message, fix) => {
    issues.push({ severity, code, path: pathStr, message, fix });
  };

  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    addIssue("CRITICAL", "INVALID_ROOT", "$", "Descriptor root must be a JSON object.", "Provide an ERC-7730 object with context, metadata, and display.");
    return buildResult(sourceLabel, issues, 0);
  }

  scanKeyTypos(doc, "", addIssue);

  // 1. Context validation
  const ctxTarget = doc.context?.contract ?? doc.context?.eip712;
  if (!doc.context || !ctxTarget || typeof ctxTarget !== "object") {
    addIssue("CRITICAL", "MISSING_CONTEXT", "context", "Missing context.contract or context.eip712 block.", "Add context.contract or context.eip712 with deployments[].");
  } else if (!Array.isArray(ctxTarget.deployments) || ctxTarget.deployments.length === 0) {
    addIssue("HIGH", "MISSING_DEPLOYMENTS", "context.deployments", "No contract deployments declared.", "Add at least one { chainId, address } entry.");
  } else {
    ctxTarget.deployments.forEach((d, idx) => {
      if (!Number.isInteger(d?.chainId) || d.chainId <= 0) {
        addIssue("HIGH", "INVALID_CHAIN_ID", `context.deployments[${idx}].chainId`, "Invalid or missing chainId.", "Use a positive integer chainId.");
      }
      if (!ETH_ADDR_RE.test(String(d?.address ?? ""))) {
        addIssue("HIGH", "INVALID_ADDRESS", `context.deployments[${idx}].address`, "Invalid EVM deployment address.", "Use a 40-hex 0x-prefixed address.");
      }
    });
  }

  // 2. Metadata validation
  if (!doc.metadata || typeof doc.metadata !== "object") {
    addIssue("HIGH", "MISSING_METADATA", "metadata", "Missing top-level metadata block.", "Add metadata.owner and metadata.info.url.");
  } else {
    if (typeof doc.metadata.owner !== "string" || !doc.metadata.owner.trim()) {
      addIssue("HIGH", "MISSING_OWNER", "metadata.owner", "metadata.owner is missing or empty.", "Set metadata.owner to the protocol name.");
    }
    if (!doc.metadata.info?.url) {
      addIssue("LOW", "MISSING_INFO_URL", "metadata.info.url", "metadata.info.url is recommended for registry attribution.", "Add an HTTPS URL under metadata.info.url.");
    }
  }

  // 3. Display formats validation + 3 targeted high-severity bug checks
  const formats = doc.display?.formats;
  let formatCount = 0;
  if (!formats || typeof formats !== "object" || Object.keys(formats).length === 0) {
    addIssue("CRITICAL", "MISSING_DISPLAY_FORMATS", "display.formats", "No display.formats entries found.", "Define display.formats keyed by function signature or EIP-712 type.");
  } else {
    const entries = Object.entries(formats).sort((a, b) => a[0].localeCompare(b[0]));
    formatCount = entries.length;

    for (const [sig, def] of entries) {
      const fPath = `display.formats["${sig}"]`;
      if (!SIG_RE.test(sig) && !EIP712_TYPE_RE.test(sig)) {
        addIssue("HIGH", "INVALID_SIGNATURE_KEY", fPath, `Invalid signature/type key "${sig}".`, "Use canonical ABI signatures or EIP-712 primary types.");
      }
      if (!def || typeof def !== "object") {
        addIssue("CRITICAL", "INVALID_FORMAT_DEF", fPath, "Format definition must be an object.", "Provide intent/interpolatedIntent and fields[].");
        continue;
      }

      const intent = typeof def.intent === "string" ? def.intent.trim() : "";
      const interp = typeof def.interpolatedIntent === "string" ? def.interpolatedIntent.trim() : "";
      const combinedText = `${intent} ${interp}`;
      const fields = Array.isArray(def.fields) ? def.fields : [];

      if (!intent && !interp) {
        addIssue("HIGH", "MISSING_INTENT", fPath, "Missing both intent and interpolatedIntent.", "Add a concise action description naming amount and counterparty.");
      } else if (VAGUE_INTENT_RE.test(intent) || VAGUE_INTENT_RE.test(interp)) {
        addIssue("CRITICAL", "BLIND_SIGN_VAGUE_INTENT", `${fPath}.interpolatedIntent`, `Intent "${interp || intent}" is too broad and enables blind signing.`, "Specify action, scaled amount, and recipient/spender.");
      }

      // Check ③ (#3336): approve(0x0) / revocation wording ambiguity
      if (/\b(?:approve|setApprovalForAll)\b/i.test(sig)) {
        const hasRevokeSignal = /revoke|zero|0x0+|remove\s+access|clear\s+approval|withdraw\s+access/i.test(JSON.stringify(def));
        const hasConditionalApprove = Array.isArray(def.intent) || fields.some((f) => f?.visible?.mustMatch);
        if (!hasRevokeSignal || !hasConditionalApprove) {
          addIssue(
            "HIGH",
            "REVOKE_WORDING_AMBIGUITY",
            fPath,
            "Approval descriptor can render approve(0x0) / zero-allowance revocations as granting access.",
            "Split intent/visibility by zero-address (0x000...000) or zero amount so revocations clearly read as 'Revoke access'."
          );
        }
      }

      if (fields.length === 0) {
        addIssue("HIGH", "EMPTY_FIELDS", `${fPath}.fields`, "No display fields configured.", "Add user-relevant parameters with label, path, and format.");
      }

      const declaredPaths = new Set();
      const hasDestChainContext =
        DEST_CHAIN_RE.test(sig) ||
        fields.some((f) => DEST_CHAIN_RE.test(String(f?.path ?? "")) || /destination\s+chain/i.test(String(f?.label ?? "")));

      for (let i = 0; i < fields.length; i += 1) {
        const fld = fields[i];
        const pPath = `${fPath}.fields[${i}]`;
        const fieldPath = typeof fld?.path === "string" ? fld.path.trim() : "";
        const label = typeof fld?.label === "string" ? fld.label.trim() : "";
        const fmt = typeof fld?.format === "string" ? fld.format.trim() : "";

        if (fieldPath) declaredPaths.add(fieldPath);
        else if (!fld?.value) {
          addIssue("HIGH", "MISSING_FIELD_PATH", pPath, "Field is missing path or constant value.", "Set path to the ABI/EIP-712 parameter name.");
        }

        if (!label) {
          addIssue("MEDIUM", "MISSING_FIELD_LABEL", pPath, "Field is missing a UI label.", "Add a concise human-readable label.");
        }

        if (!fmt) {
          addIssue("MEDIUM", "MISSING_FIELD_FORMAT", pPath, "Field is missing format.", "Set a valid ERC-7730 format.");
        } else if (!VALID_FORMATS.has(fmt)) {
          addIssue("HIGH", "UNKNOWN_FORMAT", `${pPath}.format`, `Unknown format "${fmt}".`, `Use a canonical ERC-7730 format (e.g. ${TYPO_KEYS.get(fmt) ?? "tokenAmount"}).`);
        } else if (fmt === "raw" && /(?:amount|value|price|fee|minOut|maxIn)/i.test(fieldPath)) {
          addIssue("CRITICAL", "RAW_AMOUNT_BLIND_RISK", `${pPath}.format`, `Amount field "${fieldPath}" uses unscaled "raw" format.`, "Use tokenAmount or amount with tokenPath/decimals.");
        }

        // Check ① (#3335): cross-chain tokenOut/amountOut without destChainId binding
        if (hasDestChainContext && OUT_FIELD_RE.test(fieldPath) && (fmt === "tokenAmount" || fmt === "addressName" || fmt === "tokenTicker" || fmt === "amount")) {
          const params = fld?.params ?? {};
          const boundToDest =
            DEST_CHAIN_RE.test(String(params.chainIdPath ?? "")) ||
            DEST_CHAIN_RE.test(String(params.tokenPath ?? "")) ||
            Boolean(params.destChainId) ||
            (Number.isInteger(params.chainId) && params.chainId > 0);
          if (!boundToDest) {
            addIssue(
              "CRITICAL",
              "MISSING_DEST_CHAIN_CONTEXT",
              `${pPath}.params`,
              `Cross-chain output field "${fieldPath}" lacks destination chain binding and may resolve token metadata on the source chain.`,
              'Bind params.chainIdPath (e.g. "destChainId") or explicit destination chainId in field params.'
            );
          }
        }
      }

      // Check ② (#3334): overlapping or missing `visible` conditions causing duplicate rows
      for (let i = 0; i < fields.length; i += 1) {
        for (let j = i + 1; j < fields.length; j += 1) {
          const a = fields[i];
          const b = fields[j];
          const sameLabel = a?.label && b?.label && String(a.label).trim().toLowerCase() === String(b.label).trim().toLowerCase();
          const samePath = a?.path && b?.path && String(a.path).trim() === String(b.path).trim();
          if ((sameLabel || samePath) && !hasExclusiveVisibility(a, b)) {
            addIssue(
              "HIGH",
              "DUPLICATE_VISIBLE_ROW",
              `${fPath}.fields[${i},${j}]`,
              `Fields "${a.label || a.path}" and "${b.label || b.path}" have missing or overlapping visible guards and can render duplicate rows.`,
              "Make visible rules mutually exclusive (e.g. mustMatch vs matching ifNotIn, never two unrelated ifNotIn lists)."
            );
          }
        }
      }

      // Placeholder alignment
      if (interp) {
        for (const m of interp.matchAll(/\{([a-zA-Z0-9_.\[\]]+)\}/g)) {
          const ph = m[1];
          const inConstants = doc.metadata?.constants && Object.hasOwn(doc.metadata.constants, ph);
          if (!declaredPaths.has(ph) && !inConstants) {
            addIssue("HIGH", "UNRESOLVED_PLACEHOLDER", `${fPath}.interpolatedIntent`, `Placeholder "{${ph}}" is not declared in fields[] or metadata.constants.`, `Add field path "${ph}" or fix placeholder spelling.`);
          }
        }
      }

      if (!Array.isArray(def.excluded)) {
        addIssue("MEDIUM", "MISSING_EXCLUDED", `${fPath}.excluded`, "Missing explicit excluded[] list.", "List intentionally hidden ABI parameters in excluded[].");
      } else {
        for (const ex of def.excluded) {
          if (declaredPaths.has(ex)) {
            addIssue("HIGH", "FIELD_ALSO_EXCLUDED", `${fPath}.excluded`, `Parameter "${ex}" is in both fields[] and excluded[].`, `Remove "${ex}" from either excluded[] or fields[].`);
          }
        }
      }
    }
  }

  return buildResult(sourceLabel, issues, formatCount);
}

function buildResult(source, issues, formatCount) {
  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const sorted = [...issues].sort((a, b) => rank[a.severity] - rank[b.severity] || a.path.localeCompare(b.path) || a.code.localeCompare(b.code));
  const summary = {
    critical: sorted.filter((i) => i.severity === "CRITICAL").length,
    high: sorted.filter((i) => i.severity === "HIGH").length,
    medium: sorted.filter((i) => i.severity === "MEDIUM").length,
    low: sorted.filter((i) => i.severity === "LOW").length,
    total: sorted.length
  };
  return {
    tool: "erc7730-descriptor-lint",
    version: "0.1.0",
    source,
    formatsChecked: formatCount,
    status: summary.critical > 0 || summary.high > 0 ? "FAIL" : "PASS",
    summary,
    issues: sorted
  };
}

function collectJsonFiles(targetPath, out = []) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(targetPath, entry.name);
    if (entry.isDirectory()) collectJsonFiles(full, out);
    else if (entry.isFile() && entry.name.endsWith(".json")) out.push(full);
  }
  return out.sort();
}

// CLI: node src/lint.mjs <file-or-dir>
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const target = process.argv[2];
  if (!target) {
    console.error("Usage: node src/lint.mjs <descriptor.json | directory>");
    process.exit(2);
  }
  const resolved = path.resolve(target);
  const files = collectJsonFiles(resolved);
  const base = fs.statSync(resolved).isDirectory() ? resolved : path.dirname(resolved);
  const results = files.map((file) => {
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    return lintErc7730(doc, path.relative(base, file).replaceAll(path.sep, "/"));
  });
  const allPass = results.every((r) => r.status === "PASS");
  console.log(JSON.stringify(results.length === 1 ? results[0] : { status: allPass ? "PASS" : "FAIL", files: results }, null, 2));
  process.exit(allPass ? 0 : 1);
}
