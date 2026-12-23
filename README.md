# ERC-7730 Descriptor Lint

> Zero-dependency static linter for **ERC-7730 Clear Signing** JSON descriptors — built to catch real-world cross-chain resolution bugs, duplicate wallet rows, and misleading `approve(0x0)` revocation prompts before merge.

## High-Severity Bug Classes Caught

1. **Cross-chain token context gap (`MISSING_DEST_CHAIN_CONTEXT`)** — flags `tokenOut` / `amountOut` / `receiveToken` fields inside cross-chain formats that omit `params.chainIdPath` or destination `chainId` binding (preventing source-chain metadata mis-resolution).
2. **Overlapping / missing `visible` guards (`DUPLICATE_VISIBLE_ROW`)** — catches duplicate labels/paths sharing unguarded or non-exclusive `ifNotIn` visibility lists that render duplicate rows for unlisted chains.
3. **Zero-address revocation ambiguity (`REVOKE_WORDING_AMBIGUITY`)** — flags `approve` / `setApprovalForAll` descriptors that display `approve(0x0)` or zero-allowance revocations as granting access instead of revoking it.
4. **Baseline schema & hygiene checks** — required `context` / `deployments`, `metadata.owner`, signature/placeholder alignment, `excluded[]` conflicts, raw unscaled amounts, vague blind-signing intents, and common ERC-7730 key/format typos.

## Quickstart (Node.js >= 22, Zero Dependencies)

```bash
# Run fixture & hygiene checks
npm test

# Lint a single descriptor or an entire directory (exit 0 = PASS, exit 1 = FAIL)
node src/lint.mjs fixtures/clean-descriptor.json
node src/lint.mjs fixtures/
```

## Included Fixtures

| Fixture | Expected | Coverage |
| --- | --- | --- |
| `fixtures/clean-descriptor.json` | `PASS` (0 issues) | Destination `chainIdPath`, mutually exclusive `visible` (`mustMatch` vs matching `ifNotIn`), separate revoke wording |
| `fixtures/bad-descriptor.json` | `FAIL` | Triggers all 3 high-severity classes (`MISSING_DEST_CHAIN_CONTEXT`, `DUPLICATE_VISIBLE_ROW`, `REVOKE_WORDING_AMBIGUITY`) |

## Fixed-Scope ERC-7730 Audit & Lint CI Service

Eliminate hardware-wallet blind-signing warnings and subtle cross-chain descriptor bugs with automated CI enforcement:

- **Pricing:** **`$1,500–$4,000 USDC`** fixed-scope ERC-7730 Clear Signing descriptor audit & automated lint CI
- **Delivery:** **48 hours – 5 days** from ABI & scope confirmation
- **Settlement:** **USDC multisig** (milestone-based; zero custodial key access)
- **Contact:** [https://klintworthbowthorpe.xyz](https://klintworthbowthorpe.xyz) · `hello@klintworthbowthorpe.cv`

## Limitations

Static heuristic lint only — pair with live transaction simulation and official registry schema validation before production merge.
