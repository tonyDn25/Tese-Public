# The decoding gap in a deployed extraction system: ZKP2P

This directory backs the paper's claim that the 5.500 attack (Section 6) is not specific
to SPAR. It runs the real decoder of ZKP2P, a deployed zkEmail system, on byte strings
that its own reveal regexes accept.

## Source

- Repository: `https://github.com/zkp2p/zk-p2p`, commit `fa4274dbca8547963f92364ceacb7f62aecc8fd4`
  (18 Jun 2025).
- Decoder: `contracts-ramp/contracts/lib/StringConversionUtils.sol`, `stringToUint`.
- Callers: `ramps/venmo-v1/VenmoSendProcessor.sol:52` and `ramps/hdfc/HDFCSendProcessor.sol:66`
  call `stringToUint(6)` (decimal point `.`); `ramps/garanti/GarantiSendProcessor.sol:80` calls
  `stringToUint(0x2C, 6)` (decimal point `,`).
- Reveal regexes (`circuits-circom/circuits/.../regexes/*.json`): Venmo
  `(0|1|...|9|\.|,)+`, Garanti `(0|1|...|9|\.|,)+`, HDFC `(0|1|...|9|\.)+`.

## What the circuit proves and what it does not

The circuit proves that the revealed bytes sit at a regex-constrained place in a
DKIM-signed email. The number those bytes stand for is decided afterwards, on chain, by
`stringToUint`, under a decimal convention hard-coded per processor. The convention is not
part of the proven statement. `stringToUint` also skips every byte that is not a digit or
the chosen decimal character, so a thousands separator of either kind passes silently.

## Run

```
npm install solc@0.8.18 @ethereumjs/evm@3.1.1 @ethereumjs/util@9.1.0   # in an empty dir W
node zkp2p_decoder.mjs W <path to StringConversionUtils.sol at the commit above>
```

The harness compiles the unmodified library with solc 0.8.18 inside a two-function wrapper
(one per convention) and executes it in the `@ethereumjs/evm` interpreter.

## Result (`zkp2p_decoder_output.txt`)

| Revealed bytes | `.` convention (Venmo, HDFC) | `,` convention (Garanti) |
|---|---|---|
| `1,234.56` | 1234.56 | 0.123456 |
| `5.500` | 5.5 | 5500 |
| `2.000,00` | 0.2 | 2000 |
| `1.234,56` | 0.123456 | 1234.56 |
| `0.05` | 0.05 | 5 |

Every string in the table is accepted by the Venmo and Garanti reveal regexes. The same
bytes decode to values up to four orders of magnitude apart, and which value is "right"
depends only on the issuer's email locale.

## Scope of the claim

This is not an exploit against ZKP2P as deployed. Each processor's regex is pinned to one
issuer's email template, and the issuer's locale matches the processor's convention, so
honest emails decode correctly. The point is where that correctness comes from: an
assumption about the issuer's formatting, held in verifier code, outside the proven
statement. A template change on the issuer's side, or a processor reused for a second
issuer, moves the reading without any proof failing. This is the same structure as the
SPAR 5.500 case before Definition 2.

## The zkTLS side: ZKP2P's Revolut verifier

Read from source, not executed (Section 6.4 of the paper, second paragraph).

- Repository: `https://github.com/zkp2p/zkp2p-v2-contracts`, commit `e8b6d0e`
  ("Deploy to base and base staging (#15)", 17 Jan 2025); deployment record
  `deployments/base/RevolutReclaimVerifier.json`.
- `contracts/verifiers/RevolutReclaimVerifier.sol`, `_parseAmount`: the Reclaim-attested amount
  string is parsed with `stringToUint(_decimals - 2)`, under the source comment "Revolut amount is
  scaled by 100 (e.g. 20064 => 200.64)", whatever the currency of the payment.
- `contracts/verifiers/BasePaymentVerifier.sol:53`: `addCurrency` is `onlyOwner` and needs no change
  to the verifier.
- `deployments/verifiers/revolut_reclaim.ts:72`: the currencies enabled at deployment are EUR, GBP,
  USD and SGD, all with two minor-unit digits in ISO 4217.

Scope, as for the zkEmail side: not an exploit. The fixed scale is right for the four currencies
enabled at deployment; for a currency added later (ISO 4217 gives JPY no minor unit and KWD three),
the right scale depends on how Revolut encodes it, which neither the attestation nor the contract
states. We have not checked how Revolut encodes those currencies.
