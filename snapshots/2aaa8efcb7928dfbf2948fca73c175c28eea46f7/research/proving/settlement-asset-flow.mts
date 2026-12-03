import { Buffer } from "node:buffer";

export const maxSettlementAssetFlows = 16;
export const settlementAssetFlowBytes = 96;
const assetIdPadding = "0".repeat(44);

export function isSettlementAssetId(asset: string): boolean {
    return asset.length === 64 && asset.startsWith(assetIdPadding) && !/[^0-9a-f]/.test(asset);
}

/** Match the encoded credits to replayed admissions and return the recorded withdrawal debits. */
export function readSettlementWithdrawalDebits(
    summary: Uint8Array, deposits: ReadonlyMap<string, bigint>,
) {
    if (summary.byteLength < 4 || summary.byteLength > 4 + maxSettlementAssetFlows * settlementAssetFlowBytes) {
        throw new Error("Invalid Settlement asset flow size");
    }
    const encoded = Buffer.from(summary);
    const count = encoded.readUInt32BE();
    if (count > maxSettlementAssetFlows || encoded.length !== 4 + count * settlementAssetFlowBytes) {
        throw new Error("Invalid Settlement asset flow size");
    }

    let previousAsset = "";
    let matched = 0;
    const withdrawals: { assetId: string; amount: bigint }[] = [];
    for (let offset = 4; offset < encoded.length; offset += settlementAssetFlowBytes) {
        const asset = encoded.toString("hex", offset, offset + 32);
        const credit = BigInt("0x" + encoded.toString("hex", offset + 32, offset + 64));
        const debit = BigInt("0x" + encoded.toString("hex", offset + 64, offset + settlementAssetFlowBytes));
        if (asset <= previousAsset || !isSettlementAssetId(asset) || (credit === 0n && debit === 0n)) {
            throw new Error("Invalid Settlement asset flow entry");
        }
        previousAsset = asset;
        if (debit > 0n) withdrawals.push({ assetId: asset, amount: debit });
        if (credit === 0n) continue;
        if (deposits.get(asset) !== credit) {
            throw new Error("Settlement asset flow differs from the replayed deposit credits");
        }
        matched++;
    }
    if (matched !== deposits.size) throw new Error("Settlement asset flow omits replayed deposit credits");
    return withdrawals;
}
