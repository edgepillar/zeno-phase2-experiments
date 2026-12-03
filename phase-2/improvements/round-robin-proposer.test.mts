import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptRoundRobinPrefix, evaluateRoundRobinProposer } from "./round-robin-proposer.mts";
import type { RoundRobinView } from "./round-robin-proposer.mts";
import { evaluatePendingValidityProposerAtCheckpoint } from "../../research/proving/validity-batch-planning.mts";

const key = (index: number) => index.toString(16).padStart(64, "0");
const first = key(1);
const second = key(2);
const third = key(3);
const member = (key: string, timedOut = false, active = true) => ({ key, active, timedOut });

// The five successful deposits in the frozen R9 node recording, in ordinal order.
const confirmed = [84n, 86n, 101n, 109n, 109n];

function view(overrides: Partial<RoundRobinView> = {}): RoundRobinView {
    return {
        domainId: 0, height: 112n, epochLength: 30n, timeout: 12n, eligibilityChangedAt: 80n,
        admittedCount: BigInt(confirmed.length), consumedCount: 0n,
        receiveHeights: new Map(confirmed.map((height, index) => [BigInt(index), height])),
        members: [member(second), member(first)], ...overrides,
    };
}

test("selects the primary in byte order with the domain and epoch offset", () => {
    const v = view({ domainId: 2, members: [member(third), member(key(4), true), member(second),
        member(first), member(key(0), false, false)] });
    assert.equal(evaluateRoundRobinProposer(v, third).primary, third);
    assert.equal(evaluateRoundRobinProposer({ ...v, domainId: 3 }, first).primary, first);
    assert.equal(evaluateRoundRobinProposer({ ...v, domainId: 5 }, third).primary, third);
    assert.equal(evaluateRoundRobinProposer(v, key(0)).maySubmit, false);
});

test("rejects a zero proposer timeout", () => {
    assert.throws(() => evaluateRoundRobinProposer(view({ timeout: 0n }), first), /positive proposer timeout/);
});

test("checks epoch length and both timeouts before opening a pending checkpoint witness", async () => {
    const checkpoint = { chainIdentifier: 1, height: 12, hash: key(9) };
    const hash = { getBytes: () => Buffer.alloc(32, 1) };
    const window = { checkpoint, domainId: 0, genesisHash: hash, admittedEnd: 1n,
        start: { ordinal: 0n, lastGlobalIndex: 0n, hash }, replayEnd: { ordinal: 1n, hash } };
    const schedule = { checkpoint, domainId: 0, epochLength: 2n, timeout: 1n,
        permissionlessTimeout: 2n, eligibilityChangedAt: 0n, members: [member(first)], submitter: first };
    const read = async () => assert.fail("Invalid timing must stop before the history read");
    await assert.rejects(evaluatePendingValidityProposerAtCheckpoint(window, undefined,
        { ...schedule, timeout: 0n }, read), /positive proposer timeout/);
    await assert.rejects(evaluatePendingValidityProposerAtCheckpoint(window, undefined,
        { ...schedule, permissionlessTimeout: 1n }, read), /invalid permissionless timeout/i);
    await assert.rejects(evaluatePendingValidityProposerAtCheckpoint(window, undefined,
        { ...schedule, epochLength: 0n }, read), /inconsistent proposer view/i);
    await assert.rejects(evaluatePendingValidityProposerAtCheckpoint(window, undefined,
        { ...schedule, epochLength: 1n << 64n }, read), /invalid u64 field in proposer view/i);
});

test("keeps S2 and S3 distinct at their minimum positive timeouts", () => {
    const ready = view({
        height: 120n, timeout: 1n, permissionlessTimeout: 2n, eligibilityChangedAt: 120n,
        admittedCount: 1n, receiveHeights: new Map([[0n, 120n]]),
    });
    assert.equal(evaluateRoundRobinProposer(ready, first).primary, first);
    assert.equal(evaluateRoundRobinProposer(ready, first).maySubmit, true);
    assert.equal(evaluateRoundRobinProposer(ready, second).fallbackOpen, false);
    assert.equal(evaluateRoundRobinProposer(ready, null).permissionlessOpen, false);

    const memberWindow = { ...ready, height: 121n };
    const fallback = evaluateRoundRobinProposer(memberWindow, second);
    assert.equal(fallback.fallbackOpen, true);
    assert.equal(fallback.markTimedOut, first);
    assert.equal(evaluateRoundRobinProposer(memberWindow, null).maySubmit, false);
    const limits = { start: 0n, end: 1n };
    const memberBatch = acceptRoundRobinPrefix(memberWindow, { ...limits, submitter: second });
    assert.deepEqual(memberBatch.next.members, [member(second), member(first, true)]);
    assert.equal(memberBatch.backlogSinceHeight, null);

    const permissionlessWindow = { ...ready, height: 122n };
    assert.equal(evaluateRoundRobinProposer(permissionlessWindow, null).viaPermissionlessFallback, true);
    const permissionlessBatch = acceptRoundRobinPrefix(permissionlessWindow, { ...limits, submitter: null });
    assert.deepEqual(permissionlessBatch.next.members, ready.members);
    assert.equal(permissionlessBatch.next.eligibilityChangedAt, ready.eligibilityChangedAt);
    assert.equal(permissionlessBatch.next.consumedCount, 1n);
    assert.equal(permissionlessBatch.backlogSinceHeight, null);
});

test("an empty active set grants no submission right", () => {
    const v = view({ members: [member(first, false, false)] });
    assert.deepEqual(evaluateRoundRobinProposer(v, first), {
        primary: null, backlogSinceHeight: 84n, fallbackOpen: false, permissionlessOpen: false,
        viaPermissionlessFallback: false, maySubmit: false, markTimedOut: null,
    });
});

test("an entirely timed-out active set can progress as soon as there is a backlog", () => {
    const v = view({ height: 109n, consumedCount: 3n, members: [member(first, true), member(second, true)] });
    const decision = evaluateRoundRobinProposer(v, second);
    assert.deepEqual(decision, {
        primary: null, backlogSinceHeight: 109n, fallbackOpen: true, permissionlessOpen: false,
        viaPermissionlessFallback: false, maySubmit: true, markTimedOut: null,
    });
    const { next, backlogSinceHeight } = acceptRoundRobinPrefix(v, { submitter: second, start: 3n, end: 4n });
    assert.equal(backlogSinceHeight, 109n);
    assert.deepEqual(next.members, [member(first, true), member(second)]);
    assert.equal(next.eligibilityChangedAt, 109n);
});

test("recorded confirmations drive the deadline and later arrivals preserve it", () => {
    const before = view({ height: 103n, timeout: 20n, admittedCount: 3n });
    // The receive at 84 acknowledged 83. The fallback opens at 104.
    assert.equal(evaluateRoundRobinProposer(before, first).maySubmit, false);
    assert.equal(evaluateRoundRobinProposer({ ...before, height: 104n }, first).maySubmit, true);
    const withSuffix = { ...before, height: 109n, admittedCount: 5n };
    const decision = evaluateRoundRobinProposer(withSuffix, first);
    assert.equal(decision.backlogSinceHeight, 84n);
    assert.equal(decision.fallbackOpen, true);
});

test("accepted prefixes carry the new head age or clear it when they drain the backlog", () => {
    const initial = view();
    const aged = acceptRoundRobinPrefix(initial, { submitter: second, start: 0n, end: 1n });
    assert.equal(aged.backlogSinceHeight, 86n);
    assert.equal(evaluateRoundRobinProposer(aged.next, first).fallbackOpen, true);

    const young = acceptRoundRobinPrefix(aged.next, { submitter: second, start: 1n, end: 3n });
    assert.equal(young.backlogSinceHeight, 109n);
    assert.equal(evaluateRoundRobinProposer(young.next, first).fallbackOpen, false);

    const drained = acceptRoundRobinPrefix(young.next, { submitter: second, start: 3n, end: 5n });
    assert.equal(drained.backlogSinceHeight, null);
    assert.equal(evaluateRoundRobinProposer(drained.next, second).maySubmit, false);
    const heights = new Map(drained.next.receiveHeights).set(5n, 113n);
    const refilled = { ...drained.next, height: 113n, admittedCount: 6n, receiveHeights: heights };
    const decision = evaluateRoundRobinProposer(refilled, first);
    assert.equal(decision.backlogSinceHeight, 113n);
    assert.equal(decision.fallbackOpen, false);
});

test("epoch and eligible-set changes protect a new primary from premature marking", () => {
    const boundary = view({ height: 120n, timeout: 5n });
    const atStart = evaluateRoundRobinProposer(boundary, second);
    assert.equal(atStart.primary, first);
    assert.equal(atStart.fallbackOpen, true);
    assert.equal(atStart.markTimedOut, null);

    const lastMoment = { ...boundary, height: 124n };
    assert.equal(evaluateRoundRobinProposer(lastMoment, second).markTimedOut, null);
    const fullWindow = { ...boundary, height: 125n };
    assert.equal(evaluateRoundRobinProposer({ ...fullWindow, eligibilityChangedAt: 124n }, second).markTimedOut, null);
    const { next } = acceptRoundRobinPrefix(fullWindow, { submitter: second, start: 0n, end: 1n });
    assert.equal(next.members.find((member) => member.key === first)?.timedOut, true);
    assert.equal(next.eligibilityChangedAt, 125n);
    assert.equal(evaluateRoundRobinProposer(next, second).primary, second);
    assert.equal(fullWindow.members.find((member) => member.key === first)?.timedOut, false);
});

test("a full waiting window can span epochs without marking a short-turn primary", () => {
    const ready = view({ height: 120n, epochLength: 2n, timeout: 3n, permissionlessTimeout: 5n,
        eligibilityChangedAt: 120n, admittedCount: 1n, receiveHeights: new Map([[0n, 120n]]) });
    assert.equal(evaluateRoundRobinProposer({ ...ready, height: 122n }, second).fallbackOpen, false);
    for (const height of [123n, 124n, 125n, 126n]) {
        const waiting = { ...ready, height };
        const decision = evaluateRoundRobinProposer(waiting, second);
        assert.equal(decision.fallbackOpen, true);
        assert.equal(decision.maySubmit, true);
        assert.equal(decision.markTimedOut, null);
        assert.equal(evaluateRoundRobinProposer(waiting, null).maySubmit, height >= 125n);
    }
    const accepted = acceptRoundRobinPrefix({ ...ready, height: 125n }, { submitter: null, start: 0n, end: 1n });
    assert.equal(accepted.next.consumedCount, 1n);
    assert.deepEqual(accepted.next.members, ready.members);
});

test("a competing prefix cannot reuse the cursor after the first acceptance", () => {
    const old = view();
    const { next } = acceptRoundRobinPrefix(old, { submitter: second, start: 0n, end: 1n });
    assert.throws(() => acceptRoundRobinPrefix(next, { submitter: first, start: 0n, end: 3n }), /advance the current cursor/);
    assert.equal(evaluateRoundRobinProposer(next, first).backlogSinceHeight, 86n);
    assert.equal(evaluateRoundRobinProposer(old, first).backlogSinceHeight, 84n);
});

test("the rotation and waiting time stay exact at the integer limits", () => {
    const height = (1n << 64n) - 1n;
    const v = view({ height, timeout: 2n, epochLength: 1n, domainId: 0xffff_ffff, admittedCount: 1n,
        receiveHeights: new Map([[0n, height - 1n]]), members: [member(third), member(first), member(second)] });
    const decision = evaluateRoundRobinProposer(v, first);
    assert.equal(decision.primary, first);
    assert.equal(decision.fallbackOpen, false);
    assert.throws(() => evaluateRoundRobinProposer({ ...v, height: height + 1n }, first), /Invalid u64/);
    assert.throws(() => evaluateRoundRobinProposer({ ...v, epochLength: 0n }, first), /Inconsistent proposer view/);
});

test("missing or future confirmation and ambiguous member keys fail closed", () => {
    const v = view({ receiveHeights: new Map([[0n, 84n]]) });
    assert.throws(() => acceptRoundRobinPrefix(v, { submitter: second, start: 0n, end: 1n }), /confirmation height/);
    assert.equal(v.consumedCount, 0n);
    assert.throws(() => evaluateRoundRobinProposer(view({ receiveHeights: new Map([[0n, 113n]]) }), second), /confirmation height/);
    assert.throws(() => evaluateRoundRobinProposer(view({ members: [member(first), member(first)] }), second), /duplicate proposer/);
    assert.throws(() => evaluateRoundRobinProposer(view({ members: [member(first + "\n")] }), second), /invalid or duplicate/i);
});

test("a zero confirmation from the Go lookup cannot mature the backlog", () => {
    const unresolved = view({ receiveHeights: new Map([[0n, 0n]]) });
    assert.throws(() => evaluateRoundRobinProposer(unresolved, first), /confirmation height/);
});

test("opens S3 for a sender without an executor at the exact head age", () => {
    const before = view({ height: 111n, permissionlessTimeout: 28n });
    assert.equal(evaluateRoundRobinProposer(before, first).maySubmit, true);
    assert.equal(evaluateRoundRobinProposer(before, null).maySubmit, false);

    const atDeadline = { ...before, height: 112n };
    const decision = evaluateRoundRobinProposer(atDeadline, null);
    assert.equal(decision.backlogSinceHeight, 84n);
    assert.equal(decision.permissionlessOpen, true);
    assert.equal(decision.viaPermissionlessFallback, true);
    assert.equal(decision.maySubmit, true);
    assert.equal(decision.markTimedOut, null);
    const active = evaluateRoundRobinProposer(atDeadline, first);
    assert.equal(active.maySubmit, true);
    assert.equal(active.viaPermissionlessFallback, false);
    assert.equal(active.markTimedOut, second);
    assert.equal(evaluateRoundRobinProposer(atDeadline, "invalid-key").maySubmit, false);
    assert.equal(evaluateRoundRobinProposer(view(), null).maySubmit, false);
});

test("advances the S3 cursor with an empty active set and preserves member marks", () => {
    const v = view({ permissionlessTimeout: 28n, members: [member(first, true, false)] });
    const before = evaluateRoundRobinProposer({ ...v, height: 111n }, first);
    assert.equal(before.fallbackOpen, false);
    assert.equal(before.maySubmit, false);

    const decision = evaluateRoundRobinProposer(v, first);
    assert.equal(decision.primary, null);
    assert.equal(decision.fallbackOpen, false);
    assert.equal(decision.viaPermissionlessFallback, true);
    const { next, backlogSinceHeight } = acceptRoundRobinPrefix(v, { submitter: first, start: 0n, end: 3n });
    assert.equal(backlogSinceHeight, 109n);
    assert.equal(next.consumedCount, 3n);
    assert.deepEqual(next.members, v.members);
    assert.equal(next.eligibilityChangedAt, v.eligibilityChangedAt);
    assert.equal(evaluateRoundRobinProposer(next, null).permissionlessOpen, false);
    assert.throws(() => acceptRoundRobinPrefix(next, { submitter: null, start: 0n, end: 5n }),
        /advance the current cursor/);

    const later = { ...next, height: 137n };
    const drained = acceptRoundRobinPrefix(later, { submitter: null, start: 3n, end: 5n });
    assert.equal(drained.backlogSinceHeight, null);
    assert.equal(evaluateRoundRobinProposer(drained.next, null).maySubmit, false);
});

test("validates the S3 timeout and uses head age at the u64 limit", () => {
    const height = (1n << 64n) - 1n;
    const v = view({ height, permissionlessTimeout: 13n, admittedCount: 1n, members: [],
        receiveHeights: new Map([[0n, height - 13n]]) });
    assert.equal(evaluateRoundRobinProposer(v, null).maySubmit, true);
    assert.equal(evaluateRoundRobinProposer({ ...v, permissionlessTimeout: 14n }, null).maySubmit, false);
    for (const permissionlessTimeout of [v.timeout, v.timeout - 1n, -1n, height + 1n]) {
        assert.throws(() => evaluateRoundRobinProposer({ ...v, permissionlessTimeout }, null), /Invalid permissionless timeout/);
    }
    assert.throws(() => evaluateRoundRobinProposer({ ...v, receiveHeights: new Map() }, null), /confirmation height/);
});
