// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Escrow} from "../src/Escrow.sol";

/// Receipts (a per-session key signs the record chain; claims may carry the newest receipt) and
/// filing-order claim funding (the free reserve funds claims oldest first; filing never fails for
/// lack of funds; verdicts never race for the reserve).
contract ReceiptsAndQueueTest is Test {
    Escrow escrow;
    address verifier = makeAddr("verifier");
    address provider = makeAddr("provider");
    address user = makeAddr("user");
    address sybil = makeAddr("sybil");          // a party the provider controls
    address griefer = makeAddr("griefer");

    uint256 constant KEY = 0xA11CE;             // the session's receipt key (held by the SDK)
    uint256 constant OTHER_KEY = 0xB0B;
    bytes32 constant SID = keccak256("session-1");
    bytes32 constant SID2 = keccak256("session-2");
    bytes32 constant CHAIN = keccak256("chain-hash-at-7");
    bytes32 constant PRED = keccak256("predicate");
    bytes32 constant PARAMS = keccak256("params");
    uint256 constant PAYOUT = 0.1 ether;
    uint256 constant CBOND = 0.01 ether;

    function setUp() public {
        escrow = new Escrow(verifier);
        vm.deal(provider, 100 ether);
        vm.deal(user, 1 ether);
        vm.deal(sybil, 1 ether);
        vm.deal(griefer, 1 ether);
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    function _register(uint256 reserve) internal returns (uint256 pid) {
        vm.prank(provider);
        pid = escrow.registerPromise{value: reserve}(PRED, PARAMS, PAYOUT);
    }

    function _open(bytes32 sid, address party) internal {
        vm.startPrank(provider);
        escrow.openSession(sid, party);
        escrow.commitTrace(sid, keccak256(abi.encode(sid)));
        vm.stopPrank();
    }

    function _openKeyed(bytes32 sid, address party, uint256 key) internal {
        vm.startPrank(provider);
        escrow.openSessionWithKey(sid, party, vm.addr(key));
        escrow.commitTrace(sid, keccak256(abi.encode(sid)));
        vm.stopPrank();
    }

    function _sign(Escrow target, uint256 key, bytes32 sid, uint64 n, bytes32 h) internal view returns (bytes memory) {
        bytes32 digest = target.receiptDigest(sid, n, h);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)));
        return abi.encodePacked(r, s, v);
    }

    function _sid(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("session", i));
    }

    // ── receipts ──────────────────────────────────────────────────────────────

    function test_open_with_key_registers_key() public {
        _openKeyed(SID, user, KEY);
        assertEq(escrow.sessionKey(SID), vm.addr(KEY));
        vm.prank(provider);
        vm.expectRevert(bytes("zero receipt key"));
        escrow.openSessionWithKey(SID2, user, address(0));
    }

    function test_valid_receipt_is_stored_with_the_claim() public {
        uint256 pid = _register(PAYOUT);
        _openKeyed(SID, user, KEY);
        bytes memory sig = _sign(escrow, KEY, SID, 7, CHAIN);
        vm.prank(user);
        uint256 cid = escrow.challengeWithReceipt{value: CBOND}(SID, pid, 7, CHAIN, sig);
        (uint64 n, bytes32 h) = escrow.claimReceipts(cid);
        assertEq(n, 7);
        assertEq(h, CHAIN);
        assertTrue(escrow.claimFunded(cid));
    }

    function test_forged_or_altered_receipts_are_rejected() public {
        uint256 pid = _register(PAYOUT);
        _openKeyed(SID, user, KEY);
        bytes memory good = _sign(escrow, KEY, SID, 7, CHAIN);
        bytes memory forged = _sign(escrow, OTHER_KEY, SID, 7, CHAIN);   // signed by a key the user made up
        vm.startPrank(user);
        vm.expectRevert(bytes("bad receipt signature"));
        escrow.challengeWithReceipt{value: CBOND}(SID, pid, 7, CHAIN, forged);
        vm.expectRevert(bytes("bad receipt signature"));         // count edited
        escrow.challengeWithReceipt{value: CBOND}(SID, pid, 8, CHAIN, good);
        vm.expectRevert(bytes("bad receipt signature"));         // chain hash edited
        escrow.challengeWithReceipt{value: CBOND}(SID, pid, 7, keccak256("edited"), good);
        vm.expectRevert(bytes("empty receipt"));
        escrow.challengeWithReceipt{value: CBOND}(SID, pid, 0, CHAIN, good);
        vm.stopPrank();
    }

    function test_receipt_is_bound_to_its_session_and_escrow() public {
        uint256 pid = _register(2 * PAYOUT);
        _openKeyed(SID, user, KEY);
        _openKeyed(SID2, user, KEY);                               // even with the same key
        bytes memory forSid = _sign(escrow, KEY, SID, 7, CHAIN);
        vm.prank(user);
        vm.expectRevert(bytes("bad receipt signature"));
        escrow.challengeWithReceipt{value: CBOND}(SID2, pid, 7, CHAIN, forSid);

        Escrow other = new Escrow(verifier);                       // another deployment
        bytes memory forOther = _sign(other, KEY, SID, 7, CHAIN);
        vm.prank(user);
        vm.expectRevert(bytes("bad receipt signature"));
        escrow.challengeWithReceipt{value: CBOND}(SID, pid, 7, CHAIN, forOther);
    }

    function test_receipt_needs_a_keyed_session_and_a_canonical_signature() public {
        uint256 pid = _register(PAYOUT);
        _open(SID, user);                                          // opened without a receipt key
        bytes memory sig = _sign(escrow, KEY, SID, 7, CHAIN);
        vm.prank(user);
        vm.expectRevert(bytes("session has no receipt key"));
        escrow.challengeWithReceipt{value: CBOND}(SID, pid, 7, CHAIN, sig);

        _openKeyed(SID2, user, KEY);
        bytes memory good = _sign(escrow, KEY, SID2, 7, CHAIN);
        bytes32 r; bytes32 s; uint8 v;
        assembly { r := mload(add(good, 32)) s := mload(add(good, 64)) v := byte(0, mload(add(good, 96))) }
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory flipped = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.prank(user);
        vm.expectRevert(bytes("bad signature s"));                 // the malleable twin of a valid signature
        escrow.challengeWithReceipt{value: CBOND}(SID2, pid, 7, CHAIN, flipped);
        vm.prank(user);
        vm.expectRevert(bytes("bad signature length"));
        escrow.challengeWithReceipt{value: CBOND}(SID2, pid, 7, CHAIN, hex"00");
    }

    // ── filing-order funding ──────────────────────────────────────────────────

    function test_claims_are_paid_in_filing_order_whatever_the_verdict_order() public {
        uint256 pid = _register(PAYOUT);
        bytes32[3] memory sids = [_sid(1), _sid(2), _sid(3)];
        uint256[3] memory cids;
        for (uint256 i = 0; i < 3; i++) {
            _open(sids[i], user);
            vm.prank(user);
            cids[i] = escrow.challenge{value: CBOND}(sids[i], pid);
        }
        assertTrue(escrow.claimFunded(cids[0]));
        assertFalse(escrow.claimFunded(cids[1]));
        assertFalse(escrow.claimFunded(cids[2]));
        vm.startPrank(verifier);
        escrow.submitVerdict(cids[2], true);                       // newest first
        escrow.submitVerdict(cids[1], true);
        vm.stopPrank();
        assertEq(escrow.claimable(user), 2 * CBOND, "unfunded verdicts are owed; only their bonds come back");

        vm.prank(provider);
        escrow.fundPromise{value: PAYOUT}(pid);                    // funds the oldest waiting claim only
        assertEq(escrow.claimable(user), 2 * CBOND + PAYOUT);
        (, , , , Escrow.Status s1, ) = escrow.challenges(cids[1]);
        (, , , , Escrow.Status s2, ) = escrow.challenges(cids[2]);
        assertEq(uint256(s1), uint256(Escrow.Status.Valid));
        assertEq(uint256(s2), uint256(Escrow.Status.Owed));
    }

    function test_provider_self_claims_cannot_take_an_earlier_users_payout() public {
        // The provider opens sessions naming a party it controls and files violating claims to
        // drain the reserve. Here the user filed first: their payout is already set aside.
        uint256 pid = _register(PAYOUT);
        _open(SID, user);
        vm.prank(user);
        uint256 victim = escrow.challenge{value: CBOND}(SID, pid);
        uint256[] memory self = new uint256[](3);
        for (uint256 i = 0; i < 3; i++) {
            _open(_sid(10 + i), sybil);
            vm.prank(sybil);
            self[i] = escrow.challenge{value: CBOND}(_sid(10 + i), pid);
        }
        vm.startPrank(verifier);
        for (uint256 i = 0; i < 3; i++) escrow.submitVerdict(self[i], true);   // ruled first
        vm.stopPrank();
        assertEq(escrow.claimable(sybil), 3 * CBOND, "self-claims wait behind the user; only bonds come back");

        uint256 before = user.balance;
        vm.prank(verifier);
        escrow.submitVerdict(victim, true);
        assertEq(user.balance, before + PAYOUT + CBOND, "the user is paid in full");
    }

    function test_spam_claims_delay_but_never_push_out_a_later_claim() public {
        // A griefer with sessions files false claims to tie up the reserve before the user's
        // window closes. The user's claim is still accepted and is funded once spam is ruled out.
        uint256 pid = _register(2 * PAYOUT);
        uint256[] memory spam = new uint256[](2);
        for (uint256 i = 0; i < 2; i++) {
            _open(_sid(20 + i), griefer);
            vm.prank(griefer);
            spam[i] = escrow.challenge{value: CBOND}(_sid(20 + i), pid);
        }
        _open(SID, user);
        vm.prank(user);
        uint256 victim = escrow.challenge{value: CBOND}(SID, pid); // accepted though the reserve is tied up
        assertFalse(escrow.claimFunded(victim));

        vm.prank(verifier);
        escrow.submitVerdict(spam[0], false);                      // spam ruled out: bond to provider
        assertTrue(escrow.claimFunded(victim), "released payout funds the waiting user");
        assertEq(escrow.bonds(provider), CBOND, "spam cost the griefer its bond");

        uint256 before = user.balance;
        vm.prank(verifier);
        escrow.submitVerdict(victim, true);
        assertEq(user.balance, before + PAYOUT + CBOND);
    }

    function test_withdrawn_claims_are_skipped_and_queue_advances_in_bounded_steps() public {
        uint256 pid = _register(PAYOUT);
        _open(SID, user);
        vm.prank(user);
        uint256 first = escrow.challenge{value: CBOND}(SID, pid);  // takes the only payout
        uint256 n = 2 * escrow.FUND_STEPS() + 4;          // more skipped entries than two passes examine
        for (uint256 i = 0; i < n; i++) {
            _open(_sid(100 + i), griefer);
            vm.prank(griefer);
            escrow.challenge{value: CBOND}(_sid(100 + i), pid);
        }
        _open(SID2, user);
        vm.prank(user);
        uint256 last = escrow.challenge{value: CBOND}(SID2, pid);

        vm.warp(block.timestamp + escrow.VERDICT_WINDOW() + 1);
        for (uint256 i = n; i > 0; i--) {                          // every spam entry withdraws, newest first
            uint256 cid = escrow.queueAt(pid, i);
            vm.prank(griefer);
            escrow.withdrawChallenge(cid);
        }
        vm.prank(verifier);
        escrow.submitVerdict(first, false);                        // releases one payout; one pass is bounded
        assertFalse(escrow.claimFunded(last), "one pass examines at most FUND_STEPS entries");
        escrow.fundQueue(pid, n);                                  // anyone can advance the rest
        assertTrue(escrow.claimFunded(last));
        assertEq(escrow.queueHead(pid), escrow.queueLength(pid));
    }

    function test_reserve_withdrawal_never_touches_set_aside_payouts() public {
        uint256 pid = _register(3 * PAYOUT);
        _open(SID, user);
        vm.prank(user);
        uint256 cid = escrow.challenge{value: CBOND}(SID, pid);
        vm.prank(provider);
        escrow.retirePromise(pid);
        vm.warp(block.timestamp + escrow.CHALLENGE_WINDOW() + 1);
        vm.prank(provider);
        vm.expectRevert(bytes("open challenges"));
        escrow.withdrawReserve(pid);
        uint256 before = user.balance;
        vm.prank(verifier);
        escrow.submitVerdict(cid, true);
        assertEq(user.balance, before + PAYOUT + CBOND);
        uint256 pBefore = provider.balance;
        vm.prank(provider);
        escrow.withdrawReserve(pid);
        assertEq(provider.balance, pBefore + 2 * PAYOUT, "only the free reserve leaves");
    }

    function test_retired_promise_accepts_top_up_only_while_claims_are_open() public {
        uint256 pid = _register(PAYOUT);
        _open(SID, user);
        _open(SID2, user);
        vm.startPrank(user);
        escrow.challenge{value: CBOND}(SID, pid);
        uint256 waiting = escrow.challenge{value: CBOND}(SID2, pid);
        vm.stopPrank();
        vm.prank(provider);
        escrow.retirePromise(pid);
        vm.prank(provider);
        escrow.fundPromise{value: PAYOUT}(pid);                     // allowed: claims still open
        assertTrue(escrow.claimFunded(waiting));
    }

    function test_escrow_balance_equals_its_obligations() public {
        uint256 pid = _register(PAYOUT);
        _open(SID, user);
        _open(SID2, user);
        _open(_sid(5), griefer);
        vm.prank(user);
        uint256 a = escrow.challenge{value: CBOND}(SID, pid);
        vm.prank(user);
        uint256 b = escrow.challenge{value: CBOND}(SID2, pid);
        vm.prank(griefer);
        uint256 c = escrow.challenge{value: CBOND}(_sid(5), pid);
        vm.startPrank(verifier);
        escrow.submitVerdict(b, true);                              // owed
        escrow.submitVerdict(c, false);                             // bond to provider credit
        escrow.submitVerdict(a, true);                              // paid now
        vm.stopPrank();
        vm.prank(provider);
        escrow.fundPromise{value: PAYOUT}(pid);                     // pays b as credit
        (, , , , uint256 reserve, , ) = escrow.promises(pid);
        assertEq(address(escrow).balance, reserve + escrow.bonds(provider) + escrow.claimable(user),
                 "free reserve + bond credit + owed credit, nothing more or less");
    }

    function test_recipient_that_refuses_payment_cannot_block_its_verdict() public {
        // its receive() re-enters (and reverts on the guard): the payout becomes withdrawable
        // credit, the verdict lands, and the claim no longer pins the reserve
        uint256 pid = _register(PAYOUT);
        Reenterer attacker = new Reenterer(escrow, pid);
        vm.deal(address(attacker), 1 ether);
        _open(SID, address(attacker));
        uint256 cid = attacker.file{value: CBOND}(SID);
        vm.prank(verifier);
        escrow.submitVerdict(cid, true);
        assertEq(escrow.claimable(address(attacker)), PAYOUT + CBOND);
        assertEq(escrow.openChallenges(pid), 0);
    }

    function test_owed_claim_gets_its_bond_back_at_the_verdict() public {
        uint256 pid = _register(PAYOUT);
        _open(SID, user);
        _open(SID2, user);
        vm.startPrank(user);
        escrow.challenge{value: CBOND}(SID, pid);                  // takes the only payout
        uint256 owed = escrow.challenge{value: CBOND}(SID2, pid);
        vm.stopPrank();
        vm.prank(verifier);
        escrow.submitVerdict(owed, true);
        assertEq(escrow.claimable(user), CBOND, "bond returned at once; only the payout is owed");
        vm.prank(provider);
        escrow.fundPromise{value: PAYOUT}(pid);
        assertEq(escrow.claimable(user), CBOND + PAYOUT);
    }

    function test_withdrawal_releases_its_payout_to_the_next_waiting_claim() public {
        uint256 pid = _register(PAYOUT);
        _open(SID, user);
        _open(SID2, user);
        vm.startPrank(user);
        uint256 first = escrow.challenge{value: CBOND}(SID, pid);
        uint256 second = escrow.challenge{value: CBOND}(SID2, pid);
        vm.stopPrank();
        assertFalse(escrow.claimFunded(second));
        vm.warp(block.timestamp + escrow.VERDICT_WINDOW() + 1);
        vm.prank(user);
        escrow.withdrawChallenge(first);                           // verifier outage exit
        assertTrue(escrow.claimFunded(second), "the released payout funds the next claim");
    }

    function test_receipt_is_bound_to_its_chain() public {
        uint256 pid = _register(PAYOUT);
        _openKeyed(SID, user, KEY);
        bytes memory sig = _sign(escrow, KEY, SID, 7, CHAIN);      // signed for this chain id
        vm.chainId(8453);
        vm.prank(user);
        vm.expectRevert(bytes("bad receipt signature"));
        escrow.challengeWithReceipt{value: CBOND}(SID, pid, 7, CHAIN, sig);
    }

    /// LIMITATION (documented, not a fix): the provider sees a violation first. Claims it files
    /// through sessions naming a party it controls, filed before the user's, are funded first and
    /// can take the whole free reserve; the user's later claim waits, owed. Funding in filing order
    /// protects claims already filed; it cannot stop a provider that files first. The drain is
    /// visible on chain (the queue and the free reserve are public).
    function test_limitation_provider_filing_first_takes_the_free_reserve() public {
        uint256 pid = _register(PAYOUT);
        _open(_sid(50), sybil);
        vm.prank(sybil);
        uint256 own = escrow.challenge{value: CBOND}(_sid(50), pid);
        _open(SID, user);
        vm.prank(user);
        uint256 victim = escrow.challenge{value: CBOND}(SID, pid);
        vm.startPrank(verifier);
        escrow.submitVerdict(own, true);
        escrow.submitVerdict(victim, true);
        vm.stopPrank();
        (, , , , Escrow.Status st, ) = escrow.challenges(victim);
        assertEq(uint256(st), uint256(Escrow.Status.Owed), "the user is owed until the reserve is refilled");
        assertEq(escrow.claimable(user), CBOND, "but gets the bond back");
    }
}

contract Reenterer {
    Escrow escrow;
    uint256 pid;
    constructor(Escrow e, uint256 p) { escrow = e; pid = p; }
    function file(bytes32 sid) external payable returns (uint256) {
        return escrow.challenge{value: msg.value}(sid, pid);
    }
    receive() external payable {
        escrow.fundQueue(pid, 1);
    }
}
