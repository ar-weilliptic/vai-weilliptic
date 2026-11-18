// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title  Escrow — promise reserves, session commitments, challenge & settlement (stage 1).
/// @notice The MONEY layer only. Traces live off-chain; their keccak hash is committed here so the
///         off-chain store can hold data it cannot forge (the binding invariant, I1). The `verifier`
///         is a trusted role in stage 1 — the centralized shortcut to remove later via optimistic
///         dispute / TEE.
///
///         Sessions commit in two phases: `openSession` at session start (coverage becomes a
///         visible on-chain fact before any covered action runs) and `commitTrace` at session end.
///         A challenged provider sends the session's records and parameters privately to the
///         trusted verifier within three days of filing; that deadline is enforced off chain by
///         the verifier, which settles every accepted challenge. Missing, late, or mismatching
///         evidence settles as a violation. If no verdict arrives within VERDICT_WINDOW, the
///         challenger may withdraw the bond: nobody is slashed and the pair stays challengeable.
///
///         Promise lifecycle: registered born-funded with a per-promise reserve; `retirePromise`
///         closes new coverage and starts the withdrawal cooldown. Coverage is fixed at session
///         open: a promise covers a session iff it was registered at or before the session opened
///         and not yet retired.
///
///         Claims are funded in filing order. `reserve` is the FREE reserve: filing a claim sets one
///         payout aside for it when the free reserve covers it and no earlier claim is waiting;
///         otherwise the claim waits in the promise's queue and is funded, oldest first, as money
///         returns (a satisfied verdict, a withdrawal) or arrives (`fundPromise`, `fundQueue`). A
///         violation verdict pays from the claim's set-aside payout; on an unfunded claim it is
///         recorded as owed and paid (as withdrawable credit) when the queue reaches it. Filing never
///         fails for lack of funds, so no later claim, by a provider or anyone else, can push an
///         earlier one out of its window or win a race to the reserve.
///
///         Receipts. `openSessionWithKey` registers a per-session receipt key. The provider's SDK
///         signs, for each record, the running record-chain hash over the session's first n records.
///         `challengeWithReceipt` stores such a receipt after checking its signature here; the
///         verifier rules a violation when the provider's committed trace does not reproduce it.
///
///         Clocks. CHALLENGE_WINDOW runs from `commitTrace` — committing is what starts the
///         provider's clock toward expiry, so an uncommitted session stays challengeable
///         indefinitely (the provider ends its own exposure by committing). A retired promise
///         accepts claims only until retiredAt + CHALLENGE_WINDOW, which makes the reserve
///         withdrawal gate a plain timestamp.
contract Escrow {
    enum Status { None, Open, Valid, Invalid, Withdrawn, Owed }

    struct Promise {
        address provider;
        bytes32 predicateHash;   // binds the predicate logic (aa_commons), so meaning can't be equivocated
        bytes32 paramsHash;      // binds the promise parameters
        uint256 payout;          // compensation + bounty paid per valid challenge
        uint256 reserve;         // FREE reserve; each funded claim's payout is set aside apart from it
        uint64  registeredAt;    // coverage is fixed at session open: only earlier promises cover it
        uint64  retiredAt;       // 0 = live; set once by retirePromise
    }

    struct SessionCommit {
        address provider;
        address party;           // the ONLY address allowed to challenge (privacy: your own session)
        bytes32 traceHash;       // commits the off-chain trace -> tamper evidence; zero until committed
        uint64  openedAt;        // openSession timestamp — the user-visible coverage receipt
        uint64  committedAt;     // commitTrace timestamp — starts the challenge window
        bool exists;
    }

    struct Challenge {
        bytes32 sessionId;
        uint256 promiseId;
        address challenger;
        uint256 bond;            // forfeited if the challenge is invalid (anti-spam)
        Status status;
        uint64  challengedAt;    // filing time: starts the evidence deadline and the verdict window
    }

    struct TraceCheckpoint {
        uint256 recordCount;
        bytes32 prefixHash;
    }

    /// A signed statement by the session key: the session's first `recordCount` records hash to
    /// `chainHash` under the record chain (aa_commons.receipts).
    struct ClaimReceipt {
        uint64  recordCount;
        bytes32 chainHash;
    }

    // windows (stage 1 constants; per-promise parameters deferred)
    uint64 public constant VERDICT_WINDOW   = 10 days;  // no verdict by then -> challenger exits with bond
    uint64 public constant CHALLENGE_WINDOW = 30 days;  // claims accepted this long after commitTrace / retiredAt
    uint256 public constant FUND_STEPS = 8;              // queue entries examined per automatic funding pass
    uint256 internal constant PAY_GAS = 50_000;          // stipend for pushed payments (fallback: credit)
    bytes32 public constant RECEIPT_TYPEHASH = keccak256("VAI record receipt v1");

    address public owner;
    address public verifier;

    mapping(address => uint256) public bonds;            // provider => forfeited-challenge-bond credit
    mapping(uint256 => Promise) public promises;
    mapping(bytes32 => SessionCommit) public sessions;
    mapping(uint256 => Challenge) public challenges;
    mapping(bytes32 => TraceCheckpoint[]) public traceCheckpoints;
    mapping(bytes32 => bool) public resolved;            // (sessionId, promiseId) paid or final trace cleared
    mapping(bytes32 => bool) public pairChallenged;      // (sessionId, promiseId) has a live challenge
    mapping(uint256 => uint256) public openChallenges;   // promiseId => live or owed challenges (gates withdrawal)
    mapping(bytes32 => address) public sessionKey;       // sessionId => receipt key (zero: no receipts)
    mapping(uint256 => ClaimReceipt) public claimReceipts; // challengeId => receipt filed with it
    mapping(uint256 => bool) public claimFunded;         // challengeId => payout set aside for it
    mapping(uint256 => uint256[]) internal claimQueue;   // promiseId => challengeIds in filing order
    mapping(uint256 => uint256) public queueHead;        // promiseId => first queue entry not yet funded
    mapping(address => uint256) public claimable;        // owed payouts paid when funds reached them
    bool private _entered;
    uint256 public nextPromiseId = 1;
    uint256 public nextChallengeId = 1;

    event BondWithdrawn(address indexed provider, uint256 amount);
    event PromiseRegistered(uint256 indexed promiseId, address indexed provider, bytes32 predicateHash, bytes32 paramsHash, uint256 payout, uint256 reserve);
    event PromiseFunded(uint256 indexed promiseId, uint256 amount, uint256 reserve);
    event PromiseRetired(uint256 indexed promiseId, uint64 retiredAt);
    event ReserveWithdrawn(uint256 indexed promiseId, uint256 amount);
    event SessionOpened(bytes32 indexed sessionId, address indexed provider, address party);
    event TraceCommitted(bytes32 indexed sessionId, bytes32 traceHash);
    event TraceCheckpointed(bytes32 indexed sessionId, uint256 recordCount, bytes32 prefixHash);
    event Challenged(uint256 indexed challengeId, bytes32 indexed sessionId, uint256 indexed promiseId, address challenger, uint256 bond);
    event Verdict(uint256 indexed challengeId, bool violated, uint256 paidToChallenger);
    event ChallengeWithdrawn(uint256 indexed challengeId);
    event SessionKeyRegistered(bytes32 indexed sessionId, address key);
    event ClaimFunded(uint256 indexed challengeId, uint256 indexed promiseId);
    event ClaimReleased(uint256 indexed challengeId, uint256 indexed promiseId);
    event OwedPaid(uint256 indexed challengeId, address indexed challenger, uint256 amount);
    event ClaimableWithdrawn(address indexed account, uint256 amount);
    event PaymentCredited(address indexed account, uint256 amount);

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    modifier onlyVerifier() { require(msg.sender == verifier, "not verifier"); _; }
    modifier nonReentrant() {
        require(!_entered, "reentrant call");
        _entered = true;
        _;
        _entered = false;
    }

    constructor(address _verifier) {
        owner = msg.sender;
        verifier = _verifier;
    }

    function setVerifier(address _verifier) external onlyOwner {
        verifier = _verifier;
    }

    // ── promise lifecycle ─────────────────────────────────────────────────────
    /// Register born-funded: the initial reserve rides in msg.value and must cover at least one
    /// payout, so a promise is in force from its first block and solvency is checkable by anyone.
    function registerPromise(bytes32 predicateHash, bytes32 paramsHash, uint256 payout)
        external payable returns (uint256 promiseId)
    {
        require(payout > 0, "zero payout");
        require(msg.value >= payout, "initial reserve below payout");
        promiseId = nextPromiseId++;
        promises[promiseId] = Promise(msg.sender, predicateHash, paramsHash, payout, msg.value,
                                      uint64(block.timestamp), 0);
        emit PromiseRegistered(promiseId, msg.sender, predicateHash, paramsHash, payout, msg.value);
    }

    /// Top up the free reserve (anyone; a top-up is a gift) and fund waiting claims in filing
    /// order. A retired promise accepts top-ups only while claims against it are still open.
    function fundPromise(uint256 promiseId) external payable nonReentrant {
        Promise storage p = promises[promiseId];
        require(p.provider != address(0), "no promise");
        require(p.retiredAt == 0 || openChallenges[promiseId] > 0, "promise retired");
        require(msg.value > 0, "zero amount");
        p.reserve += msg.value;
        emit PromiseFunded(promiseId, msg.value, p.reserve);
        _fundQueue(promiseId, FUND_STEPS);
    }

    /// Advance the funding queue by up to `maxSteps` entries (anyone). Needed only when more claims
    /// wait than one automatic pass examines.
    function fundQueue(uint256 promiseId, uint256 maxSteps) external nonReentrant {
        _fundQueue(promiseId, maxSteps);
    }

    function queueLength(uint256 promiseId) external view returns (uint256) {
        return claimQueue[promiseId].length;
    }

    function queueAt(uint256 promiseId, uint256 index) external view returns (uint256) {
        return claimQueue[promiseId][index];
    }

    /// Close new coverage and start the withdrawal cooldown. Sessions opened before retiredAt stay
    /// challengeable until retiredAt + CHALLENGE_WINDOW; sessions opened after are not covered.
    function retirePromise(uint256 promiseId) external {
        Promise storage p = promises[promiseId];
        require(msg.sender == p.provider, "not promise provider");
        require(p.retiredAt == 0, "already retired");
        p.retiredAt = uint64(block.timestamp);
        emit PromiseRetired(promiseId, p.retiredAt);
    }

    /// The exit that cannot outrun a claim: gated on the cooldown AND zero live challenges, so a
    /// victim who files within the window is always paid from still-locked money.
    function withdrawReserve(uint256 promiseId) external nonReentrant {
        Promise storage p = promises[promiseId];
        require(msg.sender == p.provider, "not promise provider");
        require(p.retiredAt != 0, "not retired");
        require(block.timestamp > p.retiredAt + CHALLENGE_WINDOW, "cooldown");
        require(openChallenges[promiseId] == 0, "open challenges");
        uint256 amount = p.reserve;
        require(amount > 0, "empty reserve");
        p.reserve = 0;                                      // effects
        (bool ok, ) = msg.sender.call{value: amount}("");   // interaction last
        require(ok, "transfer failed");
        emit ReserveWithdrawn(promiseId, amount);
    }

    /// Forfeited challenge bonds accrue as withdrawable credit.
    function withdrawBond(uint256 amount) external nonReentrant {
        require(bonds[msg.sender] >= amount, "exceeds credit");
        bonds[msg.sender] -= amount;                        // effects
        (bool ok, ) = msg.sender.call{value: amount}("");   // interaction last
        require(ok, "transfer failed");
        emit BondWithdrawn(msg.sender, amount);
    }

    /// Owed payouts (a violation verdict reached before funds did) accrue as withdrawable credit.
    function withdrawClaimable() external nonReentrant {
        uint256 amount = claimable[msg.sender];
        require(amount > 0, "nothing claimable");
        claimable[msg.sender] = 0;                          // effects
        (bool ok, ) = msg.sender.call{value: amount}("");   // interaction last
        require(ok, "transfer failed");
        emit ClaimableWithdrawn(msg.sender, amount);
    }

    // ── session commitment (two phases) ───────────────────────────────────────
    /// Phase 1, at session START. Coverage means exactly "opened on chain" — the party can check
    /// this receipt (and that `party` is their address) before trusting the session.
    function openSession(bytes32 sessionId, address party) external {
        _openSession(sessionId, party);
    }

    /// Open a session whose records the provider's SDK will acknowledge with receipts signed by
    /// `key`, a fresh key generated for this session.
    function openSessionWithKey(bytes32 sessionId, address party, address key) external {
        require(key != address(0), "zero receipt key");
        _openSession(sessionId, party);
        sessionKey[sessionId] = key;
        emit SessionKeyRegistered(sessionId, key);
    }

    function _openSession(bytes32 sessionId, address party) internal {
        require(!sessions[sessionId].exists, "session exists");
        sessions[sessionId] = SessionCommit(msg.sender, party, bytes32(0), uint64(block.timestamp), 0, true);
        emit SessionOpened(sessionId, msg.sender, party);
    }

    /// Phase 2, at session END. Committing starts the challenge window; an opened session whose
    /// hash never lands stays challengeable indefinitely; without a final commitment the provider
    /// cannot supply matching evidence, so a challenge settles as a violation.
    function commitTrace(bytes32 sessionId, bytes32 traceHash) external {
        SessionCommit storage s = sessions[sessionId];
        require(s.exists, "no session");
        require(msg.sender == s.provider, "not session provider");
        require(s.traceHash == bytes32(0), "trace already committed");
        require(traceHash != bytes32(0), "zero trace hash");
        s.traceHash = traceHash;
        s.committedAt = uint64(block.timestamp);
        emit TraceCommitted(sessionId, traceHash);
    }

    /// Anchor a cumulative prefix without finalizing the session or starting its challenge clock.
    /// The trusted verifier checks EVERY historical prefix against the eventual final trace.
    function checkpointTrace(bytes32 sessionId, uint256 recordCount, bytes32 prefixHash) external {
        SessionCommit storage s = sessions[sessionId];
        require(s.exists, "no session");
        require(msg.sender == s.provider, "not session provider");
        require(s.traceHash == bytes32(0), "trace already committed");
        require(recordCount > 0, "empty checkpoint");
        require(prefixHash != bytes32(0), "zero checkpoint hash");
        TraceCheckpoint[] storage checkpoints = traceCheckpoints[sessionId];
        require(checkpoints.length == 0 || recordCount > checkpoints[checkpoints.length - 1].recordCount,
                "checkpoint count not increasing");
        checkpoints.push(TraceCheckpoint(recordCount, prefixHash));
        emit TraceCheckpointed(sessionId, recordCount, prefixHash);
    }

    function checkpointCount(bytes32 sessionId) external view returns (uint256) {
        return traceCheckpoints[sessionId].length;
    }

    // ── challenger side ───────────────────────────────────────────────────────
    function challenge(bytes32 sessionId, uint256 promiseId)
        external payable nonReentrant returns (uint256 challengeId)
    {
        challengeId = _file(sessionId, promiseId);
    }

    /// File a claim together with the newest receipt the party holds for the session. The receipt
    /// must be signed by the session's registered key over this chain, this escrow, and the session.
    function challengeWithReceipt(bytes32 sessionId, uint256 promiseId, uint64 recordCount,
                                  bytes32 chainHash, bytes calldata signature)
        external payable nonReentrant returns (uint256 challengeId)
    {
        require(recordCount > 0, "empty receipt");
        address key = sessionKey[sessionId];
        require(key != address(0), "session has no receipt key");
        require(_recover(receiptDigest(sessionId, recordCount, chainHash), signature) == key,
                "bad receipt signature");
        challengeId = _file(sessionId, promiseId);
        claimReceipts[challengeId] = ClaimReceipt(recordCount, chainHash);
    }

    /// The 32-byte message a receipt signs (EIP-191 personal_sign over this digest).
    function receiptDigest(bytes32 sessionId, uint64 recordCount, bytes32 chainHash)
        public view returns (bytes32)
    {
        return keccak256(abi.encode(RECEIPT_TYPEHASH, block.chainid, address(this), sessionId,
                                    uint256(recordCount), chainHash));
    }

    function _file(bytes32 sessionId, uint256 promiseId) internal returns (uint256 challengeId) {
        SessionCommit memory s = sessions[sessionId];
        require(s.exists, "no session");
        require(msg.sender == s.party, "not session party");   // privacy: only a party may challenge
        Promise memory p = promises[promiseId];
        require(p.provider != address(0), "no promise");
        // BINDING (I1): the challenged promise must belong to the SAME provider who ran the session.
        require(p.provider == s.provider, "promise/session provider mismatch");
        // coverage is fixed at session open: what was registered when you started is the deal
        require(p.registeredAt <= s.openedAt, "promise postdates session");
        if (p.retiredAt != 0) {
            require(s.openedAt <= p.retiredAt, "session not covered (retired)");
            require(block.timestamp <= p.retiredAt + CHALLENGE_WINDOW, "retirement claims closed");
        }
        // the challenge window runs from commit; an uncommitted session has no expiry
        if (s.committedAt != 0) {
            require(block.timestamp <= s.committedAt + CHALLENGE_WINDOW, "challenge window closed");
        }
        bytes32 k = _pairKey(sessionId, promiseId);
        require(!resolved[k], "pair already resolved");        // completed adjudications cannot be reopened
        // one LIVE challenge per pair: a second concurrent filing can never pay (the pair pays at
        // most once) but would pin openChallenges and freeze the reserve withdrawal at dust cost.
        require(!pairChallenged[k], "pair already challenged");
        require(msg.value > 0, "zero challenge bond");
        challengeId = nextChallengeId++;
        challenges[challengeId] = Challenge(sessionId, promiseId, msg.sender, msg.value, Status.Open,
                                            uint64(block.timestamp));
        pairChallenged[k] = true;
        openChallenges[promiseId] += 1;
        emit Challenged(challengeId, sessionId, promiseId, msg.sender, msg.value);
        claimQueue[promiseId].push(challengeId);           // funded in filing order, now or later
        _fundQueue(promiseId, FUND_STEPS);
    }

    // ── challenger exit ───────────────────────────────────────────────────────
    /// Challenger exit when no verdict came within the verdict window (verifier outage).
    /// Bond back, nobody slashed, the pair stays challengeable; a set-aside payout returns to the
    /// free reserve and funds the next waiting claim.
    function withdrawChallenge(uint256 challengeId) external nonReentrant {
        Challenge storage c = challenges[challengeId];
        require(c.status == Status.Open, "not open");
        require(msg.sender == c.challenger, "not challenger");
        require(block.timestamp > c.challengedAt + VERDICT_WINDOW, "no exit yet");
        c.status = Status.Withdrawn;                           // effects
        pairChallenged[_pairKey(c.sessionId, c.promiseId)] = false;
        openChallenges[c.promiseId] -= 1;
        _release(challengeId, c.promiseId);
        _fundQueue(c.promiseId, FUND_STEPS);
        _pay(c.challenger, c.bond);                            // interaction last
        emit ChallengeWithdrawn(challengeId);
    }

    // ── verifier (trusted role, stage 1) ──────────────────────────────────────
    function submitVerdict(uint256 challengeId, bool violated) external onlyVerifier nonReentrant {
        Challenge storage c = challenges[challengeId];
        require(c.status == Status.Open, "not open");          // double-verdict guard
        if (violated) {
            _slash(c, challengeId);
        } else {
            // A satisfied verdict evaluates the complete committed trace, so it needs the final
            // commitment and closes the pair. The challenge bond is forfeited to the provider as
            // withdrawable credit (pull over push).
            require(sessions[c.sessionId].traceHash != bytes32(0), "trace not final");
            c.status = Status.Invalid;
            bytes32 k = _pairKey(c.sessionId, c.promiseId);
            resolved[k] = true;
            pairChallenged[k] = false;
            openChallenges[c.promiseId] -= 1;
            bonds[sessions[c.sessionId].provider] += c.bond;
            _release(challengeId, c.promiseId);
            _fundQueue(c.promiseId, FUND_STEPS);
            emit Verdict(challengeId, false, 0);
        }
    }

    /// Settlement for a violation verdict. A funded claim is paid its set-aside payout + bond now.
    /// An unfunded claim is recorded as owed; the queue pays it (as withdrawable credit) when it
    /// reaches the claim, so the verdict never waits on, or races for, the reserve.
    function _slash(Challenge storage c, uint256 challengeId) internal {
        Promise storage p = promises[c.promiseId];
        require(p.provider == sessions[c.sessionId].provider, "provider mismatch");  // defense-in-depth (I1)
        bytes32 k = _pairKey(c.sessionId, c.promiseId);
        require(!resolved[k], "pair already resolved");        // guard concurrent opens on the same pair
        // effects (state first)
        resolved[k] = true;
        pairChallenged[k] = false;
        if (!claimFunded[challengeId]) {
            c.status = Status.Owed;                            // stays in openChallenges until paid
            uint256 bond = c.bond;
            c.bond = 0;                                        // the bond comes back now; only p is owed
            claimable[c.challenger] += bond;
            emit Verdict(challengeId, true, 0);
            _fundQueue(c.promiseId, FUND_STEPS);               // funds may already be free for it
            return;
        }
        c.status = Status.Valid;
        openChallenges[c.promiseId] -= 1;
        claimFunded[challengeId] = false;
        uint256 amount = p.payout + c.bond;                    // compensation + bounty + bond refund
        _pay(c.challenger, amount);                            // interaction last
        emit Verdict(challengeId, true, amount);
    }

    /// Push a payment with a fixed gas stipend and no return-data copy; if the recipient refuses
    /// it, credit it as withdrawable instead, so no recipient can block a verdict or an exit.
    function _pay(address to, uint256 amount) internal {
        bool ok;
        assembly { ok := call(PAY_GAS, to, amount, 0, 0, 0, 0) }
        if (!ok) {
            claimable[to] += amount;
            emit PaymentCredited(to, amount);
        }
    }

    /// Fund waiting claims in filing order, examining at most `maxSteps` queue entries. Entries
    /// already settled (withdrawn, satisfied) are skipped; an owed claim is paid as credit.
    function _fundQueue(uint256 promiseId, uint256 maxSteps) internal {
        Promise storage p = promises[promiseId];
        uint256[] storage queue = claimQueue[promiseId];
        uint256 head = queueHead[promiseId];
        for (uint256 step = 0; step < maxSteps && head < queue.length; step++) {
            uint256 id = queue[head];
            Challenge storage c = challenges[id];
            if (c.status != Status.Open && c.status != Status.Owed) {
                head++;                                        // settled before funds reached it
                continue;
            }
            if (p.reserve < p.payout) break;                   // wait: no claim may jump the queue
            p.reserve -= p.payout;
            head++;
            emit ClaimFunded(id, promiseId);
            if (c.status == Status.Owed) {
                c.status = Status.Valid;
                openChallenges[promiseId] -= 1;
                uint256 amount = p.payout;                     // its bond was returned at the verdict
                claimable[c.challenger] += amount;             // pull payment: no transfer inside the loop
                emit OwedPaid(id, c.challenger, amount);
            } else {
                claimFunded[id] = true;
            }
        }
        queueHead[promiseId] = head;
    }

    /// Return a claim's set-aside payout to the free reserve.
    function _release(uint256 challengeId, uint256 promiseId) internal {
        if (claimFunded[challengeId]) {
            claimFunded[challengeId] = false;
            promises[promiseId].reserve += promises[promiseId].payout;
            emit ClaimReleased(challengeId, promiseId);
        }
    }

    /// ecrecover for a 65-byte EIP-191 signature over a 32-byte digest; rejects malleable s.
    function _recover(bytes32 digest, bytes calldata signature) internal pure returns (address) {
        require(signature.length == 65, "bad signature length");
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "bad signature s");
        require(v == 27 || v == 28, "bad signature v");
        address signer = ecrecover(keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)), v, r, s);
        require(signer != address(0), "bad signature");
        return signer;
    }

    function _pairKey(bytes32 sessionId, uint256 promiseId) internal pure returns (bytes32) {
        return keccak256(abi.encode(sessionId, promiseId));
    }
}
