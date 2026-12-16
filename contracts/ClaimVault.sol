// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title ClaimVault
/// @notice Redeems off-chain rewards against an EIP-712 voucher signed by a backend signer.
/// The domain binds this contract address and the chain id, so a voucher signed for one
/// deployment or one chain cannot be replayed on another.
contract ClaimVault {
    struct Claim {
        address account;
        uint256 amount;
        uint256 nonce;
        uint256 expiry;
        bytes32 campaignId;
    }

    bytes32 private constant CLAIM_TYPEHASH =
        keccak256("Claim(address account,uint256 amount,uint256 nonce,uint256 expiry,bytes32 campaignId)");
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    IERC20 public immutable token;
    address public signer;
    address public owner;
    bool public paused;

    bytes32 private immutable _domainSeparator;

    mapping(bytes32 => mapping(uint256 => bool)) public nonceUsed;
    mapping(address => mapping(uint256 => uint256)) public claimedOnDay;
    mapping(uint256 => uint256) public claimedOnDayTotal;

    uint256 public perAccountDailyCap;
    uint256 public globalDailyCap;

    event Claimed(address indexed account, uint256 amount, uint256 nonce, bytes32 campaignId);

    error Expired();
    error AlreadyUsed();
    error BadSignature();
    error Paused();
    error PerAccountCap();
    error GlobalCap();
    error NotOwner();
    error ZeroAddress();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(IERC20 token_, address signer_, uint256 perAccountDailyCap_, uint256 globalDailyCap_) {
        if (address(token_) == address(0) || signer_ == address(0)) revert ZeroAddress();
        token = token_;
        signer = signer_;
        owner = msg.sender;
        perAccountDailyCap = perAccountDailyCap_;
        globalDailyCap = globalDailyCap_;
        _domainSeparator = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256(bytes("ClaimVault")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparator;
    }

    function hashClaim(Claim calldata c) public pure returns (bytes32) {
        return keccak256(abi.encode(CLAIM_TYPEHASH, c.account, c.amount, c.nonce, c.expiry, c.campaignId));
    }

    function digest(Claim calldata c) public view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", _domainSeparator, hashClaim(c)));
    }

    function redeem(Claim calldata c, bytes calldata signature) external {
        if (paused) revert Paused();
        if (block.timestamp > c.expiry) revert Expired();
        if (nonceUsed[c.campaignId][c.nonce]) revert AlreadyUsed();
        if (_recover(digest(c), signature) != signer) revert BadSignature();

        uint256 day = block.timestamp / 1 days;
        uint256 accountToday = claimedOnDay[c.account][day] + c.amount;
        uint256 globalToday = claimedOnDayTotal[day] + c.amount;
        if (perAccountDailyCap != 0 && accountToday > perAccountDailyCap) revert PerAccountCap();
        if (globalDailyCap != 0 && globalToday > globalDailyCap) revert GlobalCap();

        nonceUsed[c.campaignId][c.nonce] = true;
        claimedOnDay[c.account][day] = accountToday;
        claimedOnDayTotal[day] = globalToday;

        if (!token.transfer(c.account, c.amount)) revert TransferFailed();
        emit Claimed(c.account, c.amount, c.nonce, c.campaignId);
    }

    function setSigner(address s) external onlyOwner {
        if (s == address(0)) revert ZeroAddress();
        signer = s;
    }

    function setCaps(uint256 perAccount, uint256 global) external onlyOwner {
        perAccountDailyCap = perAccount;
        globalDailyCap = global;
    }

    function setPaused(bool p) external onlyOwner {
        paused = p;
    }

    function _recover(bytes32 d, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v < 27) v += 27;
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return address(0);
        return ecrecover(d, v, r, s);
    }
}
