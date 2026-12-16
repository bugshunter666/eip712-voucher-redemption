// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ClaimVault, IERC20} from "../contracts/ClaimVault.sol";

contract MockERC20 is IERC20 {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract ClaimVaultTest is Test {
    ClaimVault vault;
    ClaimVault vaultB;
    MockERC20 token;

    uint256 constant SIGNER_PK = 0xA11CE;
    address signer;
    address player = address(0xB0B);
    bytes32 constant CAMPAIGN = keccak256("season-1");

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        token = new MockERC20();
        vault = new ClaimVault(IERC20(address(token)), signer, 1_000e18, 5_000e18);
        token.mint(address(vault), 100_000e18);
        vm.warp(1_700_000_000);
    }

    function _sign(ClaimVault v, ClaimVault.Claim memory c, uint256 pk) internal view returns (bytes memory) {
        bytes32 d = v.digest(c);
        (uint8 sigV, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, sigV);
    }

    function _claim(uint256 amount, uint256 nonce) internal view returns (ClaimVault.Claim memory) {
        return ClaimVault.Claim({
            account: player,
            amount: amount,
            nonce: nonce,
            expiry: block.timestamp + 1 hours,
            campaignId: CAMPAIGN
        });
    }

    function testRedeemTransfers() public {
        ClaimVault.Claim memory c = _claim(100e18, 1);
        vault.redeem(c, _sign(vault, c, SIGNER_PK));
        assertEq(token.balanceOf(player), 100e18);
        assertTrue(vault.nonceUsed(CAMPAIGN, 1));
    }

    function testReplayReverts() public {
        ClaimVault.Claim memory c = _claim(100e18, 1);
        bytes memory sig = _sign(vault, c, SIGNER_PK);
        vault.redeem(c, sig);
        vm.expectRevert(ClaimVault.AlreadyUsed.selector);
        vault.redeem(c, sig);
    }

    function testExpiredReverts() public {
        ClaimVault.Claim memory c = _claim(100e18, 2);
        bytes memory sig = _sign(vault, c, SIGNER_PK);
        vm.warp(c.expiry + 1);
        vm.expectRevert(ClaimVault.Expired.selector);
        vault.redeem(c, sig);
    }

    function testWrongSignerReverts() public {
        ClaimVault.Claim memory c = _claim(100e18, 3);
        bytes memory sig = _sign(vault, c, 0xBEEF);
        vm.expectRevert(ClaimVault.BadSignature.selector);
        vault.redeem(c, sig);
    }

    function testTamperedAmountReverts() public {
        ClaimVault.Claim memory c = _claim(100e18, 4);
        bytes memory sig = _sign(vault, c, SIGNER_PK);
        c.amount = 10_000e18;
        vm.expectRevert(ClaimVault.BadSignature.selector);
        vault.redeem(c, sig);
    }

    function testCrossContractReplayReverts() public {
        vaultB = new ClaimVault(IERC20(address(token)), signer, 1_000e18, 5_000e18);
        ClaimVault.Claim memory c = _claim(100e18, 5);
        bytes memory sig = _sign(vault, c, SIGNER_PK);
        vm.expectRevert(ClaimVault.BadSignature.selector);
        vaultB.redeem(c, sig);
    }

    function testCrossChainReplayReverts() public {
        vm.chainId(8453);
        vaultB = new ClaimVault(IERC20(address(token)), signer, 1_000e18, 5_000e18);
        ClaimVault.Claim memory c = _claim(100e18, 6);
        bytes memory sig = _sign(vaultB, c, SIGNER_PK);
        vm.chainId(1);
        vm.expectRevert(ClaimVault.BadSignature.selector);
        vault.redeem(c, sig);
    }

    function testPerAccountDailyCap() public {
        ClaimVault.Claim memory c = _claim(900e18, 7);
        vault.redeem(c, _sign(vault, c, SIGNER_PK));
        ClaimVault.Claim memory c2 = _claim(200e18, 8);
        bytes memory sig2 = _sign(vault, c2, SIGNER_PK);
        vm.expectRevert(ClaimVault.PerAccountCap.selector);
        vault.redeem(c2, sig2);
    }

    function testGlobalDailyCap() public {
        for (uint256 i = 0; i < 5; i++) {
            ClaimVault.Claim memory c = ClaimVault.Claim({
                account: address(uint160(1000 + i)),
                amount: 1_000e18,
                nonce: 100 + i,
                expiry: block.timestamp + 1 hours,
                campaignId: CAMPAIGN
            });
            vault.redeem(c, _sign(vault, c, SIGNER_PK));
        }
        ClaimVault.Claim memory c = _claim(1, 200);
        bytes memory sig = _sign(vault, c, SIGNER_PK);
        vm.expectRevert(ClaimVault.GlobalCap.selector);
        vault.redeem(c, sig);
    }

    function testCapResetsNextDay() public {
        ClaimVault.Claim memory c = _claim(1_000e18, 9);
        vault.redeem(c, _sign(vault, c, SIGNER_PK));
        vm.warp(block.timestamp + 1 days);
        ClaimVault.Claim memory c2 = _claim(1_000e18, 10);
        vault.redeem(c2, _sign(vault, c2, SIGNER_PK));
        assertEq(token.balanceOf(player), 2_000e18);
    }

    function testPauseBlocks() public {
        vault.setPaused(true);
        ClaimVault.Claim memory c = _claim(10e18, 11);
        bytes memory sig = _sign(vault, c, SIGNER_PK);
        vm.expectRevert(ClaimVault.Paused.selector);
        vault.redeem(c, sig);
    }
}
