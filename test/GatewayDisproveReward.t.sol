// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {GatewayFixture} from "./GatewayFixture.sol";
import {IGateway} from "../src/interfaces/IGateway.sol";

/// Cheatcode missing from the pinned forge-std.
interface VmCool {
    function cool(address target) external;
}

/// Disprove rewards are paid out of the stake slashed for that disprove, and a shortfall or a failing reward
/// transfer never keeps the disprove from being recorded.
contract GatewayDisproveRewardTest is GatewayFixture {
    uint256 constant CHALLENGER_MIN = 0.0125 ether;
    uint256 constant DISPROVER_MIN = 0.0025 ether;
    uint256 constant SLASH = 0.03 ether;

    /// Leaves the operator with `remaining` stake, after a committee-approved unlock.
    function leaveStake(uint256 remaining) internal {
        bytes[] memory sigs = committeeSign(gateway.getUnlockStakeDigestNonced(operator, STAKE, 1));
        gateway.unlockOperatorStake(operator, STAKE, 1, sigs);
        vm.prank(operator);
        stakes.unstake(STAKE - remaining);
    }

    /// Sends the disprove and checks that it is recorded, that the event states what was paid, and that the
    /// Gateway paid no more than it received from the slash.
    function settle(uint256 i, bool challenged) internal returns (uint256 challengerPaid, uint256 disproverPaid) {
        bytes memory data = quickChallengeCall(i, challenged);
        uint256 stakeBefore = stakes.stakeOf(operator);
        uint256 gatewayBefore = stakeToken.balanceOf(address(gateway));
        uint256 challengerBefore = stakeToken.balanceOf(CHALLENGER);
        uint256 disproverBefore = stakeToken.balanceOf(DISPROVER);
        vm.recordLogs();
        callAsMember(data);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        challengerPaid = stakeToken.balanceOf(CHALLENGER) - challengerBefore;
        disproverPaid = stakeToken.balanceOf(DISPROVER) - disproverBefore;
        uint256 slashed = stakeBefore - stakes.stakeOf(operator);
        assertEq(uint8(withdrawStatus(i)), uint8(IGateway.WithdrawStatus.Disproved));
        assertLe(challengerPaid + disproverPaid, slashed, "paid more than slashed");
        assertEq(stakeToken.balanceOf(address(gateway)), gatewayBefore + slashed - challengerPaid - disproverPaid);

        Vm.Log memory log = logs[logs.length - 1];
        assertEq(log.topics[0], IGateway.WithdrawDisproved.selector);
        (,,,, address challenger, address disprover, uint256 challengerAmount, uint256 disproverAmount) = abi.decode(
            log.data, (IGateway.DisproveTxType, uint256, bytes32, bytes32, address, address, uint256, uint256)
        );
        assertEq(challenger, challenged ? CHALLENGER : address(0));
        assertEq(disprover, DISPROVER);
        assertEq(challengerAmount, challengerPaid, "event challenger amount");
        assertEq(disproverAmount, disproverPaid, "event disprover amount");
    }

    function assertPaid(uint256 i, bool challenged, uint256 challengerExpected, uint256 disproverExpected) internal {
        (uint256 challengerPaid, uint256 disproverPaid) = settle(i, challenged);
        assertEq(challengerPaid, challengerExpected);
        assertEq(disproverPaid, disproverExpected);
    }

    /// One minimum stake covers two slashes; every further disprove is still recorded, and pays nothing.
    function test_everyGraphOnOneStakeCanBeDisproved() public {
        for (uint256 i = 0; i < 5; i++) {
            postGraph(INSTANCE, i);
        }
        assertPaid(0, true, CHALLENGER_MIN, DISPROVER_MIN);
        assertPaid(1, true, CHALLENGER_MIN, DISPROVER_MIN);
        assertEq(stakes.stakeOf(operator), 0);
        uint256 gatewayBalance = stakeToken.balanceOf(address(gateway));
        assertEq(gatewayBalance, 2 * (SLASH - CHALLENGER_MIN - DISPROVER_MIN));
        for (uint256 i = 2; i < 5; i++) {
            assertPaid(i, true, 0, 0);
        }
        assertEq(stakeToken.balanceOf(address(gateway)), gatewayBalance);
    }

    function test_disproveAfterUnstakeIsRecorded() public {
        postGraph(INSTANCE, 0);
        leaveStake(0);
        assertPaid(0, true, 0, 0);
    }

    /// The operator can also have released its key, which then resolves to address(0).
    function test_disproveAfterUnregisterIsRecorded() public {
        postGraph(INSTANCE, 0);
        leaveStake(0);
        vm.prank(operator);
        stakes.unregisterPubkey();
        assertPaid(0, true, 0, 0);
    }

    function test_shortfallIsSplitProRataToTheMinima() public {
        postGraph(INSTANCE, 0);
        leaveStake(0.009 ether);
        assertPaid(0, true, 0.0075 ether, 0.0015 ether);
    }

    function test_loneDisproverGetsTheWholeShortSlash() public {
        postGraph(INSTANCE, 0);
        leaveStake(0.001 ether);
        assertPaid(0, false, 0, 0.001 ether);
    }

    function test_absentChallengerIsNotReportedAsPaid() public {
        postGraph(INSTANCE, 0);
        assertPaid(0, false, 0, DISPROVER_MIN);
    }

    /// Stake tokens the Gateway already holds do not top up a short reward.
    function test_gatewayBalanceIsNotSpentOnAShortfall() public {
        postGraph(INSTANCE, 0);
        leaveStake(0);
        stakeToken.mint(address(gateway), 1 ether);
        assertPaid(0, true, 0, 0);
        assertEq(stakeToken.balanceOf(address(gateway)), 1 ether);
    }

    function testFuzz_rewardsNeverExceedTheSlash(uint256 remaining, bool challenged) public {
        remaining = bound(remaining, 0, STAKE);
        postGraph(INSTANCE, 0);
        leaveStake(remaining);
        (uint256 challengerPaid, uint256 disproverPaid) = settle(0, challenged);
        uint256 slashed = remaining < SLASH ? remaining : SLASH;
        uint256 owed = challenged ? CHALLENGER_MIN + DISPROVER_MIN : DISPROVER_MIN;
        assertEq(challengerPaid + disproverPaid, slashed < owed ? slashed : owed);
        // 5 : 1, up to one wei of rounding
        if (challenged) assertApproxEqAbs(challengerPaid, 5 * disproverPaid, 6);
    }

    function test_revertingRewardTransferPaysTheOtherPartyAndRecords() public {
        postGraph(INSTANCE, 0);
        vm.mockCallRevert(address(stakeToken), abi.encodeCall(IERC20.transfer, (CHALLENGER, CHALLENGER_MIN)), "blocked");
        assertPaid(0, true, 0, DISPROVER_MIN);
    }

    function test_rewardTransferReturningFalseIsReportedAsUnpaid() public {
        postGraph(INSTANCE, 0);
        vm.mockCall(address(stakeToken), abi.encodeCall(IERC20.transfer, (DISPROVER, DISPROVER_MIN)), abi.encode(false));
        assertPaid(0, true, CHALLENGER_MIN, 0);
    }

    /// The caught transfer must not let the caller skip a reward by limiting the gas.
    function test_gasLimitCannotSkipAReward() public {
        postGraph(INSTANCE, 0);
        bytes memory data = quickChallengeCall(0, true);
        uint256 succeeded;
        uint256 failed;
        for (uint256 gasLimit = 60_000; gasLimit < 500_000; gasLimit += 250) {
            uint256 snapshot = vm.snapshotState();
            VmCool(address(vm)).cool(address(stakeToken)); // the dearest transfer leaves the most gas behind when it runs out
            vm.prank(member);
            (bool ok,) = address(gateway).call{gas: gasLimit}(data);
            if (ok) {
                succeeded++;
                assertEq(stakeToken.balanceOf(CHALLENGER), CHALLENGER_MIN);
                assertEq(stakeToken.balanceOf(DISPROVER), DISPROVER_MIN);
            } else {
                failed++;
            }
            vm.revertToState(snapshot);
        }
        assertGt(succeeded, 0);
        assertGt(failed, 0);
    }
}
