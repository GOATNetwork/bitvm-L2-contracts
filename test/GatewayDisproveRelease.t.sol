// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {GatewayFixture} from "./GatewayFixture.sol";
import {IGateway} from "../src/interfaces/IGateway.sol";
import {BitvmTxParser} from "../src/libraries/BitvmTxParser.sol";
import {MerkleProof} from "../src/libraries/MerkleProof.sol";

/// A graph disproved after initWithdraw gives up its peg-in: the PegBTC supply stays equal to the peg-ins that
/// can still be claimed, and another graph can withdraw.
contract GatewayDisproveReleaseTest is GatewayFixture {
    bytes16 constant OTHER_INSTANCE = bytes16(uint128(2));
    bytes16 constant THIRD_INSTANCE = bytes16(uint128(3));
    uint256 constant LOCK = uint256(PEGIN_SATS) * 1e10;
    address constant OTHER_OPERATOR = address(0x0B);

    function setUp() public override {
        super.setUp();
        // Two more peg-ins give each operator more than the locked amount, all of it backed.
        pegin(OTHER_INSTANCE, operator);
        pegin(THIRD_INSTANCE, OTHER_OPERATOR);
        pegBTC.transfer(operator, LOCK / 4);
        pegBTC.transfer(OTHER_OPERATOR, LOCK / 4);
        vm.prank(operator);
        pegBTC.approve(address(gateway), type(uint256).max);
        vm.prank(OTHER_OPERATOR);
        pegBTC.approve(address(gateway), type(uint256).max);
        postGraph(INSTANCE, 0);
        postGraph(INSTANCE, 1);
        assertBacked(3);
    }

    function init(address by, uint256 i) internal {
        vm.prank(by);
        gateway.initWithdraw(INSTANCE, graphId(i));
    }

    function proceed(uint256 i) internal {
        BitvmTxParser.BitcoinTx memory kickoff = kickoffTx(i);
        MerkleProof.BitcoinTxProof memory kickoffProof = mine(kickoff);
        vm.prank(member);
        gateway.proceedWithdraw(graphId(i), kickoff, kickoffProof);
    }

    function take1(uint256 i) internal {
        BitvmTxParser.BitcoinTx memory take = take1Tx(i);
        MerkleProof.BitcoinTxProof memory takeProof = mine(take);
        vm.prank(member);
        gateway.finishWithdrawHappyPath(graphId(i), take, takeProof);
    }

    function cancel(uint256 i) internal {
        bytes[] memory sigs = committeeSign(gateway.getCancelWithdrawDigestNonced(graphId(i), 1));
        gateway.committeeCancelWithdraw(graphId(i), 1, sigs);
    }

    /// `claimable` counts the peg-ins that PegBTC in existence can still be redeemed for.
    function assertBacked(uint256 claimable) internal view {
        assertEq(pegBTC.totalSupply(), claimable * LOCK, "supply does not match the claimable peg-ins");
    }

    function assertPegin(IGateway.PeginStatus expected) internal view {
        assertEq(uint8(gateway.getPeginData(INSTANCE).status), uint8(expected));
    }

    function assertDisproved(uint256 i) internal view {
        assertEq(uint8(withdrawStatus(i)), uint8(IGateway.WithdrawStatus.Disproved));
    }

    function releaseEvents(Vm.Log[] memory logs) internal pure returns (uint256 count) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == IGateway.DisprovedPeginReleased.selector) count++;
        }
    }

    /// The peg-in goes through a complete withdrawal of graph 1.
    function withdrawThroughTheOtherGraph() internal {
        init(OTHER_OPERATOR, 1);
        assertBacked(3);
        proceed(1);
        assertBacked(2);
        take1(1);
        assertBacked(2);
        assertPegin(IGateway.PeginStatus.Claimed);
    }

    function test_disproveAfterInitReturnsTheLockAndThePegin() public {
        uint256 balance = pegBTC.balanceOf(operator);
        uint256 gatewayBalance = pegBTC.balanceOf(address(gateway));
        init(operator, 0);
        bytes memory data = quickChallengeCall(0, true);
        vm.expectEmit(address(gateway));
        emit IGateway.DisprovedPeginReleased(INSTANCE, graphId(0), operator, LOCK);
        callAsMember(data);

        assertDisproved(0);
        assertPegin(IGateway.PeginStatus.Withdrawable);
        assertEq(pegBTC.balanceOf(operator), balance);
        assertEq(pegBTC.balanceOf(address(gateway)), gatewayBalance);
        assertBacked(3);
        withdrawThroughTheOtherGraph();
    }

    function test_disproveAfterProceedRestoresTheBurnedLockAndThePegin() public {
        uint256 balance = pegBTC.balanceOf(operator);
        init(operator, 0);
        proceed(0);
        assertBacked(2);
        bytes memory data = quickChallengeCall(0, true);
        vm.expectEmit(address(gateway));
        emit IGateway.DisprovedPeginReleased(INSTANCE, graphId(0), operator, LOCK);
        callAsMember(data);

        assertDisproved(0);
        assertPegin(IGateway.PeginStatus.Withdrawable);
        assertEq(pegBTC.balanceOf(operator), balance);
        assertBacked(3);
        withdrawThroughTheOtherGraph();
    }

    /// The release happens once, and the disproved graph cannot withdraw again.
    function test_disprovedGraphIsFinal() public {
        init(operator, 0);
        disprove(0);
        bytes memory again = quickChallengeCall(0, true);
        vm.prank(member);
        (bool ok, bytes memory err) = address(gateway).call(again);
        assertFalse(ok);
        assertEq(bytes4(err), IGateway.AlreadyDisproved.selector);
        vm.expectRevert(IGateway.WithdrawStatusInvalid.selector);
        init(operator, 0);
        bytes[] memory sigs = committeeSign(gateway.getCancelWithdrawDigestNonced(graphId(0), 1));
        vm.expectRevert(IGateway.WithdrawStatusInvalid.selector);
        gateway.committeeCancelWithdraw(graphId(0), 1, sigs);
        assertBacked(3);
    }

    /// A graph that never ran initWithdraw holds no lock: disproving it leaves another graph's withdrawal alone.
    function test_disproveWithoutInitDoesNotTouchAnotherGraphsLock() public {
        init(OTHER_OPERATOR, 1);
        uint256 gatewayBalance = pegBTC.balanceOf(address(gateway));
        vm.recordLogs();
        disprove(0);
        assertEq(releaseEvents(vm.getRecordedLogs()), 0);
        assertDisproved(0);
        assertPegin(IGateway.PeginStatus.Locked);
        assertEq(pegBTC.balanceOf(address(gateway)), gatewayBalance);
        proceed(1);
        take1(1);
        assertPegin(IGateway.PeginStatus.Claimed);
        assertBacked(2);
    }

    /// A cancelled withdrawal was refunded already, and its peg-in can be locked by another graph since.
    function test_disproveAfterCancelDoesNotRefundTwice() public {
        uint256 balance = pegBTC.balanceOf(operator);
        init(operator, 0);
        cancel(0);
        init(OTHER_OPERATOR, 1);
        vm.recordLogs();
        disprove(0);
        assertEq(releaseEvents(vm.getRecordedLogs()), 0);
        assertDisproved(0);
        assertPegin(IGateway.PeginStatus.Locked);
        assertEq(pegBTC.balanceOf(operator), balance);
        assertBacked(3);
    }

    /// A completed withdrawal spent the peg-in on Bitcoin: nothing may make it claimable again.
    function test_disproveAfterCompleteDoesNotReopenThePegin() public {
        init(operator, 0);
        proceed(0);
        take1(0);
        uint256 balance = pegBTC.balanceOf(operator);
        disprove(0);
        assertPegin(IGateway.PeginStatus.Claimed);
        assertEq(pegBTC.balanceOf(operator), balance);
        assertBacked(2);
    }
}
