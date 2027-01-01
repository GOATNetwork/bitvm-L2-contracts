// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {GatewayUpgradeable} from "../src/Gateway.sol";
import {CommitteeManagement} from "../src/CommitteeManagement.sol";
import {StakeManagement} from "../src/StakeManagement.sol";
import {PegBTC} from "../src/PegBTC.sol";
import {UpgradeableProxy} from "../src/UpgradeableProxy.sol";
import {IGateway} from "../src/interfaces/IGateway.sol";
import {IPegBTC} from "../src/interfaces/IPegBTC.sol";
import {IBitcoinSPV} from "../src/interfaces/IBitcoinSPV.sol";
import {ICommitteeManagement} from "../src/interfaces/ICommitteeManagement.sol";
import {BitvmTxParser} from "../src/libraries/BitvmTxParser.sol";
import {MerkleProof} from "../src/libraries/MerkleProof.sol";

contract FixtureSPV is IBitcoinSPV {
    mapping(uint256 => bytes32) public blockHash;
    uint256 public latestHeight;

    function push(bytes32 hash) external returns (uint256) {
        blockHash[++latestHeight] = hash;
        return latestHeight;
    }
}

/// The real Gateway, CommitteeManagement and StakeManagement behind their proxies, with the amounts set by
/// `initialize`, a one-member committee and one operator. Bitcoin is a mock SPV with one transaction per block.
abstract contract GatewayFixture is Test {
    bytes16 internal constant INSTANCE = bytes16(uint128(1));
    uint64 internal constant PEGIN_SATS = 1_000_000;
    address internal constant CHALLENGER = address(0xC1);
    address internal constant DISPROVER = address(0xD1);
    uint256 internal constant STAKE = 0.06 ether;
    uint256 internal constant COMMITTEE_KEY = 0xC0;
    uint256 internal constant OPERATOR_KEY = 1;
    // x-coordinate of the secp256k1 generator, the public key of private key 1 (even y)
    bytes32 internal constant OPERATOR_PUBKEY = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    GatewayUpgradeable internal gateway;
    CommitteeManagement internal committee;
    StakeManagement internal stakes;
    PegBTC internal stakeToken;
    PegBTC internal pegBTC;
    FixtureSPV internal spv;
    address internal operator = vm.addr(OPERATOR_KEY);
    address internal member = vm.addr(COMMITTEE_KEY);

    function setUp() public virtual {
        vm.chainId(48816);
        vm.roll(1000);
        spv = new FixtureSPV();
        stakeToken = new PegBTC(address(this));
        pegBTC = new PegBTC(address(this));
        gateway = GatewayUpgradeable(proxy(address(new GatewayUpgradeable()), ""));
        address[] memory members = new address[](1);
        members[0] = member;
        address[] memory authorized = new address[](1);
        authorized[0] = address(gateway);
        committee = CommitteeManagement(
            proxy(
                address(new CommitteeManagement()),
                abi.encodeWithSignature(
                    "initialize(address[],uint256,address[],bytes32[])", members, 1, authorized, new bytes32[](0)
                )
            )
        );
        stakes = StakeManagement(
            proxy(
                address(new StakeManagement()),
                abi.encodeCall(StakeManagement.initialize, (stakeToken, address(gateway)))
            )
        );
        gateway.initialize(
            IPegBTC(address(pegBTC)), IBitcoinSPV(address(spv)), ICommitteeManagement(address(committee)), stakes
        );
        pegBTC.transferOwnership(address(gateway));

        // exactly the minimum stake, all of it locked
        stakeToken.mint(operator, STAKE);
        vm.startPrank(operator);
        stakeToken.approve(address(stakes), STAKE);
        stakes.stake(STAKE);
        stakes.lockStake(operator, STAKE);
        (, bytes32 r, bytes32 s) = vm.sign(OPERATOR_KEY, stakes.getRegisterPubkeyDigest(operator));
        stakes.registerPubkey(OPERATOR_PUBKEY, 0x02, abi.encodePacked(r, s));
        vm.stopPrank();

        pegin(INSTANCE, address(this));
    }

    function proxy(address logic, bytes memory data) private returns (address) {
        return address(new UpgradeableProxy(logic, address(0xAD), data));
    }

    // ---- protocol steps ----

    function pegin(bytes16 instanceId, address receiver) internal {
        uint64[3] memory fees;
        gateway.postPeginRequest(instanceId, PEGIN_SATS, fees, receiver, new IGateway.Utxo[](0), 0, "", "");
        vm.prank(member);
        gateway.answerPeginRequest(instanceId, abi.encodePacked(bytes1(0x02), bytes32(uint256(1))));
        vm.roll(block.number + 300);
        BitvmTxParser.BitcoinTx memory peginTx = transaction(
            abi.encodePacked(uint8(1), input(bytes32(instanceId), 0)),
            abi.encodePacked(
                uint8(2),
                le64(PEGIN_SATS),
                uint8(1),
                hex"51",
                bytes8(0),
                uint8(46),
                hex"6a2c",
                bytes8(0x3437353435343336),
                instanceId,
                receiver
            )
        );
        bytes[] memory sigs = committeeSign(gateway.getPostPeginDigest(instanceId, BitvmTxParser._computeTxid(peginTx)));
        MerkleProof.BitcoinTxProof memory peginProof = mine(peginTx);
        vm.prank(member);
        gateway.postPeginData(instanceId, peginTx, peginProof, sigs);
    }

    /// Posts graph `i` of the operator for the given peg-in.
    function postGraph(bytes16 instanceId, uint256 i) internal {
        IGateway.GraphData memory data;
        data.operatorPubkeyPrefix = 0x02;
        data.operatorPubkey = OPERATOR_PUBKEY;
        data.peginTxid = gateway.getPeginData(instanceId).peginTxid;
        data.kickoffTxid = kickoffTxid(i);
        data.take1Txid = BitvmTxParser._computeTxid(take1Tx(i));
        data.proverAssertTxid = proverAssertTxid(i);
        data.verifierAssertTxids = new bytes32[](1);
        data.verifierAssertTxids[0] = verifierAssertTxid(i);
        bytes[] memory sigs = committeeSign(gateway.getPostGraphDigest(instanceId, graphId(i), data));
        vm.prank(member);
        gateway.postGraphData(instanceId, graphId(i), data, sigs);
    }

    /// Calldata of a QuickChallenge disprove of graph `i`, with or without the optional challenge transaction.
    /// Mines the transactions, so build it before `expectEmit` or a state snapshot.
    function quickChallengeCall(uint256 i, bool challenged) internal returns (bytes memory) {
        BitvmTxParser.BitcoinTx memory start;
        MerkleProof.BitcoinTxProof memory startProof;
        if (challenged) {
            start = challengeTx(i);
            startProof = mine(start);
        }
        BitvmTxParser.BitcoinTx memory finish = quickChallengeTx(i);
        return abi.encodeCall(
            gateway.finishWithdrawDisproved,
            (graphId(i), IGateway.DisproveTxType.QuickChallenge, 0, start, startProof, finish, mine(finish))
        );
    }

    function callAsMember(bytes memory data) internal {
        vm.prank(member);
        (bool ok, bytes memory err) = address(gateway).call(data);
        if (!ok) {
            assembly {
                revert(add(err, 0x20), mload(err))
            }
        }
    }

    function disprove(uint256 i) internal {
        callAsMember(quickChallengeCall(i, true));
    }

    function withdrawStatus(uint256 i) internal view returns (IGateway.WithdrawStatus status) {
        (status,,,,,) = gateway.withdrawDataMap(graphId(i));
    }

    // ---- Bitcoin ----

    function graphId(uint256 i) internal pure returns (bytes16) {
        return bytes16(uint128(100 + i));
    }

    function kickoffTx(uint256 i) internal pure returns (BitvmTxParser.BitcoinTx memory) {
        return transaction(
            abi.encodePacked(uint8(1), input(bytes32(0x1000 + i), 1)), abi.encodePacked(uint8(1), bytes8(0), hex"0151")
        );
    }

    function kickoffTxid(uint256 i) internal pure returns (bytes32) {
        return BitvmTxParser._computeTxid(kickoffTx(i));
    }

    function proverAssertTxid(uint256 i) internal pure returns (bytes32) {
        return bytes32(0x2000 + i);
    }

    function verifierAssertTxid(uint256 i) internal pure returns (bytes32) {
        return bytes32(0x3000 + i);
    }

    function take1Tx(uint256 i) internal pure returns (BitvmTxParser.BitcoinTx memory) {
        return transaction(
            abi.encodePacked(uint8(1), input(kickoffTxid(i), 0)), abi.encodePacked(uint8(1), bytes8(0), hex"0152")
        );
    }

    /// Spends connector-A and names CHALLENGER.
    function challengeTx(uint256 i) internal pure returns (BitvmTxParser.BitcoinTx memory) {
        return transaction(
            abi.encodePacked(uint8(2), input(kickoffTxid(i), 0), input(bytes32(uint256(77)), 5)),
            abi.encodePacked(uint8(2), bytes8(0), hex"0151", rewardOutput(CHALLENGER))
        );
    }

    /// Spends the guardian connector and names DISPROVER.
    function quickChallengeTx(uint256 i) internal pure returns (BitvmTxParser.BitcoinTx memory) {
        return transaction(
            abi.encodePacked(
                uint8(2), input(kickoffTxid(i), BitvmTxParser.GUARDIAN_CONNECTOR_VOUT), input(bytes32(uint256(78)), 0)
            ),
            abi.encodePacked(uint8(1), rewardOutput(DISPROVER))
        );
    }

    function transaction(bytes memory inputs, bytes memory outputs)
        internal
        pure
        returns (BitvmTxParser.BitcoinTx memory)
    {
        return BitvmTxParser.BitcoinTx(0x02000000, inputs, outputs, 0);
    }

    function input(bytes32 txid, uint32 vout) internal pure returns (bytes memory) {
        return abi.encodePacked(txid, uint8(vout), bytes3(0), uint8(0), bytes4(0xffffffff));
    }

    function rewardOutput(address to) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes8(0), uint8(22), bytes2(0x6a14), to);
    }

    function le64(uint64 value) internal pure returns (bytes memory out) {
        out = new bytes(8);
        for (uint256 i = 0; i < 8; i++) {
            out[i] = bytes1(uint8(value >> (8 * i)));
        }
    }

    /// Puts the transaction alone into the next block, so that the merkle root is its txid.
    function mine(BitvmTxParser.BitcoinTx memory bitcoinTx)
        internal
        returns (MerkleProof.BitcoinTxProof memory txProof)
    {
        txProof.rawHeader = abi.encodePacked(bytes4(0), bytes32(0), BitvmTxParser._computeTxid(bitcoinTx), bytes12(0));
        txProof.height = spv.push(BitvmTxParser._hash256(txProof.rawHeader));
    }

    function committeeSign(bytes32 digest) internal pure returns (bytes[] memory sigs) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(COMMITTEE_KEY, digest);
        sigs = new bytes[](1);
        sigs[0] = abi.encodePacked(r, s, v);
    }
}
