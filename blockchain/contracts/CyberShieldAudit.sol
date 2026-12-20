// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title CyberShieldAudit
 * @notice Immutable audit ledger storing canonical SHA-256 hashes of SOC security alerts.
 *         Prevents silent overwrites and supports cryptographic integrity verification.
 */
contract CyberShieldAudit {
    struct AlertRecord {
        bytes32 alertHash;
        uint256 recordedAt;
        uint256 blockNumber;
        address recorder;
        bool exists;
    }

    mapping(string => AlertRecord) private alertRecords;
    string[] private recordedAlertIds;

    event AlertHashRecorded(
        string indexed alertIdIndexed,
        string alertId,
        bytes32 alertHash,
        address indexed recorder,
        uint256 recordedAt,
        uint256 blockNumber
    );

    event AlertIntegrityVerified(
        string indexed alertIdIndexed,
        string alertId,
        bytes32 storedHash,
        bytes32 checkedHash,
        bool isValid,
        address indexed verifier,
        uint256 verifiedAt
    );

    /**
     * @notice Record a SHA-256 hash for a unique alert ID. Fails if already recorded.
     */
    function recordAlertHash(string calldata alertId, bytes32 alertHash) external {
        require(bytes(alertId).length > 0, "Alert ID cannot be empty");
        require(alertHash != bytes32(0), "Alert hash cannot be zero");
        require(!alertRecords[alertId].exists, "Alert hash already recorded");

        alertRecords[alertId] = AlertRecord({
            alertHash: alertHash,
            recordedAt: block.timestamp,
            blockNumber: block.number,
            recorder: msg.sender,
            exists: true
        });

        recordedAlertIds.push(alertId);

        emit AlertHashRecorded(
            alertId,
            alertId,
            alertHash,
            msg.sender,
            block.timestamp,
            block.number
        );
    }

    /**
     * @notice Retrieve stored hash and block metadata for a given alert ID.
     */
    function getAlertRecord(string calldata alertId)
        external
        view
        returns (
            bytes32 alertHash,
            uint256 recordedAt,
            uint256 blockNumber,
            address recorder,
            bool exists
        )
    {
        AlertRecord memory rec = alertRecords[alertId];
        return (rec.alertHash, rec.recordedAt, rec.blockNumber, rec.recorder, rec.exists);
    }

    /**
     * @notice Pure/view integrity check comparing a provided SHA-256 hash against the on-chain hash.
     */
    function verifyIntegrity(string calldata alertId, bytes32 currentHash)
        external
        view
        returns (
            bool isValid,
            bytes32 storedHash,
            bool exists
        )
    {
        AlertRecord memory rec = alertRecords[alertId];
        if (!rec.exists) {
            return (false, bytes32(0), false);
        }
        return (rec.alertHash == currentHash, rec.alertHash, true);
    }

    /**
     * @notice Verify integrity and emit an on-chain audit event.
     */
    function verifyAndLogIntegrity(string calldata alertId, bytes32 currentHash)
        external
        returns (bool isValid)
    {
        AlertRecord memory rec = alertRecords[alertId];
        require(rec.exists, "Alert record does not exist");

        bool matched = (rec.alertHash == currentHash);
        emit AlertIntegrityVerified(
            alertId,
            alertId,
            rec.alertHash,
            currentHash,
            matched,
            msg.sender,
            block.timestamp
        );
        return matched;
    }

    function getRecordedCount() external view returns (uint256) {
        return recordedAlertIds.length;
    }

    function getAlertIdAt(uint256 index) external view returns (string memory) {
        require(index < recordedAlertIds.length, "Index out of bounds");
        return recordedAlertIds[index];
    }
}
