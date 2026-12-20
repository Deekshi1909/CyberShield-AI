"""Canonical SHA-256 alert hashing and Ethereum smart contract audit service."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from pathlib import Path
from typing import Any, Dict, Optional

from web3 import Web3

from app.config import settings

logger = logging.getLogger("cybershield.blockchain")


def build_canonical_alert_payload(alert_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build deterministic canonical dictionary excluding mutable verification/investigation fields."""
    return {
        "alert_id": str(alert_data["alert_id"]),
        "timestamp": str(alert_data["timestamp_iso"]),
        "attack_category": str(alert_data["attack_category"]),
        "src_ip": str(alert_data["src_ip"]),
        "src_port": int(alert_data["src_port"]),
        "dst_ip": str(alert_data["dst_ip"]),
        "dst_port": int(alert_data["dst_port"]),
        "protocol": str(alert_data["protocol"]),
        "confidence_score": round(float(alert_data["confidence_score"]), 4),
        "risk_score": round(float(alert_data["risk_score"]), 2),
        "risk_level": str(alert_data["risk_level"]),
        "severity": str(alert_data["severity"]),
        "description": str(alert_data["description"]),
    }


def compute_alert_sha256(alert_data: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest (64 chars, no 0x prefix)."""
    canonical = build_canonical_alert_payload(alert_data)
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class BlockchainAuditService:
    """Thread-safe Web3 interface to CyberShieldAudit Solidity contract on Hardhat."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._w3: Optional[Web3] = None
        self._contract = None
        self._contract_address: Optional[str] = None
        self._abi = None
        self._chain_id: int = settings.BLOCKCHAIN_CHAIN_ID

    def _load_deployment(self) -> tuple[Optional[str], Optional[list]]:
        artifact_path = Path(settings.CONTRACT_ARTIFACT_PATH)
        address = settings.AUDIT_CONTRACT_ADDRESS.strip() or None
        abi = None
        if artifact_path.exists():
            data = json.loads(artifact_path.read_text(encoding="utf-8"))
            abi = data.get("abi")
            if not address:
                address = data.get("address")
            if data.get("chainId"):
                self._chain_id = int(data["chainId"])
        return address, abi

    def _connect(self) -> bool:
        try:
            address, abi = self._load_deployment()
            if not address or not abi:
                return False

            if self._w3 is None or not self._w3.is_connected():
                self._w3 = Web3(Web3.HTTPProvider(settings.BLOCKCHAIN_RPC_URL, request_kwargs={"timeout": 5}))

            if not self._w3.is_connected():
                return False

            if self._contract is None or self._contract_address != address:
                self._contract_address = Web3.to_checksum_address(address)
                self._abi = abi
                self._contract = self._w3.eth.contract(address=self._contract_address, abi=self._abi)
            return True
        except Exception as exc:
            logger.warning("Blockchain connection unavailable: %s", exc)
            return False

    def get_status(self) -> Dict[str, Any]:
        connected = self._connect()
        block_number = None
        recorded_count = None
        if connected and self._w3 and self._contract:
            try:
                block_number = self._w3.eth.block_number
                recorded_count = int(self._contract.functions.getRecordedCount().call())
            except Exception:
                connected = False
        return {
            "connected": connected,
            "rpc_url": settings.BLOCKCHAIN_RPC_URL,
            "chain_id": self._chain_id,
            "contract_address": self._contract_address,
            "latest_block": block_number,
            "onchain_alert_count": recorded_count,
        }

    def record_alert_hash(self, alert_id: str, sha256_hex: str) -> Dict[str, Any]:
        """Record canonical SHA-256 hash on the private Ethereum contract."""
        with self._lock:
            if not self._connect():
                return {
                    "tx_status": "PENDING",
                    "tx_hash": None,
                    "block_number": None,
                    "gas_used": None,
                    "contract_address": self._contract_address,
                    "network_chain_id": self._chain_id,
                    "error_message": "Hardhat RPC node or deployed contract unavailable",
                }

            try:
                assert self._w3 is not None and self._contract is not None
                hash_bytes32 = bytes.fromhex(sha256_hex)
                account = self._w3.eth.account.from_key(settings.BLOCKCHAIN_PRIVATE_KEY)

                # Guard against duplicate on-chain writes
                _, _, _, _, exists = self._contract.functions.getAlertRecord(alert_id).call()
                if exists:
                    return {
                        "tx_status": "CONFIRMED",
                        "tx_hash": None,
                        "block_number": self._w3.eth.block_number,
                        "gas_used": 0,
                        "contract_address": self._contract_address,
                        "network_chain_id": self._chain_id,
                        "error_message": None,
                    }

                nonce = self._w3.eth.get_transaction_count(account.address, "pending")
                tx = self._contract.functions.recordAlertHash(alert_id, hash_bytes32).build_transaction(
                    {
                        "from": account.address,
                        "nonce": nonce,
                        "chainId": self._chain_id,
                        "gas": 300000,
                        "gasPrice": self._w3.eth.gas_price,
                    }
                )
                signed = account.sign_transaction(tx)
                raw_tx = getattr(signed, "raw_transaction", None) or getattr(signed, "rawTransaction")
                tx_hash_bytes = self._w3.eth.send_raw_transaction(raw_tx)
                receipt = self._w3.eth.wait_for_transaction_receipt(tx_hash_bytes, timeout=15)

                return {
                    "tx_status": "CONFIRMED" if receipt.status == 1 else "FAILED",
                    "tx_hash": receipt.transactionHash.hex() if receipt.transactionHash.hex().startswith("0x") else "0x" + receipt.transactionHash.hex(),
                    "block_number": int(receipt.blockNumber),
                    "gas_used": int(receipt.gasUsed),
                    "contract_address": self._contract_address,
                    "network_chain_id": self._chain_id,
                    "error_message": None if receipt.status == 1 else "Transaction reverted",
                }
            except Exception as exc:
                logger.error("Failed recording alert hash on-chain for %s: %s", alert_id, exc)
                return {
                    "tx_status": "ERROR",
                    "tx_hash": None,
                    "block_number": None,
                    "gas_used": None,
                    "contract_address": self._contract_address,
                    "network_chain_id": self._chain_id,
                    "error_message": str(exc),
                }

    def verify_alert_integrity(self, alert_id: str, current_sha256_hex: str) -> Dict[str, Any]:
        """Compare recalculated DB hash against immutable on-chain SHA-256 hash."""
        if not self._connect():
            return {
                "status": "ERROR",
                "message": "Blockchain node or deployed contract is unreachable.",
                "onchain_hash": None,
                "recalculated_hash": current_sha256_hex,
                "block_number": None,
                "recorder": None,
            }

        try:
            assert self._contract is not None
            stored_bytes, recorded_at, block_num, recorder, exists = (
                self._contract.functions.getAlertRecord(alert_id).call()
            )
            if not exists:
                return {
                    "status": "PENDING",
                    "message": "Alert hash has not yet been confirmed on the blockchain.",
                    "onchain_hash": None,
                    "recalculated_hash": current_sha256_hex,
                    "block_number": None,
                    "recorder": None,
                }

            onchain_hex = bytes(stored_bytes).hex()
            current_bytes = bytes.fromhex(current_sha256_hex)
            is_valid, _, _ = self._contract.functions.verifyIntegrity(alert_id, current_bytes).call()

            if is_valid and onchain_hex == current_sha256_hex:
                return {
                    "status": "VERIFIED",
                    "message": "Hashes match. Database record matches immutable Ethereum ledger.",
                    "onchain_hash": onchain_hex,
                    "recalculated_hash": current_sha256_hex,
                    "block_number": int(block_num),
                    "recorded_at_unix": int(recorded_at),
                    "recorder": recorder,
                }

            return {
                "status": "TAMPERED",
                "message": "TAMPER WARNING: Recalculated database hash does not match on-chain hash!",
                "onchain_hash": onchain_hex,
                "recalculated_hash": current_sha256_hex,
                "block_number": int(block_num),
                "recorded_at_unix": int(recorded_at),
                "recorder": recorder,
            }
        except Exception as exc:
            logger.error("Integrity verification failed for %s: %s", alert_id, exc)
            return {
                "status": "ERROR",
                "message": f"Verification error: {exc}",
                "onchain_hash": None,
                "recalculated_hash": current_sha256_hex,
                "block_number": None,
                "recorder": None,
            }


blockchain_service = BlockchainAuditService()
