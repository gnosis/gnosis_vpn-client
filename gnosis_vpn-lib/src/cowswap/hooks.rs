//! The pre-hook the solver executes for us, an owner-signed Safe unwrap and approval, and the Safe message hash. Pure.

use edgli::hopr_lib::api::types::chain::exports::alloy;
use serde::Serialize;
use serde_with::{DisplayFromStr, serde_as};

use alloy::primitives::{Address, B256, Bytes, U256};
use alloy::signers::SignerSync;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use alloy::sol_types::{Eip712Domain, SolCall, SolStruct, eip712_domain};

use super::{CHAIN_ID, Error, HOOK_SAFE_GAS, HOPR_WRAPPER, MULTISEND, VAULT_RELAYER, WXHOPR_TOKEN, XHOPR_TOKEN};

sol! {
    function execTransaction(
        address to,
        uint256 value,
        bytes data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        bytes signatures
    ) returns (bool);
    function multiSend(bytes transactions);
    function transfer(address to, uint256 amount) returns (bool);
    function approve(address spender, uint256 amount) returns (bool);
}

mod safe_tx {
    super::sol! {
        struct SafeTx {
            address to;
            uint256 value;
            bytes data;
            uint8 operation;
            uint256 safeTxGas;
            uint256 baseGas;
            uint256 gasPrice;
            address gasToken;
            address refundReceiver;
            uint256 nonce;
        }
    }
}

mod safe_message {
    super::sol! {
        struct SafeMessage {
            bytes message;
        }
    }
}

const DELEGATE_CALL: u8 = 1;

/// One `metadata.hooks.pre` entry of the CoW appData document.
#[serde_as]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Hook {
    pub target: Address,
    pub call_data: Bytes,
    /// The appData schema types gasLimit as a decimal string.
    #[serde_as(as = "DisplayFromStr")]
    pub gas_limit: u64,
}

/// Safe 1.4.1 domains have no name or version.
fn safe_domain(safe: Address) -> Eip712Domain {
    eip712_domain! {
        chain_id: CHAIN_ID,
        verifying_contract: safe,
    }
}

/// What the Safe's ERC-1271 check recovers the owner from: `digest` wrapped as a `SafeMessage`.
pub(crate) fn safe_message_hash(safe: Address, digest: B256) -> B256 {
    let message = safe_message::SafeMessage {
        message: Bytes::copy_from_slice(digest.as_slice()),
    };
    message.eip712_signing_hash(&safe_domain(safe))
}

/// `op ‖ to ‖ value ‖ len ‖ data`, the MultiSend packing.
fn multisend_entry(to: Address, data: &[u8]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(85 + data.len());
    entry.push(0);
    entry.extend_from_slice(to.as_slice());
    entry.extend_from_slice(&[0u8; 32]);
    entry.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
    entry.extend_from_slice(data);
    entry
}

/// The hook with its real gas limit but empty calldata, so a quote prices the hook gas before the amounts are known.
pub(crate) fn placeholder(safe: Address) -> Hook {
    Hook {
        target: safe,
        call_data: Bytes::new(),
        gas_limit: HOOK_SAFE_GAS,
    }
}

/// A gas-free delegatecall into MultiSend; with zero `safeTxGas`/`gasPrice` an inner revert fails the whole call.
fn safe_tx(data: Bytes, nonce: u64) -> safe_tx::SafeTx {
    safe_tx::SafeTx {
        to: MULTISEND,
        value: U256::ZERO,
        data,
        operation: DELEGATE_CALL,
        safeTxGas: U256::ZERO,
        baseGas: U256::ZERO,
        gasPrice: U256::ZERO,
        gasToken: Address::ZERO,
        refundReceiver: Address::ZERO,
        nonce: U256::from(nonce),
    }
}

/// `Safe.execTransaction` → MultiSend[unwrap `unwrap` wxHOPR, approve the vault relayer for `sell` xHOPR].
/// Anyone can submit it while the Safe nonce holds; on its own it moves nothing out of the Safe.
pub(crate) fn safe_hook(
    signer: &PrivateKeySigner,
    safe: Address,
    unwrap: U256,
    sell: U256,
    nonce: u64,
) -> Result<Hook, Error> {
    let mut transactions = Vec::new();
    if unwrap > U256::ZERO {
        let unwrap_call = transferCall {
            to: HOPR_WRAPPER,
            amount: unwrap,
        };
        transactions.extend(multisend_entry(WXHOPR_TOKEN, &unwrap_call.abi_encode()));
    }
    let approve_call = approveCall {
        spender: VAULT_RELAYER,
        amount: sell,
    };
    transactions.extend(multisend_entry(XHOPR_TOKEN, &approve_call.abi_encode()));
    let data = multiSendCall {
        transactions: transactions.into(),
    }
    .abi_encode();

    let tx = safe_tx(data.into(), nonce);
    let signature = signer
        .sign_hash_sync(&tx.eip712_signing_hash(&safe_domain(safe)))
        .map_err(|e| Error::Signing(e.to_string()))?;
    let call = execTransactionCall {
        to: tx.to,
        value: tx.value,
        data: tx.data,
        operation: tx.operation,
        safeTxGas: tx.safeTxGas,
        baseGas: tx.baseGas,
        gasPrice: tx.gasPrice,
        gasToken: tx.gasToken,
        refundReceiver: tx.refundReceiver,
        signatures: Bytes::copy_from_slice(&signature.as_bytes()),
    };
    Ok(Hook {
        target: safe,
        call_data: call.abi_encode().into(),
        gas_limit: HOOK_SAFE_GAS,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use alloy::primitives::{Signature, address, b256};

    use super::*;

    pub(crate) const SAFE: Address = address!("6bc16d6a3cb94fcb63fb5d56e09039c984185d0a");
    pub(crate) const OWNER: Address = address!("c364f6b404d94e510a95064cfb0557708b181140");

    /// The well-known key `0x…01`, address 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf.
    pub(crate) fn test_signer() -> PrivateKeySigner {
        let mut key = [0u8; 32];
        key[31] = 1;
        PrivateKeySigner::from_slice(&key).unwrap()
    }

    /// Vector from `getTransactionHash` of the live jura-prod Safe at nonce 5: 0.72 wxHOPR unwrapped, 0.72 xHOPR approved.
    #[test]
    fn the_jura_safe_tx_vector_is_reproduced() {
        let amount = U256::from(720_000_000_000_000_000u64);
        let hook = safe_hook(&test_signer(), SAFE, amount, amount, 5).unwrap();
        let call = execTransactionCall::abi_decode(&hook.call_data).unwrap();
        let tx = safe_tx(call.data, 5);
        let signed_hash = tx.eip712_signing_hash(&safe_domain(SAFE));
        assert_eq!(
            signed_hash,
            b256!("4a907cff64e7339100891ae7fb611ddbc1e9e1afb3305115c9dfcc1f66a467bc")
        );
        let signature = Signature::from_raw(&call.signatures).unwrap();
        assert!(call.signatures[64] == 27 || call.signatures[64] == 28);
        assert_eq!(
            signature.recover_address_from_prehash(&signed_hash).unwrap(),
            address!("7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        );
    }

    /// Vector from `getMessageHash` of the live jura-prod Safe, the hash its ERC-1271 check verifies.
    #[test]
    fn the_jura_safe_message_vector_is_reproduced() {
        assert_eq!(
            safe_message_hash(SAFE, B256::repeat_byte(0x11)),
            b256!("df03a8bc32447f1b8ac01bc81029bf6f1e271d8bd265e12b426600adf28a92cc")
        );
    }

    #[test]
    fn safe_hook_calldata_decodes_back() {
        let hook = safe_hook(&test_signer(), SAFE, U256::from(3u64), U256::from(5u64), 7).unwrap();
        assert_eq!((hook.target, hook.gas_limit), (SAFE, HOOK_SAFE_GAS));
        let call = execTransactionCall::abi_decode(&hook.call_data).unwrap();
        assert_eq!((call.to, call.operation), (MULTISEND, DELEGATE_CALL));
        assert!(call.value.is_zero() && call.safeTxGas.is_zero() && call.gasPrice.is_zero());
        let batch = multiSendCall::abi_decode(&call.data).unwrap().transactions;
        let unwrap_data = transferCall {
            to: HOPR_WRAPPER,
            amount: U256::from(3u64),
        }
        .abi_encode();
        let approve_data = approveCall {
            spender: VAULT_RELAYER,
            amount: U256::from(5u64),
        }
        .abi_encode();
        let mut expected = multisend_entry(WXHOPR_TOKEN, &unwrap_data);
        expected.extend(multisend_entry(XHOPR_TOKEN, &approve_data));
        assert_eq!(batch.to_vec(), expected);
    }

    #[test]
    fn safe_hook_without_unwrap_only_approves_xhopr() {
        let hook = safe_hook(&test_signer(), SAFE, U256::ZERO, U256::from(5u64), 7).unwrap();
        let call = execTransactionCall::abi_decode(&hook.call_data).unwrap();
        let batch = multiSendCall::abi_decode(&call.data).unwrap().transactions;
        assert_eq!(batch.len(), 85 + 68);
        assert_eq!(&batch[1..21], XHOPR_TOKEN.as_slice());
        assert_eq!(&batch[85..89], approveCall::SELECTOR.as_slice());
    }

    #[test]
    fn selectors_match_the_safe_and_token_abis() {
        assert_eq!(execTransactionCall::SELECTOR, [0x6a, 0x76, 0x12, 0x02]);
        assert_eq!(approveCall::SELECTOR, [0x09, 0x5e, 0xa7, 0xb3]);
    }
}
