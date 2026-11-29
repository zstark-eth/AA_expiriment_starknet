use starknet::ContractAddress;
use starknet::account::Call as StarknetCall;
use core::poseidon::poseidon_hash_span;
use super::types::OutsideExecution;

const CALL_TYPE_HASH: felt252 = 0x3635c7f2a7ba93844c0d064e18e487f35ab90f7c39d00f186a781fc3f0c2ca9;
const OUTSIDE_EXECUTION_TYPE_HASH: felt252 = 0x312b56c05a7965066ddbda31c016d8d05afc305071c0ca3cdc2192c3c2f1f0f;
const STARKNET_DOMAIN_TYPE_HASH: felt252 = 0x1ff2f602e42168014d405a94f75e8a93d640751d71d16311266e140d8b0a210;


    fn hash_outside_call(call: @StarknetCall) -> felt252{
        let calldata: Span<felt252> = *call.calldata;
        let calldata_hash = poseidon_hash_span(calldata);
        let to: felt252 = (*call.to).into();
        let selector = *call.selector;
        let call_hash: felt252 = poseidon_hash_span(array![CALL_TYPE_HASH, to, selector, calldata_hash].span());
        return call_hash;
    }

    pub fn hash_outside_calls(calls: Span<StarknetCall>) -> felt252{
        let mut arr: Array<felt252> = ArrayTrait::new();
        for call in calls{
            arr.append(hash_outside_call(call));
        }
        let hash_res = poseidon_hash_span(arr.span());
        return hash_res;
    }

    // hashing for SNIP-9
    pub fn hash_outside_execution_struct(outside_execution: @OutsideExecution) -> felt252{
        let felt_caller: felt252 = (*outside_execution.caller).into();
        let nonce = *outside_execution.nonce;
        let execution_after: felt252 = (*outside_execution.execute_after).into();
        let execution_before: felt252 = (*outside_execution.execute_before).into();
        let calls_hash = hash_outside_calls(*outside_execution.calls);
        return poseidon_hash_span(array![OUTSIDE_EXECUTION_TYPE_HASH, felt_caller, nonce, execution_after, execution_before, calls_hash].span());
    }

    pub fn hash_outside_execution_domain(chain_id: felt252) -> felt252{
        let (name, version, revision) = ('Account.execute_from_outside', 2, 1);
        return poseidon_hash_span(array![STARKNET_DOMAIN_TYPE_HASH, name, version, chain_id, revision].span());
    }

    pub fn hash_outside_execution_message(account_address: ContractAddress, outside_execution: @OutsideExecution, chain_id: felt252) -> felt252{
        let domain_hash = hash_outside_execution_domain(chain_id);
        let felt_address: felt252 = account_address.into();
        let struct_hash = hash_outside_execution_struct(outside_execution);
        return poseidon_hash_span(array!['StarkNet Message', domain_hash, felt_address, struct_hash].span());
    }