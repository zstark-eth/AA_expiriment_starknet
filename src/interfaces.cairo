use starknet::ContractAddress;

use super::types::{
    Call,
    OutsideExecution,
    SessionEntrypoint,
    SessionKey,
    SpendingPolicy,
    RecoveryProposal
};


    // interfaces
#[starknet::interface]
    pub trait IOutsideExecutionV2<TState>{
        fn execute_from_outside_v2(ref self: TState, outside_execution: OutsideExecution, 
            signature: Span<felt252>) -> Array<Span<felt252>>;
        fn is_valid_outside_execution_nonce(self: @TState, nonce: felt252) -> bool;
    }

#[starknet::interface]
    pub trait ISRC5<TState> {
        fn supports_interface(self: @TState, interface_id: felt252) -> bool;
    }

#[starknet::interface]
    pub trait IAccount<TState> {
        fn __validate__(ref self: TState, calls: Array<Call>) -> felt252;
        fn __execute__(ref self: TState, calls: Array<Call>) -> Array<Span<felt252>>;
        fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;
    }

#[starknet::interface]
    pub trait IDeployable<TState>{
        fn __validate_deploy__(self: @TState, class_hash: felt252, contract_address_salt: felt252,
             pub_keys: Array<felt252>, threshold: u32) -> felt252;
    }

#[starknet::interface]
    pub trait IAccountManagement<TState> {
       fn add_guardian(ref self: TState, address: ContractAddress);
       fn remove_guardian(ref self: TState, address: ContractAddress);
       fn initiate_recovery(ref self: TState, old_pub_key: felt252, new_pub_key: felt252, new_threshold: u32);
       fn approve_recovery(ref self: TState, proposal_id: u64);
       fn cancel_recovery(ref self: TState, proposal_id: u64);
       fn execute_recovery(ref self: TState, proposal_id: u64);
       fn get_active_recovery_id(self: @TState) -> u64;
       fn get_recovery_proposal(self: @TState, proposal_id: u64) -> RecoveryProposal;
       fn get_guardians_arr(self: @TState) -> Array<ContractAddress>;
       fn get_is_guardian(self: @TState, address: ContractAddress) -> bool;
       fn get_recovery_count(self: @TState) -> u64;

       fn add_session_key(ref self: TState, key: felt252, expires_at: u64, max_calls: u32, allowed_entrypoints: Array<SessionEntrypoint>);
       fn revoke_session_key(ref self: TState, key: felt252);
       fn get_session_key(self: @TState, key: felt252) -> SessionKey;
       fn get_allowed_entrypoints(self: @TState, key: felt252) -> Array<SessionEntrypoint>;
       fn get_threshold(self: @TState) -> u32;
       fn get_public_keys(self: @TState, key: felt252) -> bool;
       fn get_public_keys_arr(self: @TState) -> Array<felt252>;
       
       fn set_spending_policy(ref self: TState, session_key: felt252, token: ContractAddress, max_per_call: u256, max_per_transaction: u256, 
       max_per_window: u256, window_seconds: u64);
       fn get_spending_policy(self: @TState, session_key: felt252, token: ContractAddress) -> SpendingPolicy;
       fn get_policy_tokens(self: @TState, session_key: felt252) -> Array<ContractAddress>;
       fn remove_spending_policy(ref self: TState, session_key: felt252, token: ContractAddress);
    }