use starknet::ContractAddress;
use starknet::account::Call as StarknetCall;

#[derive(Copy, Drop, Serde)]
    pub struct OutsideExecution {
        pub caller: ContractAddress, // who is allowed to send a transaction
        pub nonce: felt252, // safe from reentracy
        pub execute_after: u64,
        pub execute_before: u64,
        pub calls: Span<StarknetCall>
    }

#[derive(Drop, Serde, Copy, starknet::Store)]
    pub struct SessionKey{
        pub expires_at: u64,
        pub max_calls: u32,
        pub calls_used: u32,
        pub allowed_entrypoints_len: u32
    }

#[derive(Drop, Serde, Copy, starknet::Store)]
    pub struct SessionEntrypoint{
       pub target_contract: ContractAddress, // contract that we call, for example - USDC
       pub selector: felt252, // selector of contract that we call, for example - transfer
    }


#[derive(Drop, Serde, Copy, starknet::Store)]
    pub struct SpendingPolicy{
        pub is_configured: bool,
        pub max_per_call: u256,  // max amount per a call
        pub max_per_transaction: u256, // max amount of all transfers of this token in batch
        pub max_per_window: u256, 
        pub window_seconds: u64,
        pub window_start: u64,
        pub spent_in_window: u256
    }

#[derive(Drop, Serde)]
    pub struct Call{
        pub to: ContractAddress, // to token, for example dai
        pub selector: felt252, // what selector, for exemple - transfer
        pub calldata: Span<felt252> // arguments for selector fn 
    }
